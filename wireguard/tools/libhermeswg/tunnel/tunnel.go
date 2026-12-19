// SPDX-License-Identifier: Apache-2.0

// Package tunnel runs one WireGuard peer entirely in user space: wireguard-go
// carries the packets and gVisor's netstack supplies TCP/IP, so no TUN device
// or Android VpnService is involved. The app reaches services behind the peer
// through loopback forwards opened with [Tunnel.Forward].
package tunnel

import (
	"bufio"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// dialTimeout bounds one connection attempt from a forward into the tunnel.
const dialTimeout = 15 * time.Second

// ProbeResult classifies a [Tunnel.Probe].
type ProbeResult int

const (
	// ProbeOK means the target accepted a TCP connection through the tunnel.
	ProbeOK ProbeResult = 0
	// ProbeNoHandshake means the peer never completed a handshake.
	ProbeNoHandshake ProbeResult = 1
	// ProbeTargetUnreachable means the handshake worked but the target did not accept.
	ProbeTargetUnreachable ProbeResult = 2
)

// Tunnel is one running device and the forwards it serves.
type Tunnel struct {
	dev    *device.Device
	net    *netstack.Net
	logger *device.Logger

	mu       sync.Mutex
	closed   bool
	forwards []*forward
}

// Start brings up a device configured with UAPI settings (wg(8) set syntax)
// and an in-process network stack that owns [addresses].
func Start(settings string, addresses, dns []netip.Addr, mtu int, bind conn.Bind, logger *device.Logger) (*Tunnel, error) {
	if len(addresses) == 0 {
		return nil, errors.New("no interface address")
	}
	tunDev, tnet, err := netstack.CreateNetTUN(addresses, dns, mtu)
	if err != nil {
		return nil, fmt.Errorf("create netstack: %w", err)
	}
	dev := device.NewDevice(tunDev, bind, logger)
	if err := dev.IpcSet(settings); err != nil {
		dev.Close()
		return nil, fmt.Errorf("configure device: %w", err)
	}
	// Mobile networks change source addresses under the device; never roam
	// the peer endpoint to a reply from an unexpected address.
	dev.DisableSomeRoamingForBrokenMobileSemantics()
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, fmt.Errorf("bring device up: %w", err)
	}
	return &Tunnel{dev: dev, net: tnet, logger: logger}, nil
}

// Forward listens on an ephemeral loopback port and relays every accepted
// connection to target ("host:port", resolved through the tunnel's DNS when it
// is not an IP literal). It returns the listening port.
func (t *Tunnel) Forward(target string) (int, error) {
	host, portText, err := net.SplitHostPort(target)
	if err != nil {
		return 0, fmt.Errorf("target %q: %w", target, err)
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return 0, fmt.Errorf("target %q: invalid port", target)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, fmt.Errorf("listen: %w", err)
	}
	f := &forward{tunnel: t, listener: listener, host: host, port: uint16(port), conns: map[net.Conn]struct{}{}}

	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		listener.Close()
		return 0, errors.New("tunnel is closed")
	}
	t.forwards = append(t.forwards, f)
	t.mu.Unlock()

	go f.serve()
	return listener.Addr().(*net.TCPAddr).Port, nil
}

// Probe dials target through the tunnel once, which also starts the first
// handshake, and reports whether the peer or the target is the problem.
func (t *Tunnel) Probe(ctx context.Context, target string) ProbeResult {
	host, portText, err := net.SplitHostPort(target)
	if err != nil {
		return ProbeTargetUnreachable
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil {
		return ProbeTargetUnreachable
	}
	c, err := t.dial(ctx, host, uint16(port))
	if err == nil {
		c.Close()
		return ProbeOK
	}
	if t.LastHandshake() == 0 {
		return ProbeNoHandshake
	}
	return ProbeTargetUnreachable
}

// LastHandshake returns the Unix time in seconds of the newest completed
// handshake with any peer, or 0 when there has been none.
func (t *Tunnel) LastHandshake() int64 {
	state, err := t.dev.IpcGet()
	if err != nil {
		return 0
	}
	var newest int64
	scanner := bufio.NewScanner(strings.NewReader(state))
	for scanner.Scan() {
		value, ok := strings.CutPrefix(scanner.Text(), "last_handshake_time_sec=")
		if !ok {
			continue
		}
		if seconds, err := strconv.ParseInt(value, 10, 64); err == nil && seconds > newest {
			newest = seconds
		}
	}
	return newest
}

// BindUpdate reopens the UDP sockets, for example after the default network changed.
func (t *Tunnel) BindUpdate() error {
	return t.dev.BindUpdate()
}

// Close stops every forward, drops their connections and shuts the device down.
func (t *Tunnel) Close() {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return
	}
	t.closed = true
	forwards := t.forwards
	t.forwards = nil
	t.mu.Unlock()

	for _, f := range forwards {
		f.close()
	}
	t.dev.Close()
}

func (t *Tunnel) dial(ctx context.Context, host string, port uint16) (net.Conn, error) {
	addr, err := netip.ParseAddr(host)
	if err != nil {
		addrs, lookupErr := t.net.LookupContextHost(ctx, host)
		if lookupErr != nil {
			return nil, lookupErr
		}
		if len(addrs) == 0 {
			return nil, fmt.Errorf("no address for %s", host)
		}
		if addr, err = netip.ParseAddr(addrs[0]); err != nil {
			return nil, err
		}
	}
	return t.net.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(addr.Unmap(), port))
}

type forward struct {
	tunnel   *Tunnel
	listener net.Listener
	host     string
	port     uint16

	mu     sync.Mutex
	closed bool
	conns  map[net.Conn]struct{}
}

func (f *forward) serve() {
	for {
		local, err := f.listener.Accept()
		if err != nil {
			return
		}
		if !f.track(local) {
			local.Close()
			return
		}
		go f.relay(local)
	}
}

func (f *forward) relay(local net.Conn) {
	defer f.untrack(local)
	ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
	remote, err := f.tunnel.dial(ctx, f.host, f.port)
	cancel()
	if err != nil {
		f.tunnel.logger.Verbosef("forward to %s:%d: %v", f.host, f.port, err)
		local.Close()
		return
	}
	if !f.track(remote) {
		local.Close()
		remote.Close()
		return
	}
	defer f.untrack(remote)

	done := make(chan struct{}, 2)
	pipe := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, src)
		// Pass the half-close on so request/response protocols finish cleanly.
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			dst.Close()
		}
		done <- struct{}{}
	}
	go pipe(remote, local)
	go pipe(local, remote)
	<-done
	<-done
	local.Close()
	remote.Close()
}

func (f *forward) track(c net.Conn) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return false
	}
	f.conns[c] = struct{}{}
	return true
}

func (f *forward) untrack(c net.Conn) {
	f.mu.Lock()
	delete(f.conns, c)
	f.mu.Unlock()
}

func (f *forward) close() {
	f.mu.Lock()
	f.closed = true
	conns := f.conns
	f.conns = map[net.Conn]struct{}{}
	f.mu.Unlock()

	f.listener.Close()
	for c := range conns {
		c.Close()
	}
}

// GeneratePrivateKey returns a new clamped Curve25519 private key.
func GeneratePrivateKey() ([32]byte, error) {
	var key device.NoisePrivateKey
	if _, err := rand.Read(key[:]); err != nil {
		return [32]byte{}, err
	}
	clamp(&key)
	return key, nil
}

// PublicKey derives the public key that peers list for privateKey.
func PublicKey(privateKey [32]byte) ([32]byte, error) {
	clamp((*device.NoisePrivateKey)(&privateKey))
	public, err := curve25519.X25519(privateKey[:], curve25519.Basepoint)
	if err != nil {
		return [32]byte{}, err
	}
	return [32]byte(public), nil
}

func clamp(key *device.NoisePrivateKey) {
	key[0] &= 248
	key[31] = (key[31] & 127) | 64
}
