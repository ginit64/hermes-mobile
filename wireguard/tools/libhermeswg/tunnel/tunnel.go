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
	"crypto/subtle"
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

const (
	// ForwardSecretSize is the number of bytes a forward reads before relaying.
	ForwardSecretSize = 32
	// defaultDialTimeout bounds one connection attempt from a forward into the tunnel.
	defaultDialTimeout = 15 * time.Second
	// forwardSecretTimeout bounds how long a new loopback connection may take to present its secret.
	forwardSecretTimeout = 5 * time.Second
	// maxForwardConns caps concurrent relayed connections per forward.
	maxForwardConns = 64
	// acceptBackoffMin and acceptBackoffMax bound accept-error retry delays.
	acceptBackoffMin = 5 * time.Millisecond
	acceptBackoffMax = time.Second
	// handshakeLiveWindow is how recent a handshake must be for a dial failure to blame the target.
	handshakeLiveWindow = 180 * time.Second
)

// ProbeResult classifies a [Tunnel.Probe].
type ProbeResult int

const (
	// ProbeOK means the target accepted a TCP connection through the tunnel.
	ProbeOK ProbeResult = 0
	// ProbeNoHandshake means the peer never completed a handshake.
	ProbeNoHandshake ProbeResult = 1
	// ProbeTargetUnreachable means the handshake worked but the target did not accept.
	ProbeTargetUnreachable ProbeResult = 2
	// ProbeTargetUnresolved means the target host name did not resolve through the tunnel.
	ProbeTargetUnresolved ProbeResult = 3
)

// ForwardStatus classifies the last dial outcome of a [Tunnel.Forward].
type ForwardStatus int

const (
	// ForwardOK means the forward is idle or its most recent dial succeeded.
	ForwardOK ForwardStatus = 0
	// ForwardStopped means the accept loop ended unexpectedly.
	ForwardStopped ForwardStatus = 1
	// ForwardNoHandshake means the most recent dial failed without a recent peer handshake.
	ForwardNoHandshake ForwardStatus = 2
	// ForwardTargetUnreachable means the most recent dial failed while a peer handshake was live.
	ForwardTargetUnreachable ForwardStatus = 3
)

// Tunnel is one running device and the forwards it serves.
type Tunnel struct {
	dev    *device.Device
	net    *netstack.Net
	logger *device.Logger

	dialTimeout time.Duration

	mu       sync.Mutex
	closed   bool
	forwards []*forward
}

// normalizeAddrs rejects invalid entries, unmaps IPv4-in-IPv6 forms and drops
// duplicates before they reach netstack.CreateNetTUN, whose constructor leaks
// workers when adding a duplicate address fails.
func normalizeAddrs(kind string, list []netip.Addr, required bool) ([]netip.Addr, error) {
	if len(list) == 0 {
		if required {
			return nil, fmt.Errorf("no %s address", kind)
		}
		return nil, nil
	}
	out := make([]netip.Addr, 0, len(list))
	seen := make(map[netip.Addr]struct{}, len(list))
	for _, addr := range list {
		if !addr.IsValid() {
			return nil, fmt.Errorf("invalid %s address", kind)
		}
		addr = addr.Unmap()
		if _, ok := seen[addr]; ok {
			continue
		}
		seen[addr] = struct{}{}
		out = append(out, addr)
	}
	return out, nil
}

// Start brings up a device configured with UAPI settings (wg(8) set syntax)
// and an in-process network stack that owns [addresses].
func Start(settings string, addresses, dns []netip.Addr, mtu int, bind conn.Bind, logger *device.Logger) (*Tunnel, error) {
	normAddrs, err := normalizeAddrs("interface", addresses, true)
	if err != nil {
		return nil, err
	}
	normDNS, err := normalizeAddrs("DNS", dns, false)
	if err != nil {
		return nil, err
	}
	tunDev, tnet, err := netstack.CreateNetTUN(normAddrs, normDNS, mtu)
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
	t := &Tunnel{dev: dev, net: tnet, logger: logger, dialTimeout: defaultDialTimeout}
	return t, nil
}

// Forward listens on an ephemeral loopback port and relays every accepted
// connection whose first [ForwardSecretSize] bytes equal [secret] to target
// ("host:port", resolved through the tunnel's DNS when it is not an IP
// literal). It returns the listening port.
func (t *Tunnel) Forward(target string, secret []byte) (int, error) {
	if len(secret) != ForwardSecretSize {
		return 0, fmt.Errorf("forward secret must be %d bytes", ForwardSecretSize)
	}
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
	localPort := listener.Addr().(*net.TCPAddr).Port
	f := &forward{
		tunnel:    t,
		listener:  listener,
		localPort: localPort,
		host:      host,
		port:      uint16(port),
		conns:     map[net.Conn]struct{}{},
		closedCh:  make(chan struct{}),
	}
	copy(f.secret[:], secret)

	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		listener.Close()
		return 0, errors.New("tunnel is closed")
	}
	t.forwards = append(t.forwards, f)
	t.mu.Unlock()

	go f.serve()
	return localPort, nil
}

// ForwardStatus reports the dial state of the forward listening on localPort,
// or -1 when this tunnel has no such forward.
func (t *Tunnel) ForwardStatus(localPort int) ForwardStatus {
	t.mu.Lock()
	var f *forward
	if !t.closed {
		for _, candidate := range t.forwards {
			if candidate.localPort == localPort {
				f = candidate
				break
			}
		}
	}
	t.mu.Unlock()
	if f == nil {
		return -1
	}
	return f.status()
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
	var unresolved *targetUnresolvedError
	if errors.As(err, &unresolved) {
		return ProbeTargetUnresolved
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

// targetUnresolvedError marks a dial whose host name did not resolve through
// the tunnel DNS, distinct from a resolved host whose connection failed.
type targetUnresolvedError struct {
	err error
}

func (e *targetUnresolvedError) Error() string { return e.err.Error() }
func (e *targetUnresolvedError) Unwrap() error { return e.err }

func (t *Tunnel) dial(ctx context.Context, host string, port uint16) (net.Conn, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		return t.net.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(addr.Unmap(), port))
	}
	c, err := t.net.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(int(port))))
	if err != nil {
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) {
			return nil, &targetUnresolvedError{err: err}
		}
		return nil, err
	}
	return c, nil
}

type forward struct {
	tunnel    *Tunnel
	listener  net.Listener
	localPort int
	host      string
	port      uint16
	secret    [ForwardSecretSize]byte

	mu         sync.Mutex
	closed     bool
	stopped    bool
	dialFailed bool
	active     int
	conns      map[net.Conn]struct{}
	closedCh   chan struct{}
}

func (f *forward) serve() {
	var backoff time.Duration
	for {
		local, err := f.listener.Accept()
		if err != nil {
			if f.isClosed() {
				return
			}
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Temporary() {
				if backoff == 0 {
					backoff = acceptBackoffMin
				} else {
					backoff *= 2
					if backoff > acceptBackoffMax {
						backoff = acceptBackoffMax
					}
				}
				timer := time.NewTimer(backoff)
				select {
				case <-f.closedCh:
					timer.Stop()
					return
				case <-timer.C:
				}
				continue
			}
			f.markStopped()
			return
		}
		backoff = 0
		if !f.admit(local) {
			local.Close()
			continue
		}
		go f.handle(local)
	}
}

func (f *forward) handle(local net.Conn) {
	defer f.release(local)
	defer local.Close()
	if !f.acceptSecret(local) {
		return
	}
	timeout := f.tunnel.dialTimeout
	if timeout <= 0 {
		timeout = defaultDialTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	remote, err := f.tunnel.dial(ctx, f.host, f.port)
	cancel()
	if err != nil {
		f.recordDial(false)
		f.tunnel.logger.Verbosef("forward to %s:%d: %v", f.host, f.port, err)
		return
	}
	f.recordDial(true)
	if !f.track(remote) {
		remote.Close()
		return
	}
	defer f.untrack(remote)
	defer remote.Close()
	relayConns(local, remote)
}

// acceptSecret enforces the per-forward secret before any onward dial.
func (f *forward) acceptSecret(local net.Conn) bool {
	if err := local.SetReadDeadline(time.Now().Add(forwardSecretTimeout)); err != nil {
		return false
	}
	var presented [ForwardSecretSize]byte
	if _, err := io.ReadFull(local, presented[:]); err != nil {
		return false
	}
	if err := local.SetReadDeadline(time.Time{}); err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(presented[:], f.secret[:]) == 1
}

func (f *forward) admit(c net.Conn) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed || f.active >= maxForwardConns {
		return false
	}
	f.active++
	f.conns[c] = struct{}{}
	return true
}

func (f *forward) release(c net.Conn) {
	f.mu.Lock()
	delete(f.conns, c)
	if f.active > 0 {
		f.active--
	}
	f.mu.Unlock()
}

// relayConns copies between local and remote until both directions finish.
// Clean EOF propagates a half-close; a hard error tears down both sockets so
// the opposite copy wakes instead of hanging.
func relayConns(local, remote net.Conn) {
	done := make(chan struct{}, 2)
	pipe := func(dst, src net.Conn) {
		_, err := io.Copy(dst, src)
		if err == nil {
			// Pass the half-close on so request/response protocols finish cleanly.
			if cw, ok := dst.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			} else {
				dst.Close()
			}
		} else {
			dst.Close()
			src.Close()
		}
		done <- struct{}{}
	}
	go pipe(remote, local)
	go pipe(local, remote)
	<-done
	<-done
}

func (f *forward) recordDial(ok bool) {
	f.mu.Lock()
	f.dialFailed = !ok
	f.mu.Unlock()
}

func (f *forward) status() ForwardStatus {
	f.mu.Lock()
	stopped := f.stopped
	closed := f.closed
	failed := f.dialFailed
	f.mu.Unlock()
	if closed {
		return -1
	}
	if stopped {
		return ForwardStopped
	}
	if !failed {
		return ForwardOK
	}
	if last := f.tunnel.LastHandshake(); last > 0 &&
		time.Since(time.Unix(last, 0)) <= handshakeLiveWindow {
		return ForwardTargetUnreachable
	}
	return ForwardNoHandshake
}

func (f *forward) isClosed() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.closed
}

func (f *forward) markStopped() {
	f.mu.Lock()
	if !f.closed {
		f.stopped = true
	}
	f.mu.Unlock()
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
	if f.closed {
		f.mu.Unlock()
		return
	}
	f.closed = true
	close(f.closedCh)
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
