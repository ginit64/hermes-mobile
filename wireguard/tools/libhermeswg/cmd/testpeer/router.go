// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const udpFlowIdleTimeout = 30 * time.Second

// ipMap rewrites tunnel destinations to addresses the host can reach.
type ipMap map[netip.Addr]netip.Addr

func (m ipMap) String() string {
	if len(m) == 0 {
		return ""
	}
	rules := make([]string, 0, len(m))
	for from, to := range m {
		rules = append(rules, from.String()+"="+to.String())
	}
	sort.Strings(rules)
	return strings.Join(rules, ",")
}

func (m ipMap) Set(value string) error {
	fromText, toText, ok := strings.Cut(value, "=")
	if !ok {
		return fmt.Errorf("map %q: want FROM=TO", value)
	}
	from, err := netip.ParseAddr(strings.TrimSpace(fromText))
	if err != nil || !from.IsValid() {
		return fmt.Errorf("map %q: invalid source address", value)
	}
	to, err := netip.ParseAddr(strings.TrimSpace(toText))
	if err != nil || !to.IsValid() {
		return fmt.Errorf("map %q: invalid target address", value)
	}
	m[from.Unmap()] = to.Unmap()
	return nil
}

func (m ipMap) rewrite(addr netip.Addr) netip.Addr {
	addr = addr.Unmap()
	if mapped, ok := m[addr]; ok {
		return mapped
	}
	return addr
}

// routerEnv owns the gVisor stack behind a router-mode peer.
type routerEnv struct {
	stack *stack.Stack
	ep    *channel.Endpoint
}

func (e *routerEnv) Close() {
	e.stack.Close()
	e.ep.Close()
}

// routerTUN is the tun.Device wireguard-go reads outbound tunnel packets from
// and writes decrypted inbound packets to. It sits directly on a gVisor
// channel endpoint so the router's own stack can use promiscuous mode and
// spoof every destination the client expects to reach.
type routerTUN struct {
	ep     *channel.Endpoint
	mtu    int
	ctx    context.Context
	cancel context.CancelFunc
	events chan tun.Event

	closeOnce sync.Once
}

func newRouter(mtu int, maps ipMap) (*routerTUN, *routerEnv, error) {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	ep := channel.New(1024, uint32(mtu), "")
	cleanup := func() {
		ep.Close()
		s.Close()
	}
	if err := s.CreateNIC(1, ep); err != nil {
		cleanup()
		return nil, nil, fmt.Errorf("create NIC: %v", err)
	}
	if err := s.SetPromiscuousMode(1, true); err != nil {
		cleanup()
		return nil, nil, fmt.Errorf("promiscuous mode: %v", err)
	}
	if err := s.SetSpoofing(1, true); err != nil {
		cleanup()
		return nil, nil, fmt.Errorf("address spoofing: %v", err)
	}
	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: 1},
		{Destination: header.IPv6EmptySubnet, NIC: 1},
	})
	sack := tcpip.TCPSACKEnabled(true)
	if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, &sack); err != nil {
		cleanup()
		return nil, nil, fmt.Errorf("enable TCP SACK: %v", err)
	}

	tcpForwarder := tcp.NewForwarder(s, 0, 1024, func(r *tcp.ForwarderRequest) {
		forwardTCP(r, maps)
	})
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpForwarder.HandlePacket)
	udpForwarder := udp.NewForwarder(s, func(r *udp.ForwarderRequest) {
		forwardUDP(r, maps)
	})
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udpForwarder.HandlePacket)

	ctx, cancel := context.WithCancel(context.Background())
	events := make(chan tun.Event, 1)
	events <- tun.EventUp
	dev := &routerTUN{
		ep:     ep,
		mtu:    mtu,
		ctx:    ctx,
		cancel: cancel,
		events: events,
	}
	return dev, &routerEnv{stack: s, ep: ep}, nil
}

func (t *routerTUN) File() *os.File { return nil }

func (t *routerTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	pkt := t.ep.ReadContext(t.ctx)
	if pkt == nil {
		return 0, os.ErrClosed
	}
	defer pkt.DecRef()
	view := pkt.ToView()
	defer view.Release()
	n := copy(bufs[0][offset:], view.AsSlice())
	sizes[0] = n
	return 1, nil
}

func (t *routerTUN) Write(bufs [][]byte, offset int) (int, error) {
	for _, buf := range bufs {
		packet := buf[offset:]
		if len(packet) == 0 {
			continue
		}
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(packet)})
		switch packet[0] >> 4 {
		case 4:
			t.ep.InjectInbound(header.IPv4ProtocolNumber, pkt)
		case 6:
			t.ep.InjectInbound(header.IPv6ProtocolNumber, pkt)
		default:
			pkt.DecRef()
			return 0, fmt.Errorf("unknown IP version %d", packet[0]>>4)
		}
	}
	return len(bufs), nil
}

func (t *routerTUN) MTU() (int, error) { return t.mtu, nil }

func (t *routerTUN) Name() (string, error) { return "hermeswg-route", nil }

func (t *routerTUN) Events() <-chan tun.Event { return t.events }

func (t *routerTUN) Close() error {
	t.closeOnce.Do(func() {
		t.cancel()
		t.ep.Close()
		close(t.events)
	})
	return nil
}

func (t *routerTUN) BatchSize() int { return 1 }

func routeTarget(addr tcpip.Address, port uint16, maps ipMap) string {
	var ip netip.Addr
	switch addr.Len() {
	case 4:
		ip = netip.AddrFrom4(addr.As4())
	case 16:
		ip = netip.AddrFrom16(addr.As16()).Unmap()
	default:
		return ""
	}
	ip = maps.rewrite(ip)
	return net.JoinHostPort(ip.String(), strconv.Itoa(int(port)))
}

func forwardTCP(r *tcp.ForwarderRequest, maps ipMap) {
	id := r.ID()
	var wq waiter.Queue
	ep, err := r.CreateEndpoint(&wq)
	if err != nil {
		r.Complete(true)
		return
	}
	r.Complete(false)
	inner := gonet.NewTCPConn(&wq, ep)
	go func() {
		defer inner.Close()
		target := routeTarget(id.LocalAddress, id.LocalPort, maps)
		if target == "" {
			log.Printf("route TCP: invalid destination %v", id.LocalAddress)
			return
		}
		outer, err := net.DialTimeout("tcp", target, 10*time.Second)
		if err != nil {
			log.Printf("route TCP %s: %v", target, err)
			return
		}
		defer outer.Close()
		log.Printf("route TCP %s -> %s", inner.RemoteAddr(), target)
		bridge(inner, outer)
	}()
}

func forwardUDP(r *udp.ForwarderRequest, maps ipMap) {
	id := r.ID()
	var wq waiter.Queue
	ep, err := r.CreateEndpoint(&wq)
	if err != nil {
		return
	}
	inner := gonet.NewUDPConn(&wq, ep)
	go func() {
		defer inner.Close()
		target := routeTarget(id.LocalAddress, id.LocalPort, maps)
		if target == "" {
			log.Printf("route UDP: invalid destination %v", id.LocalAddress)
			return
		}
		outer, err := net.DialTimeout("udp", target, 5*time.Second)
		if err != nil {
			log.Printf("route UDP %s: %v", target, err)
			return
		}
		defer outer.Close()
		relayUDP(inner, outer)
	}()
}

// relayUDP forwards datagrams both ways until either side fails or no packet
// crosses the flow for udpFlowIdleTimeout.
func relayUDP(inner, outer net.Conn) {
	touch := func() {
		deadline := time.Now().Add(udpFlowIdleTimeout)
		_ = inner.SetReadDeadline(deadline)
		_ = outer.SetReadDeadline(deadline)
	}
	touch()
	var once sync.Once
	closeBoth := func() {
		once.Do(func() {
			inner.Close()
			outer.Close()
		})
	}
	done := make(chan struct{}, 2)
	pump := func(dst, src net.Conn) {
		defer func() { done <- struct{}{} }()
		buf := make([]byte, 65535)
		for {
			n, err := src.Read(buf)
			if err != nil {
				closeBoth()
				return
			}
			if _, err := dst.Write(buf[:n]); err != nil {
				closeBoth()
				return
			}
			touch()
		}
	}
	go pump(outer, inner)
	go pump(inner, outer)
	<-done
	closeBoth()
	<-done
}
