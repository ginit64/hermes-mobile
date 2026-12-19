// SPDX-License-Identifier: Apache-2.0

// Command testpeer is a user-space WireGuard server for manual testing of the
// app's WireGuard tunnel without root or a real VPN server. It listens on a
// UDP port, owns the tunnel address -address in its own network stack, and
// relays TCP connections to -address:<port> on to a service on this host:
//
//	go run ./cmd/testpeer -keys /tmp/testpeer.keys -forward 9119=127.0.0.1:9119
//
// It prints a wg-quick configuration for the app; the default endpoint host
// 10.0.2.2 is the development machine as seen from the Android emulator.
// With -keys, restarts keep the same keys, so the app's settings stay valid.
package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"

	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

func publicKey(private [32]byte) [32]byte {
	pub, err := curve25519.X25519(private[:], curve25519.Basepoint)
	if err != nil {
		log.Fatal(err)
	}
	return [32]byte(pub)
}

func newPrivateKey() (private [32]byte) {
	if _, err := rand.Read(private[:]); err != nil {
		log.Fatal(err)
	}
	private[0] &= 248
	private[31] = (private[31] & 127) | 64
	return private
}

// loadKeys returns the server and client private keys stored in path (two
// base64 lines), creating the file on first use. An empty path means fresh keys.
func loadKeys(path string) (server, client [32]byte) {
	if path == "" {
		return newPrivateKey(), newPrivateKey()
	}
	if data, err := os.ReadFile(path); err == nil {
		lines := strings.Fields(string(data))
		if len(lines) == 2 {
			s, errS := base64.StdEncoding.DecodeString(lines[0])
			c, errC := base64.StdEncoding.DecodeString(lines[1])
			if errS == nil && errC == nil && len(s) == 32 && len(c) == 32 {
				return [32]byte(s), [32]byte(c)
			}
		}
		log.Fatalf("%s: expected two base64 private keys", path)
	}
	server, client = newPrivateKey(), newPrivateKey()
	text := base64.StdEncoding.EncodeToString(server[:]) + "\n" + base64.StdEncoding.EncodeToString(client[:]) + "\n"
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		log.Fatal(err)
	}
	return server, client
}

func main() {
	listenPort := flag.Int("listen-port", 51820, "UDP port for WireGuard")
	address := flag.String("address", "10.66.0.1", "this peer's tunnel address")
	clientAddress := flag.String("client-address", "10.66.0.2", "tunnel address handed to the app")
	endpointHost := flag.String("endpoint-host", "10.0.2.2", "host the app dials (10.0.2.2 = emulator host)")
	forward := flag.String("forward", "9119=127.0.0.1:9119", "port=host:port relays inside the tunnel, comma-separated")
	mtu := flag.Int("mtu", 1280, "tunnel MTU")
	verbose := flag.Bool("v", false, "log every WireGuard event")
	keys := flag.String("keys", "", "file that keeps both private keys across restarts (created if missing)")
	flag.Parse()

	serverPrivate, clientPrivate := loadKeys(*keys)
	serverPublic, clientPublic := publicKey(serverPrivate), publicKey(clientPrivate)

	logger := device.NewLogger(device.LogLevelError, "testpeer: ")
	if *verbose {
		logger = device.NewLogger(device.LogLevelVerbose, "testpeer: ")
	}
	tunDev, tnet, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr(*address)}, nil, *mtu)
	if err != nil {
		log.Fatal(err)
	}
	dev := device.NewDevice(tunDev, conn.NewDefaultBind(), logger)
	settings := fmt.Sprintf(
		"private_key=%s\nlisten_port=%d\npublic_key=%s\nallowed_ip=%s/32\n",
		hex.EncodeToString(serverPrivate[:]), *listenPort, hex.EncodeToString(clientPublic[:]), *clientAddress,
	)
	if err := dev.IpcSet(settings); err != nil {
		log.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		log.Fatal(err)
	}
	defer dev.Close()

	for _, rule := range strings.Split(*forward, ",") {
		portText, target, ok := strings.Cut(strings.TrimSpace(rule), "=")
		port, err := strconv.ParseUint(portText, 10, 16)
		if !ok || err != nil {
			log.Fatalf("bad -forward rule %q", rule)
		}
		listener, err := tnet.ListenTCPAddrPort(netip.AddrPortFrom(netip.MustParseAddr(*address), uint16(port)))
		if err != nil {
			log.Fatal(err)
		}
		log.Printf("relaying %s:%d inside the tunnel to %s", *address, port, target)
		go relay(listener, target)
	}

	fmt.Printf(`# Hermes app WireGuard configuration (import in the WireGuard tunnel editor)
[Interface]
PrivateKey = %s
Address = %s/32
MTU = %d

[Peer]
PublicKey = %s
Endpoint = %s:%d
AllowedIPs = %s/32
`,
		base64.StdEncoding.EncodeToString(clientPrivate[:]), *clientAddress, *mtu,
		base64.StdEncoding.EncodeToString(serverPublic[:]), *endpointHost, *listenPort, *address,
	)

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt)
	<-stop
}

func relay(listener net.Listener, target string) {
	for {
		inner, err := listener.Accept()
		if err != nil {
			return
		}
		go func() {
			defer inner.Close()
			outer, err := net.Dial("tcp", target)
			if err != nil {
				log.Printf("dial %s: %v", target, err)
				return
			}
			defer outer.Close()
			log.Printf("tunnel connection %s -> %s", inner.RemoteAddr(), target)
			done := make(chan struct{}, 2)
			go func() { _, _ = io.Copy(outer, inner); done <- struct{}{} }()
			go func() { _, _ = io.Copy(inner, outer); done <- struct{}{} }()
			<-done
		}()
	}
}
