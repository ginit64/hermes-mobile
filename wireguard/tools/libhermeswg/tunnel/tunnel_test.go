// SPDX-License-Identifier: Apache-2.0

package tunnel

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
)

var (
	clientAddr = netip.MustParseAddr("10.99.0.2")
	serverAddr = netip.MustParseAddr("10.99.0.1")
)

func testLogger(t *testing.T) *device.Logger {
	return &device.Logger{Verbosef: device.DiscardLogf, Errorf: t.Logf}
}

func keyPair(t *testing.T) (private, public [32]byte) {
	t.Helper()
	private, err := GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	public, err = PublicKey(private)
	if err != nil {
		t.Fatal(err)
	}
	return private, public
}

// server is the far side: a plain Tunnel listening on a UDP port, with a TCP
// service inside its network stack.
type server struct {
	tunnel *Tunnel
	port   int
}

func startServer(t *testing.T, serverPrivate, clientPublic [32]byte) *server {
	t.Helper()
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	port := udp.LocalAddr().(*net.UDPAddr).Port
	udp.Close()

	settings := fmt.Sprintf(
		"private_key=%s\nlisten_port=%d\npublic_key=%s\nallowed_ip=%s/32\n",
		hex.EncodeToString(serverPrivate[:]), port, hex.EncodeToString(clientPublic[:]), clientAddr,
	)
	tun, err := Start(settings, []netip.Addr{serverAddr}, nil, 1280, conn.NewDefaultBind(), testLogger(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tun.Close)
	return &server{tunnel: tun, port: port}
}

func (s *server) serveHTTP(t *testing.T, port uint16, body string) {
	t.Helper()
	listener, err := s.tunnel.net.ListenTCPAddrPort(netip.AddrPortFrom(serverAddr, port))
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, body)
	})}
	go func() { _ = srv.Serve(listener) }()
	t.Cleanup(func() { _ = srv.Close() })
}

func startClient(t *testing.T, clientPrivate, serverPublic [32]byte, endpointPort int) *Tunnel {
	t.Helper()
	settings := fmt.Sprintf(
		"private_key=%s\npublic_key=%s\nendpoint=127.0.0.1:%d\nallowed_ip=0.0.0.0/0\n",
		hex.EncodeToString(clientPrivate[:]), hex.EncodeToString(serverPublic[:]), endpointPort,
	)
	tun, err := Start(settings, []netip.Addr{clientAddr}, nil, 1280, conn.NewDefaultBind(), testLogger(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tun.Close)
	return tun
}

func get(t *testing.T, port int) string {
	t.Helper()
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/", port))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func TestForwardCarriesHTTPThroughTunnel(t *testing.T) {
	serverPrivate, serverPublic := keyPair(t)
	clientPrivate, clientPublic := keyPair(t)
	srv := startServer(t, serverPrivate, clientPublic)
	srv.serveHTTP(t, 9120, "hermes dashboard")
	client := startClient(t, clientPrivate, serverPublic, srv.port)

	if client.LastHandshake() != 0 {
		t.Fatal("handshake before any traffic")
	}
	port, err := client.Forward(fmt.Sprintf("%s:9120", serverAddr))
	if err != nil {
		t.Fatal(err)
	}
	if body := get(t, port); body != "hermes dashboard" {
		t.Fatalf("body = %q", body)
	}
	if client.LastHandshake() == 0 {
		t.Fatal("no handshake recorded after traffic")
	}

	// Many concurrent connections share one forward.
	errs := make(chan error, 8)
	for range 8 {
		go func() {
			c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
			if err != nil {
				errs <- err
				return
			}
			defer c.Close()
			_, _ = io.WriteString(c, "GET / HTTP/1.0\r\n\r\n")
			reply, err := io.ReadAll(bufio.NewReader(c))
			if err == nil && !strings.HasSuffix(string(reply), "hermes dashboard") {
				err = fmt.Errorf("reply %q", reply)
			}
			errs <- err
		}()
	}
	for range 8 {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
}

func TestProbeClassifiesFailures(t *testing.T) {
	serverPrivate, serverPublic := keyPair(t)
	clientPrivate, clientPublic := keyPair(t)
	srv := startServer(t, serverPrivate, clientPublic)
	srv.serveHTTP(t, 9120, "ok")
	client := startClient(t, clientPrivate, serverPublic, srv.port)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if got := client.Probe(ctx, fmt.Sprintf("%s:9120", serverAddr)); got != ProbeOK {
		t.Fatalf("open port: %v", got)
	}
	// Nothing listens on 9121: the peer answers, the target refuses.
	if got := client.Probe(ctx, fmt.Sprintf("%s:9121", serverAddr)); got != ProbeTargetUnreachable {
		t.Fatalf("closed port: %v", got)
	}

	// A client whose key the server does not know never completes a handshake.
	strangerPrivate, _ := keyPair(t)
	stranger := startClient(t, strangerPrivate, serverPublic, srv.port)
	short, cancelShort := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelShort()
	if got := stranger.Probe(short, fmt.Sprintf("%s:9120", serverAddr)); got != ProbeNoHandshake {
		t.Fatalf("unknown key: %v", got)
	}
}

func TestCloseStopsForwards(t *testing.T) {
	serverPrivate, serverPublic := keyPair(t)
	clientPrivate, clientPublic := keyPair(t)
	srv := startServer(t, serverPrivate, clientPublic)
	srv.serveHTTP(t, 9120, "ok")
	client := startClient(t, clientPrivate, serverPublic, srv.port)

	port, err := client.Forward(fmt.Sprintf("%s:9120", serverAddr))
	if err != nil {
		t.Fatal(err)
	}
	get(t, port)
	client.Close()
	client.Close() // idempotent

	if c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second); err == nil {
		c.Close()
		t.Fatal("forward still listening after Close")
	}
	if _, err := client.Forward(fmt.Sprintf("%s:9120", serverAddr)); err == nil {
		t.Fatal("Forward succeeded on a closed tunnel")
	}
}

func TestPublicKeyMatchesWireGuardTools(t *testing.T) {
	// Pair from wg(8): `echo <private> | wg pubkey`.
	private := mustKey(t, "EGzmn9I/pr4kYXTHN3LVpLN8mD2QpeWJD6Qma6MHnnY=")
	want := "PmueBw7TgiHDyTijvYry7w1ImKcx0pL8gZ7o/5pOXFA="
	public, err := PublicKey(private)
	if err != nil {
		t.Fatal(err)
	}
	if got := encodeKey(public); got != want {
		t.Fatalf("public key = %s, want %s", got, want)
	}
}

func mustKey(t *testing.T, text string) [32]byte {
	t.Helper()
	decoded, err := base64.StdEncoding.DecodeString(text)
	if err != nil || len(decoded) != 32 {
		t.Fatalf("bad key %q", text)
	}
	return [32]byte(decoded)
}

func encodeKey(key [32]byte) string {
	return base64.StdEncoding.EncodeToString(key[:])
}
