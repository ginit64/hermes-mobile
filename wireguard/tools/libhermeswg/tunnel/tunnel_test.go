// SPDX-License-Identifier: Apache-2.0

package tunnel

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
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

func testSecret(t *testing.T) []byte {
	t.Helper()
	secret := make([]byte, ForwardSecretSize)
	if _, err := rand.Read(secret); err != nil {
		t.Fatal(err)
	}
	return secret
}

func reserveUDPPort(t *testing.T) int {
	t.Helper()
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	port := udp.LocalAddr().(*net.UDPAddr).Port
	udp.Close()
	return port
}

// server is the far side: a plain Tunnel listening on a UDP port, with a TCP
// service inside its network stack.
type server struct {
	tunnel *Tunnel
	port   int
}

func startServer(t *testing.T, serverPrivate, clientPublic [32]byte) *server {
	t.Helper()
	return startServerAt(t, serverPrivate, clientPublic, reserveUDPPort(t))
}

func startServerAt(t *testing.T, serverPrivate, clientPublic [32]byte, port int) *server {
	t.Helper()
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

type acceptCounter struct {
	listener net.Listener
	count    atomic.Int32
	mu       sync.Mutex
	conns    []net.Conn
}

func (s *server) countAccepts(t *testing.T, port uint16) *acceptCounter {
	t.Helper()
	listener, err := s.tunnel.net.ListenTCPAddrPort(netip.AddrPortFrom(serverAddr, port))
	if err != nil {
		t.Fatal(err)
	}
	ac := &acceptCounter{listener: listener}
	go func() {
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			ac.mu.Lock()
			ac.conns = append(ac.conns, c)
			ac.mu.Unlock()
			ac.count.Add(1)
		}
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		ac.closeAll()
	})
	return ac
}

func (ac *acceptCounter) closeAll() {
	ac.mu.Lock()
	conns := ac.conns
	ac.conns = nil
	ac.mu.Unlock()
	for _, c := range conns {
		c.Close()
	}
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

func dialForward(port int, secret []byte, timeout time.Duration) (net.Conn, error) {
	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), timeout)
	if err != nil {
		return nil, err
	}
	if _, err := c.Write(secret); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

func get(t *testing.T, port int, secret []byte) string {
	t.Helper()
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var dialer net.Dialer
			c, err := dialer.DialContext(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", port))
			if err != nil {
				return nil, err
			}
			if _, err := c.Write(secret); err != nil {
				c.Close()
				return nil, err
			}
			return c, nil
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Timeout: 10 * time.Second, Transport: transport}
	resp, err := client.Get("http://127.0.0.1/")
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

func waitFor(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestForwardCarriesHTTPThroughTunnel(t *testing.T) {
	serverPrivate, serverPublic := keyPair(t)
	clientPrivate, clientPublic := keyPair(t)
	srv := startServer(t, serverPrivate, clientPublic)
	srv.serveHTTP(t, 9120, "hermes dashboard")
	client := startClient(t, clientPrivate, serverPublic, srv.port)
	secret := testSecret(t)

	if client.LastHandshake() != 0 {
		t.Fatal("handshake before any traffic")
	}
	port, err := client.Forward(fmt.Sprintf("%s:9120", serverAddr), secret)
	if err != nil {
		t.Fatal(err)
	}
	if body := get(t, port, secret); body != "hermes dashboard" {
		t.Fatalf("body = %q", body)
	}
	if client.LastHandshake() == 0 {
		t.Fatal("no handshake recorded after traffic")
	}

	// Many concurrent connections share one forward.
	errs := make(chan error, 8)
	for range 8 {
		go func() {
			c, err := dialForward(port, secret, 10*time.Second)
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

func TestForwardRequiresSecretBeforeDialing(t *testing.T) {
	serverPrivate, serverPublic := keyPair(t)
	clientPrivate, clientPublic := keyPair(t)
	srv := startServer(t, serverPrivate, clientPublic)
	accepts := srv.countAccepts(t, 9130)
	client := startClient(t, clientPrivate, serverPublic, srv.port)
	secret := testSecret(t)
	port, err := client.Forward(fmt.Sprintf("%s:9130", serverAddr), secret)
	if err != nil {
		t.Fatal(err)
	}
	addr := fmt.Sprintf("127.0.0.1:%d", port)

	// Missing secret: connect and immediately close.
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()

	// Short secret: fewer than 32 bytes, then close.
	c, err = net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c.Write(secret[:16])
	c.Close()

	// Wrong secret: 32 bytes that do not match; the forward must close it.
	wrong := append([]byte(nil), secret...)
	wrong[0] ^= 0xff
	c, err = net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write(wrong); err != nil {
		c.Close()
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	var one [1]byte
	if n, err := c.Read(one[:]); err == nil || n > 0 {
		c.Close()
		t.Fatalf("wrong secret was not refused: read %d, %v", n, err)
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		c.Close()
		t.Fatalf("wrong secret connection stayed open")
	}
	c.Close()

	time.Sleep(200 * time.Millisecond)
	if got := accepts.count.Load(); got != 0 {
		t.Fatalf("unauthorized connections dialed onward %d times", got)
	}

	// Control: the correct secret does reach the server.
	c, err = dialForward(port, secret, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	waitFor(t, 2*time.Second, "authorized dial", func() bool { return accepts.count.Load() == 1 })
}

func TestForwardCapsConcurrentConnections(t *testing.T) {
	serverPrivate, serverPublic := keyPair(t)
	clientPrivate, clientPublic := keyPair(t)
	srv := startServer(t, serverPrivate, clientPublic)
	accepts := srv.countAccepts(t, 9131)
	client := startClient(t, clientPrivate, serverPublic, srv.port)
	secret := testSecret(t)
	port, err := client.Forward(fmt.Sprintf("%s:9131", serverAddr), secret)
	if err != nil {
		t.Fatal(err)
	}
	addr := fmt.Sprintf("127.0.0.1:%d", port)

	const total = maxForwardConns + 6
	conns := make([]net.Conn, total)
	writeErrs := make([]error, total)
	var wg sync.WaitGroup
	for i := range total {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			c, err := net.DialTimeout("tcp", addr, 5*time.Second)
			if err != nil {
				writeErrs[i] = err
				return
			}
			conns[i] = c
			_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if _, err := c.Write(secret); err != nil {
				writeErrs[i] = err
			}
		}(i)
	}
	wg.Wait()
	defer func() {
		for _, c := range conns {
			if c != nil {
				c.Close()
			}
		}
	}()
	waitFor(t, 5*time.Second, "64 accepted tunnel connections", func() bool {
		return accepts.count.Load() >= maxForwardConns
	})
	time.Sleep(200 * time.Millisecond)
	if got := accepts.count.Load(); got != maxForwardConns {
		t.Fatalf("accepted %d connections, want %d", got, maxForwardConns)
	}

	type readOutcome struct {
		index   int
		n       int
		err     error
		timeout bool
	}
	outcomes := make(chan readOutcome, total)
	for i, c := range conns {
		if c == nil {
			t.Fatalf("dial %d failed: %v", i, writeErrs[i])
		}
		if writeErrs[i] != nil {
			continue
		}
		go func(i int, c net.Conn) {
			_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
			var one [1]byte
			n, err := c.Read(one[:])
			ne, ok := err.(net.Error)
			outcomes <- readOutcome{index: i, n: n, err: err, timeout: ok && ne.Timeout()}
		}(i, c)
	}
	admitted := 0
	rejected := 0
	for i := range conns {
		if conns[i] == nil {
			continue
		}
		if writeErrs[i] != nil {
			rejected++
			continue
		}
		out := <-outcomes
		if out.n > 0 {
			t.Fatalf("connection %d unexpectedly read %d bytes", out.index, out.n)
		}
		if out.timeout {
			admitted++
		} else {
			rejected++
		}
	}
	if admitted != maxForwardConns || rejected != total-maxForwardConns {
		t.Fatalf("admitted = %d, rejected = %d; want %d and %d", admitted, rejected, maxForwardConns, total-maxForwardConns)
	}

	for _, c := range conns {
		if c != nil {
			c.Close()
		}
	}
	accepts.closeAll()

	// Slots are released after the cap is hit, so the forward serves again.
	var control net.Conn
	deadline := time.Now().Add(5 * time.Second)
	for control == nil {
		if time.Now().After(deadline) {
			t.Fatal("forward did not serve again after connections closed")
		}
		c, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			time.Sleep(20 * time.Millisecond)
			continue
		}
		_, _ = c.Write(secret)
		acceptedDeadline := time.Now().Add(500 * time.Millisecond)
		for time.Now().Before(acceptedDeadline) {
			if accepts.count.Load() > maxForwardConns {
				control = c
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if control == nil {
			c.Close()
			time.Sleep(20 * time.Millisecond)
		}
	}
	control.Close()
}

type readErrorConn struct {
	net.Conn
	err error
}

func (c readErrorConn) Read([]byte) (int, error) {
	return 0, c.err
}

func TestRelayHardErrorClosesBothSides(t *testing.T) {
	localApp, localRelay := net.Pipe()
	remoteApp, remoteRelay := net.Pipe()
	defer localApp.Close()
	defer remoteApp.Close()
	defer localRelay.Close()
	defer remoteRelay.Close()

	done := make(chan struct{})
	go func() {
		relayConns(readErrorConn{Conn: localRelay, err: errors.New("boom")}, remoteRelay)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("relay hung after hard error")
	}
	for name, c := range map[string]net.Conn{"local": localApp, "remote": remoteApp} {
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		var one [1]byte
		if _, err := c.Read(one[:]); err == nil {
			t.Fatalf("%s stayed open", name)
		} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
			t.Fatalf("%s was not torn down", name)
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

func TestProbeReportsUnresolvedTargetBeforeHandshake(t *testing.T) {
	serverPrivate, serverPublic := keyPair(t)
	clientPrivate, clientPublic := keyPair(t)
	srv := startServer(t, serverPrivate, clientPublic)
	// No tunnel DNS is configured, and this client has never completed a handshake.
	client := startClient(t, clientPrivate, serverPublic, srv.port)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if got := client.Probe(ctx, "dashboard.invalid:9120"); got != ProbeTargetUnresolved {
		t.Fatalf("unresolved name: %v", got)
	}
}

func TestDuplicateInterfaceAddresses(t *testing.T) {
	serverPrivate, serverPublic := keyPair(t)
	clientPrivate, clientPublic := keyPair(t)
	port := reserveUDPPort(t)
	settings := fmt.Sprintf(
		"private_key=%s\nlisten_port=%d\npublic_key=%s\nallowed_ip=%s/32\n",
		hex.EncodeToString(serverPrivate[:]), port, hex.EncodeToString(clientPublic[:]), clientAddr,
	)
	dup := netip.MustParseAddr("::ffff:10.99.0.1")
	serverTun, err := Start(
		settings,
		[]netip.Addr{serverAddr, serverAddr, dup},
		nil,
		1280,
		conn.NewDefaultBind(),
		testLogger(t),
	)
	if err != nil {
		t.Fatalf("duplicate interface addresses rejected: %v", err)
	}
	t.Cleanup(serverTun.Close)
	srv := &server{tunnel: serverTun, port: port}
	srv.serveHTTP(t, 9120, "duplicate ok")
	client := startClient(t, clientPrivate, serverPublic, port)
	secret := testSecret(t)
	clientPort, err := client.Forward(fmt.Sprintf("%s:9120", serverAddr), secret)
	if err != nil {
		t.Fatal(err)
	}
	if body := get(t, clientPort, secret); body != "duplicate ok" {
		t.Fatalf("body = %q", body)
	}

	invalidSettings := fmt.Sprintf(
		"private_key=%s\npublic_key=%s\nallowed_ip=%s/32\n",
		hex.EncodeToString(serverPrivate[:]), hex.EncodeToString(clientPublic[:]), clientAddr,
	)
	if _, err := Start(invalidSettings, nil, nil, 1280, conn.NewDefaultBind(), testLogger(t)); err == nil {
		t.Fatal("empty interface address list accepted")
	}
	if _, err := Start(
		invalidSettings,
		[]netip.Addr{serverAddr, {}},
		nil,
		1280,
		conn.NewDefaultBind(),
		testLogger(t),
	); err == nil {
		t.Fatal("mixed-invalid interface address list accepted")
	}
	if _, err := Start(
		invalidSettings,
		[]netip.Addr{serverAddr},
		[]netip.Addr{netip.MustParseAddr("1.1.1.1"), {}},
		1280,
		conn.NewDefaultBind(),
		testLogger(t),
	); err == nil {
		t.Fatal("mixed-invalid DNS list accepted")
	}
}

func TestForwardStatusTransitions(t *testing.T) {
	serverPrivate, serverPublic := keyPair(t)
	clientPrivate, clientPublic := keyPair(t)
	port := reserveUDPPort(t)
	secret := testSecret(t)

	// Peer is down while the client starts.
	client := startClient(t, clientPrivate, serverPublic, port)
	client.dialTimeout = time.Second
	forwardPort, err := client.Forward(fmt.Sprintf("%s:9120", serverAddr), secret)
	if err != nil {
		t.Fatal(err)
	}
	if got := client.ForwardStatus(forwardPort); got != ForwardOK {
		t.Fatalf("initial status = %v", got)
	}
	if got := client.ForwardStatus(forwardPort + 1); got != -1 {
		t.Fatalf("unknown port status = %v", got)
	}

	// A failed dial with no handshake ever is reported as no-handshake.
	c, err := dialForward(forwardPort, secret, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	var one [1]byte
	if _, err := c.Read(one[:]); err == nil {
		c.Close()
		t.Fatal("failed dial connection stayed open")
	}
	c.Close()
	if got := client.ForwardStatus(forwardPort); got != ForwardNoHandshake {
		t.Fatalf("status while peer down = %v", got)
	}
	if client.LastHandshake() != 0 {
		t.Fatal("handshake recorded while peer was down")
	}

	// Peer comes back. The first failed handshake retries after the WireGuard
	// rekey timeout, so allow the recovery dial to wait for it.
	client.dialTimeout = 10 * time.Second
	srv := startServerAt(t, serverPrivate, clientPublic, port)
	srv.serveHTTP(t, 9120, "recovered")
	if body := get(t, forwardPort, secret); body != "recovered" {
		t.Fatalf("body after recovery = %q", body)
	}
	if got := client.ForwardStatus(forwardPort); got != ForwardOK {
		t.Fatalf("status after recovery = %v", got)
	}

	// With a live handshake, a failed dial blames the target.
	client.dialTimeout = time.Second
	srv.tunnel.Close()
	c, err = dialForward(forwardPort, secret, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Read(one[:]); err == nil {
		c.Close()
		t.Fatal("dial after peer stop stayed open")
	}
	c.Close()
	if got := client.ForwardStatus(forwardPort); got != ForwardTargetUnreachable {
		t.Fatalf("status with live handshake = %v", got)
	}
}

func TestCloseStopsForwards(t *testing.T) {
	serverPrivate, serverPublic := keyPair(t)
	clientPrivate, clientPublic := keyPair(t)
	srv := startServer(t, serverPrivate, clientPublic)
	srv.serveHTTP(t, 9120, "ok")
	client := startClient(t, clientPrivate, serverPublic, srv.port)
	secret := testSecret(t)

	port, err := client.Forward(fmt.Sprintf("%s:9120", serverAddr), secret)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Forward(fmt.Sprintf("%s:9120", serverAddr), make([]byte, ForwardSecretSize-1)); err == nil {
		t.Fatal("Forward accepted a short secret")
	}
	get(t, port, secret)
	client.Close()
	client.Close() // idempotent

	if c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second); err == nil {
		c.Close()
		t.Fatal("forward still listening after Close")
	}
	if _, err := client.Forward(fmt.Sprintf("%s:9120", serverAddr), secret); err == nil {
		t.Fatal("Forward succeeded on a closed tunnel")
	}
	if got := client.ForwardStatus(port); got != -1 {
		t.Fatalf("status after Close = %v", got)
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
