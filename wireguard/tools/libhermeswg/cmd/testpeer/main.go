// SPDX-License-Identifier: Apache-2.0

// Command testpeer is a user-space WireGuard server for manual testing of the
// app's WireGuard tunnel without root or a real VPN server. It listens on a
// UDP port, owns the tunnel address -address in its own network stack, and
// relays TCP connections to -address:<port> on to a service on this host:
//
//	go run ./cmd/testpeer -keys /tmp/testpeer.keys -forward 9119=127.0.0.1:9119
//
// -sink PORT serves an HTTP transfer sink inside the tunnel: POST /sink hashes
// the request body and returns {"bytes":N,"sha256":"..."}; GET /sink?bytes=N
// streams N pseudo-random bytes.
//
// With -route it instead acts as a full-tunnel router for a client whose
// AllowedIPs are 0.0.0.0/0: tunneled TCP and UDP flows are forwarded to the
// host network, rewriting destinations listed with repeatable -map FROM=TO
// (for example -map 10.0.2.2=127.0.0.1).
//
// It prints a wg-quick configuration for the client; the default endpoint host
// 10.0.2.2 is the development machine as seen from the Android emulator.
// With -keys, restarts keep the same keys, so the app's settings stay valid.
package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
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
	address := flag.String("address", "10.66.0.1", "this peer's tunnel address in normal mode")
	clientAddress := flag.String("client-address", "10.66.0.2", "tunnel address handed to the client")
	endpointHost := flag.String("endpoint-host", "10.0.2.2", "host the client dials (10.0.2.2 = emulator host)")
	forward := flag.String("forward", "9119=127.0.0.1:9119", "normal mode: port=host:port relays inside the tunnel, comma-separated")
	sinkPort := flag.Int("sink", 0, "serve the HTTP transfer sink on this tunnel TCP port (0 = off)")
	routeMode := flag.Bool("route", false, "act as a full-tunnel router for a client with AllowedIPs 0.0.0.0/0")
	maps := ipMap{}
	flag.Var(maps, "map", "route mode: rewrite destination IP FROM to host IP TO, FROM=TO (repeatable)")
	mtu := flag.Int("mtu", 1280, "tunnel MTU (written to the client config)")
	verbose := flag.Bool("v", false, "log every WireGuard event")
	keys := flag.String("keys", "", "file that keeps both private keys across restarts (created if missing)")
	flag.Usage = func() {
		out := flag.CommandLine.Output()
		fmt.Fprintln(out, "Usage: testpeer [flags]")
		fmt.Fprintln(out, "User-space WireGuard server for testing without root.")
		fmt.Fprintln(out, "Normal mode relays -forward rules and -sink on the peer's tunnel address.")
		fmt.Fprintln(out, "Router mode (-route) relays all tunneled TCP and UDP to the host, with optional -map.")
		fmt.Fprintln(out)
		flag.PrintDefaults()
	}
	flag.Parse()

	if *sinkPort < 0 || *sinkPort > 65535 {
		log.Fatalf("-sink %d: want a TCP port (0 = off)", *sinkPort)
	}
	if *mtu <= 0 || *mtu > 65535 {
		log.Fatalf("-mtu %d: want 1..65535", *mtu)
	}

	serverPrivate, clientPrivate := loadKeys(*keys)
	serverPublic, clientPublic := publicKey(serverPrivate), publicKey(clientPrivate)

	// stdout carries the client configuration; device logs go to stderr with the other logs.
	logger := &device.Logger{Verbosef: device.DiscardLogf, Errorf: log.New(os.Stderr, "testpeer: ERROR: ", log.LstdFlags).Printf}
	if *verbose {
		logger.Verbosef = log.New(os.Stderr, "testpeer: DEBUG: ", log.LstdFlags).Printf
	}
	var (
		tunDev tun.Device
		tnet   *netstack.Net
		router *routerEnv
	)
	if *routeMode {
		var err error
		tunDev, router, err = newRouter(*mtu, maps)
		if err != nil {
			log.Fatal(err)
		}
		defer router.Close()
	} else {
		var err error
		tunDev, tnet, err = netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr(*address)}, nil, *mtu)
		if err != nil {
			log.Fatal(err)
		}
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

	if *routeMode {
		log.Printf("router mode: forwarding tunneled TCP/UDP to the host network")
	} else {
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
	}

	if *sinkPort != 0 {
		var listener net.Listener
		if *routeMode {
			l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", *sinkPort))
			if err != nil {
				log.Fatalf("sink: %v", err)
			}
			listener = l
			log.Printf("serving transfer sink on host 127.0.0.1:%d", *sinkPort)
		} else {
			l, err := tnet.ListenTCPAddrPort(netip.AddrPortFrom(netip.MustParseAddr(*address), uint16(*sinkPort)))
			if err != nil {
				log.Fatalf("sink: %v", err)
			}
			listener = l
			log.Printf("serving transfer sink on %s:%d inside the tunnel", *address, *sinkPort)
		}
		srv := &http.Server{Handler: newSinkMux()}
		go func() {
			if err := srv.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("sink: %v", err)
			}
		}()
		defer srv.Close()
	}

	allowedIPs := *address + "/32"
	if *routeMode {
		allowedIPs = "0.0.0.0/0"
	}
	fmt.Printf(`# Hermes app WireGuard configuration (import in the WireGuard tunnel editor)
[Interface]
PrivateKey = %s
Address = %s/32
MTU = %d

[Peer]
PublicKey = %s
Endpoint = %s:%d
AllowedIPs = %s
`,
		base64.StdEncoding.EncodeToString(clientPrivate[:]), *clientAddress, *mtu,
		base64.StdEncoding.EncodeToString(serverPublic[:]), *endpointHost, *listenPort, allowedIPs,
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
			bridge(inner, outer)
		}()
	}
}

// bridge copies between a and b until both directions finish. Clean EOF
// propagates a half-close; a hard error tears down both sockets.
func bridge(a, b net.Conn) {
	done := make(chan struct{}, 2)
	pipe := func(dst, src net.Conn) {
		_, err := io.Copy(dst, src)
		if err == nil {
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
	go pipe(b, a)
	go pipe(a, b)
	<-done
	<-done
}

func newSinkMux() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/sink", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost:
			h := sha256.New()
			n, err := io.Copy(h, r.Body)
			if err != nil {
				http.Error(w, "read body", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, "{\"bytes\":%d,\"sha256\":\"%x\"}\n", n, h.Sum(nil))
		case http.MethodGet:
			n, err := strconv.ParseInt(r.URL.Query().Get("bytes"), 10, 64)
			if err != nil || n < 0 {
				http.Error(w, "bytes", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Length", strconv.FormatInt(n, 10))
			state := uint64(time.Now().UnixNano()) | 1
			buf := make([]byte, 64*1024)
			for n > 0 {
				chunk := int64(len(buf))
				if n < chunk {
					chunk = n
				}
				b := buf[:chunk]
				for i := range b {
					state ^= state << 13
					state ^= state >> 7
					state ^= state << 17
					b[i] = byte(state >> 24)
				}
				if _, err := w.Write(b); err != nil {
					return
				}
				n -= chunk
			}
		default:
			w.Header().Set("Allow", "GET, POST")
			http.Error(w, "method", http.StatusMethodNotAllowed)
		}
	})
	return mux
}
