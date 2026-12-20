// SPDX-License-Identifier: Apache-2.0

//go:build android

// Command libhermeswg is the c-shared library behind
// com.m57.hermescontrol.wireguard.WireGuardNative. jni.c adapts the JNI calls
// to the exports below; every handle names one running [tunnel.Tunnel].
package main

// #cgo LDFLAGS: -llog
// #include <android/log.h>
// #include <stdlib.h>
import "C"

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"

	"github.com/ginit64/wgtunnel/tunnel"
)

const logTag = "Hermes/WireGuard"

type androidLogger C.int

func (level androidLogger) Printf(format string, args ...any) {
	tag := C.CString(logTag)
	message := C.CString(fmt.Sprintf(format, args...))
	C.__android_log_write(C.int(level), tag, message)
	C.free(unsafe.Pointer(message))
	C.free(unsafe.Pointer(tag))
}

var (
	handlesMu  sync.Mutex
	handles    = map[int32]*tunnel.Tunnel{}
	nextHandle int32
)

func lookup(handle int32) *tunnel.Tunnel {
	handlesMu.Lock()
	defer handlesMu.Unlock()
	return handles[handle]
}

func parseAddrs(list string) ([]netip.Addr, error) {
	if strings.TrimSpace(list) == "" {
		return nil, nil
	}
	var addrs []netip.Addr
	for _, field := range strings.Split(list, ",") {
		field = strings.TrimSpace(field)
		if field == "" {
			return nil, fmt.Errorf("empty address in %q", list)
		}
		addr, err := netip.ParseAddr(field)
		if err != nil {
			return nil, err
		}
		addrs = append(addrs, addr)
	}
	return addrs, nil
}

// hwgStart configures and starts a device. Returns a handle, or -1.
//
//export hwgStart
func hwgStart(settings string, addresses string, dns string, mtu int32) int32 {
	logger := &device.Logger{
		Verbosef: androidLogger(C.ANDROID_LOG_DEBUG).Printf,
		Errorf:   androidLogger(C.ANDROID_LOG_ERROR).Printf,
	}
	addrs, err := parseAddrs(addresses)
	if err != nil {
		logger.Errorf("interface address: %v", err)
		return -1
	}
	dnsAddrs, err := parseAddrs(dns)
	if err != nil {
		logger.Errorf("DNS address: %v", err)
		return -1
	}
	t, err := tunnel.Start(settings, addrs, dnsAddrs, int(mtu), conn.NewDefaultBind(), logger)
	if err != nil {
		logger.Errorf("start: %v", err)
		return -1
	}

	handlesMu.Lock()
	defer handlesMu.Unlock()
	// Never reuse a handle: a late hwgStop for a closed tunnel must not reach a newer one.
	handle := nextHandle
	nextHandle++
	handles[handle] = t
	return handle
}

// hwgForward opens a loopback forward to target. secret must be 32 bytes.
// Returns the local port, or -1.
//
//export hwgForward
func hwgForward(handle int32, target string, secret *byte, secretLen int32) int32 {
	t := lookup(handle)
	if t == nil {
		return -1
	}
	if secret == nil || secretLen != tunnel.ForwardSecretSize {
		return -1
	}
	key := make([]byte, secretLen)
	copy(key, unsafe.Slice(secret, int(secretLen)))
	// target points into JNI-owned memory that is released after this call.
	port, err := t.Forward(strings.Clone(target), key)
	if err != nil {
		androidLogger(C.ANDROID_LOG_ERROR).Printf("forward: %v", err)
		return -1
	}
	return int32(port)
}

// hwgForwardStatus reports the dial state of the forward listening on
// localPort. Returns a tunnel.ForwardStatus, or -1.
//
//export hwgForwardStatus
func hwgForwardStatus(handle int32, localPort int32) int32 {
	t := lookup(handle)
	if t == nil {
		return -1
	}
	return int32(t.ForwardStatus(int(localPort)))
}

// hwgProbe dials target once through the tunnel. Returns a tunnel.ProbeResult, or -1.
//
//export hwgProbe
func hwgProbe(handle int32, target string, timeoutMs int32) int32 {
	t := lookup(handle)
	if t == nil {
		return -1
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutMs)*time.Millisecond)
	defer cancel()
	// target points into JNI-owned memory that is released after this call.
	return int32(t.Probe(ctx, strings.Clone(target)))
}

// hwgLastHandshake returns the newest handshake as Unix seconds, 0 for none, or -1.
//
//export hwgLastHandshake
func hwgLastHandshake(handle int32) int64 {
	t := lookup(handle)
	if t == nil {
		return -1
	}
	return t.LastHandshake()
}

// hwgBindUpdate reopens the device's UDP sockets. Returns 0, or -1.
//
//export hwgBindUpdate
func hwgBindUpdate(handle int32) int32 {
	t := lookup(handle)
	if t == nil {
		return -1
	}
	if err := t.BindUpdate(); err != nil {
		androidLogger(C.ANDROID_LOG_ERROR).Printf("bind update: %v", err)
		return -1
	}
	return 0
}

// hwgStop closes the device and its forwards. Unknown handles are ignored.
//
//export hwgStop
func hwgStop(handle int32) {
	handlesMu.Lock()
	t := handles[handle]
	delete(handles, handle)
	handlesMu.Unlock()
	if t != nil {
		t.Close()
	}
}

// hwgGeneratePrivateKey returns a new base64 private key (caller frees), or NULL.
//
//export hwgGeneratePrivateKey
func hwgGeneratePrivateKey() *C.char {
	key, err := tunnel.GeneratePrivateKey()
	if err != nil {
		return nil
	}
	return C.CString(base64.StdEncoding.EncodeToString(key[:]))
}

// hwgPublicKey derives the base64 public key for a base64 private key (caller frees), or NULL.
//
//export hwgPublicKey
func hwgPublicKey(privateKey string) *C.char {
	decoded, err := base64.StdEncoding.DecodeString(privateKey)
	if err != nil || len(decoded) != 32 {
		return nil
	}
	public, err := tunnel.PublicKey([32]byte(decoded))
	if err != nil {
		return nil
	}
	return C.CString(base64.StdEncoding.EncodeToString(public[:]))
}

func main() {}
