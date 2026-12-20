# WireGuard tunnel

The WireGuard tunnel runs inside the app: wireguard-go and gVisor's netstack are linked into `libhermeswg.so` (`wireguard/`, JNI glue over the `wireguard/tools/wgtunnel` submodule). It does not use Android's `VpnService`, so it works while another app holds the device VPN. The dashboard URL keeps the address the dashboard has inside the WireGuard network. Only the TCP socket is moved to a loopback forward, the same way as the SSH tunnel.

Every loopback forward (WireGuard and SSH) only relays connections that start with its per-start 32-byte secret, which the app's routing socket sends first. Other apps on the device can connect to the port but get nothing.

The MTU is automatic unless the configuration sets one: packets inside the tunnel are kept 80 bytes below the active network's MTU (another VPN's 1280 gives 1200), never above 1280, and never below 1280 when the tunnel carries IPv6.

## Native library checks

    cd wireguard/tools/wgtunnel
    go test -race ./...

These tests run two user-space peers on loopback. They cover the forward secret, the connection cap, teardown on errors, probe classification (no handshake, dashboard refused, name not resolved), forward status, duplicate addresses, shutdown, UDP forwarding (both ways, multiple sources, idle expiry, session cap), wg-quick config parsing, and public keys against `wg pubkey`.

`app/src/androidTest/.../WireGuardNativeDeviceTest` loads the real library on a device. It catches missing ABIs, JNI name drift, and 16 KB page-size load failures. With instrumentation arguments it also pushes 8 MiB through a real device to `testpeer -sink` (see below).

## Emulator walkthrough

You need no root and no real VPN server. `cmd/testpeer` (in the `wireguard/tools/wgtunnel` submodule) is a user-space WireGuard server; it writes the client's wg-quick file to stdout and logs to stderr. Run `git submodule update --init --recursive` first if the submodule is not checked out.

1. Start an emulator. `nix develop .#emulator` provides one with an Android 17 image that uses 16 KB pages:

       avdmanager create avd -n hermes-wg -k "system-images;android-37.1;google_apis_ps16k;x86_64" -d pixel_8
       emulator -avd hermes-wg -no-snapshot

2. Start a gated Hermes gateway on the development machine whose Webapp is only reachable through WireGuard. With a self-hosted OIDC provider, `~/.hermes/config.yaml` looks like:

       webapp: { enabled: true, host: 127.0.0.1, port: 9120, public_url: "http://10.66.0.1:9120" }
       dashboard: { oauth: { provider: self-hosted, self_hosted: { issuer: "http://127.0.0.1:5556", client_id: "hermes-mobile-test" } } }

   Run any OIDC identity provider on `127.0.0.1:5556` with redirect URI `http://10.66.0.1:9120/auth/callback`, then `hermes gateway run`. `adb reverse tcp:5556 tcp:5556` lets the emulator's sign-in window reach the provider.
3. Start the Hermes peer and push its configuration:

       cd wireguard/tools/wgtunnel
       go run ./cmd/testpeer -keys /tmp/testpeer.keys -forward 9120=127.0.0.1:9120 -sink 9300 > /tmp/hermes-wg.conf &
       adb push /tmp/hermes-wg.conf /sdcard/Download/

4. Put the whole emulator behind another VPN, like the phone it stands in for. A second `testpeer` in router mode is a full-tunnel VPN server with wireguard-android's default MTU:

       go run ./cmd/testpeer -route -keys /tmp/router.keys -listen-port 51821 -address 10.77.0.1 \
         -client-address 10.77.0.2 -mtu 1280 -map 10.0.2.2=127.0.0.1 > /tmp/router-wg.conf &
       adb push /tmp/router-wg.conf /sdcard/Download/

   Import `router-wg.conf` in the official WireGuard app and turn it on. `adb shell dumpsys vpn_management` names `com.wireguard.android`, and `adb shell ip link` shows `tun0` with MTU 1280.
5. In Hermes, open **Auth Login**, set the URL to `http://10.66.0.1:9120`, open **WireGuard tunnel**, choose **Import file…**, and save. Expect **Tunnel up on 127.0.0.1:<port>** and "Packets inside the tunnel on this network: 1200 bytes".
6. Tap **Sign in with Self-Hosted OIDC**. An in-app window opens (not a Custom Tab), shows the provider's form, and closes itself once the gateway hands the code to the app. Config and chat then load through the tunnel.
7. Check that other apps cannot use the forward: `adb shell` connects as another user, so this must print nothing:

       printf 'GET / HTTP/1.1\r\nHost: 10.66.0.1:9120\r\n\r\n' | adb shell toybox nc -w 5 127.0.0.1 <port>

8. Measure a large upload through both tunnels (clear the app's data first, so the app's own tunnel does not share the test's key):

       adb shell pm clear com.m57.hermescontrol.dev
       adb shell am instrument -w -e class com.m57.hermescontrol.data.tunnel.WireGuardNativeDeviceTest#sinkTransferThroughRealDevice \
         -e wgConfig "$(base64 -w0 /tmp/hermes-wg.conf)" -e wgSinkUrl http://10.66.0.1:9300 -e wgMtu 1200 \
         com.m57.hermescontrol.dev.test/androidx.test.runner.AndroidJUnitRunner

9. Check failure: stop the Hermes peer and relaunch Hermes. The editor reports "no handshake with the peer" and the app does not fall back to a direct connection. Restart the peer with the same `-keys` file and the tunnel recovers.
