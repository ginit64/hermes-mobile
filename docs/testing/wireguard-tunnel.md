# WireGuard tunnel

The WireGuard tunnel runs inside the app: wireguard-go and gVisor's netstack are linked into `libhermeswg.so` (`wireguard/`). It does not use Android's `VpnService`, so it works while another app holds the device VPN. The dashboard URL keeps the address the dashboard has inside the WireGuard network. Only the TCP socket is moved to a loopback forward, the same way as the SSH tunnel.

## Native library checks

    cd wireguard/tools/libhermeswg
    go test -race ./tunnel/

These tests run two user-space peers on loopback. They cover HTTP through a forward, concurrent connections, probe classification (no handshake vs. dashboard refused), shutdown, and public keys against `wg pubkey`.

`app/src/androidTest/.../WireGuardNativeDeviceTest` loads the real library on a device. It catches missing ABIs, JNI name drift, and 16 KB page-size load failures.

## Emulator walkthrough

You need no root and no real VPN server. `cmd/testpeer` is a user-space WireGuard server. It relays TCP from inside the tunnel to a service on the development machine.

1. Start an emulator. `nix develop .#emulator` provides one with an Android 17 image that uses 16 KB pages:

       avdmanager create avd -n hermes-wg -k "system-images;android-37.1;google_apis_ps16k;x86_64" -d pixel_8
       emulator -avd hermes-wg -no-snapshot

2. Start a dashboard on the development machine, for example `hermes dashboard --port 9119 --no-open`.
3. Start the peer. It writes a wg-quick file for the app to stdout and logs to stderr. `-keys` keeps the keys across restarts.

       cd wireguard/tools/libhermeswg
       go run ./cmd/testpeer -keys /tmp/testpeer.keys -forward 9119=127.0.0.1:9119 > /tmp/hermes-wg.conf &
       adb push /tmp/hermes-wg.conf /sdcard/Download/

4. In the app, open **Auth Login** and set the URL to `http://127.0.0.1:9119`. A dashboard bound to loopback rejects any other `Host` header. Open **WireGuard tunnel**, choose **Import file…**, set **Remote host** to `10.66.0.1`, and save. On Android 17, the endpoint `10.0.2.2` triggers the local-network permission prompt.
5. Expect **Tunnel up on 127.0.0.1:<port>**, an extracted session token, and a working sign-in. Config and chat load through the tunnel. The peer logs every relayed connection. The emulator's own `127.0.0.1:9119` serves nothing, so a working dashboard proves that the traffic used the tunnel.
6. Check coexistence: install the official WireGuard app, import a second `testpeer` instance (`-listen-port 51821 -address 10.77.0.1 -client-address 10.77.0.2`), and turn it on. `adb shell dumpsys vpn_management` should name `com.wireguard.android` as the active VPN. Force-stop and relaunch Hermes; its own tunnel must still connect.
7. Check failure: stop the peer and relaunch Hermes. The editor reports "no handshake with the peer" and the app does not fall back to a direct connection. Restart the peer with the same `-keys` file and the tunnel recovers.
