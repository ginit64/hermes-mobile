package com.m57.hermescontrol.wireguard

/**
 * JNI binding to `libhermeswg.so`: wireguard-go with gVisor's netstack, run
 * entirely in user space. It never touches Android's VpnService, so it works
 * while another app holds the device VPN.
 *
 * Every call blocks on native work; call from a background thread. Handles are
 * process-local and die with the process.
 */
object WireGuardNative {
    /** [probe] result: the target accepted a TCP connection through the tunnel. */
    const val PROBE_OK = 0

    /** [probe] result: the peer never completed a handshake. */
    const val PROBE_NO_HANDSHAKE = 1

    /** [probe] result: the peer answered but the target did not accept the connection. */
    const val PROBE_TARGET_UNREACHABLE = 2

    /** [probe] result: the target host name did not resolve through the tunnel DNS. */
    const val PROBE_TARGET_UNRESOLVED = 3

    /** [forwardStatus] result: the forward is idle or its most recent dial succeeded. */
    const val FORWARD_OK = 0

    /** [forwardStatus] result: the accept loop ended unexpectedly. */
    const val FORWARD_STOPPED = 1

    /** [forwardStatus] result: the last dial failed without a recent peer handshake. */
    const val FORWARD_NO_HANDSHAKE = 2

    /** [forwardStatus] result: the last dial failed while a peer handshake was live. */
    const val FORWARD_TARGET_UNREACHABLE = 3

    @Volatile
    private var loaded: Boolean? = null

    /**
     * Loads the library on first use, so the Go runtime only starts for users
     * with a WireGuard tunnel. False when the device ABI has no build of it.
     */
    fun isAvailable(): Boolean =
        loaded ?: synchronized(this) {
            loaded ?: runCatching { System.loadLibrary("hermeswg") }.isSuccess.also { loaded = it }
        }

    /**
     * Starts a device from wg(8) `set` [settings]. [addresses] and [dns] are
     * comma-separated IP addresses for the in-process network stack.
     * Returns a handle, or a negative value on failure.
     */
    @JvmStatic
    external fun start(
        settings: String,
        addresses: String,
        dns: String,
        mtu: Int,
    ): Int

    /**
     * Opens a loopback forward to [target] (`host:port`). Every connection must
     * present the 32-byte [secret] before it is relayed. Returns the local
     * port, or a negative value.
     */
    @JvmStatic
    external fun forward(
        handle: Int,
        target: String,
        secret: ByteArray,
    ): Int

    /** Reports a `FORWARD_*` state for the forward listening on [localPort], or a negative value. */
    @JvmStatic
    external fun forwardStatus(
        handle: Int,
        localPort: Int,
    ): Int

    /** Dials [target] once through the tunnel. Returns a `PROBE_*` value, or a negative value. */
    @JvmStatic
    external fun probe(
        handle: Int,
        target: String,
        timeoutMs: Int,
    ): Int

    /** Newest completed handshake in Unix seconds; 0 when none, negative for an unknown handle. */
    @JvmStatic
    external fun lastHandshake(handle: Int): Long

    /** Reopens the UDP sockets after a network change. Returns 0, or a negative value. */
    @JvmStatic
    external fun bindUpdate(handle: Int): Int

    /** Stops the device and closes its forwards. */
    @JvmStatic
    external fun stop(handle: Int)

    /** A new base64 Curve25519 private key, or null. */
    @JvmStatic
    external fun generatePrivateKey(): String?

    /** The base64 public key for a base64 [privateKey], or null when it is not a key. */
    @JvmStatic
    external fun publicKey(privateKey: String): String?
}
