package com.m57.hermescontrol.data.tunnel

import android.content.Context
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.withTimeoutOrNull
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull

/**
 * Connects the stored per-origin tunnel settings (SSH or WireGuard) to the
 * running tunnel.
 *
 * Every place that changes the dashboard the app is talking to (app start,
 * connection-profile switch, sign-in URL, logout) calls [applyForBaseUrl]; a
 * matching, healthy tunnel is left alone, so this is cheap to call often.
 */
internal interface SshTunnelHost {
    val state: StateFlow<SshTunnelState>
    val activeOrigin: StateFlow<String?>

    fun applyForBaseUrl(baseUrl: String?)

    fun acceptPendingHostKey(
        host: String,
        keyType: String,
        fingerprint: String,
    )

    fun forgetHostKey(
        host: String,
        port: Int,
    )
}

/** What the WireGuard editor needs from the tunnels that may carry its origin. */
internal interface WireGuardTunnelHost {
    val wireGuardState: StateFlow<SshTunnelState>
    val wireGuardActiveOrigin: StateFlow<String?>

    fun applyForBaseUrl(baseUrl: String?)
}

/** The SSH settings that apply to [baseUrl], when they are enabled and usable. */
fun sshTunnelConfigFor(baseUrl: String?): SshTunnelConfig? =
    SshTunnelStore.get(tunnelOriginOf(baseUrl))?.takeIf { it.enabled && it.problem() == null }

/** The WireGuard settings that apply to [baseUrl], when they are enabled and usable. */
fun wireGuardTunnelConfigFor(baseUrl: String?): WireGuardTunnelConfig? =
    WireGuardTunnelStore.get(tunnelOriginOf(baseUrl))?.takeIf { it.enabled && it.problem() == null }

/**
 * The host a connection to [baseUrl] actually dials when a tunnel carries it:
 * the SSH server or the WireGuard endpoint. Null when no tunnel applies. The
 * Android 17 local-network check classifies this host, not the URL's.
 */
fun tunnelGateHostFor(baseUrl: String?): String? =
    wireGuardTunnelConfigFor(baseUrl)?.endpointHost() ?: sshTunnelConfigFor(baseUrl)?.host

/**
 * Drives an SSH and a WireGuard manager that share one routing instance, so at
 * most one of them carries traffic. WireGuard wins when both are enabled for an
 * origin; the editors keep that from happening.
 */
internal class TunnelSelector(
    val ssh: SshTunnelManagerInstance,
    val wireGuard: WireGuardTunnelManagerInstance,
) {
    private val transitionLock = Any()

    fun applyForBaseUrl(baseUrl: String?) {
        synchronized(transitionLock) { applyLocked(baseUrl) }
    }

    private fun applyLocked(baseUrl: String?) {
        val parsed = baseUrl?.trim()?.toHttpUrlOrNull()
        val wireGuardConfig = wireGuardTunnelConfigFor(baseUrl)
        val sshConfig = if (wireGuardConfig == null) sshTunnelConfigFor(baseUrl) else null
        // Release the routing first: starting a manager claims it.
        if (wireGuardConfig == null || parsed == null) wireGuard.apply(null)
        if (sshConfig == null || parsed == null) ssh.apply(null)
        if (parsed == null) return
        val origin = tunnelOrigin(parsed)
        wireGuardConfig?.let {
            wireGuard.apply(WireGuardTunnelManagerInstance.Target(origin, parsed.host, parsed.port, it))
        }
        sshConfig?.let { ssh.apply(SshTunnelManagerInstance.Target(origin, parsed.host, parsed.port, it)) }
    }

    /**
     * [applyForBaseUrl], then waits for the first settled state of the tunnel
     * that carries [baseUrl], so a caller can probe the dashboard in the same
     * breath (a tunnel that is still dialing would just refuse the connection).
     */
    suspend fun prepareForBaseUrl(
        baseUrl: String?,
        timeoutMs: Long,
    ): SshTunnelState {
        val state =
            synchronized(transitionLock) {
                applyLocked(baseUrl)
                if (wireGuardTunnelConfigFor(baseUrl) != null) wireGuard.state else ssh.state
            }
        val current = state.value
        if (current is SshTunnelState.Connected || current is SshTunnelState.Disabled) return current
        return withTimeoutOrNull(timeoutMs) {
            state.first { it !is SshTunnelState.Connecting }
        } ?: state.value
    }

    fun stop() {
        synchronized(transitionLock) {
            wireGuard.apply(null)
            ssh.apply(null)
        }
    }
}

internal object SshTunnelController : SshTunnelHost, WireGuardTunnelHost {
    private const val SETTLE_TIMEOUT_MS = 20_000L

    private val tunnels = TunnelSelector(SshTunnelManager, WireGuardTunnelManager)

    override val state: StateFlow<SshTunnelState> get() = SshTunnelManager.state
    override val activeOrigin: StateFlow<String?> get() = SshTunnelManager.activeOrigin
    override val wireGuardState: StateFlow<SshTunnelState> get() = WireGuardTunnelManager.state
    override val wireGuardActiveOrigin: StateFlow<String?> get() = WireGuardTunnelManager.activeOrigin

    fun initialize(context: Context) {
        SshTunnelManager.initialize(context)
        WireGuardTunnelManager.initialize(context)
    }

    /** Starts, restarts or stops the tunnels so they match [baseUrl]. */
    override fun applyForBaseUrl(baseUrl: String?) {
        tunnels.applyForBaseUrl(baseUrl)
    }

    /** See [TunnelSelector.prepareForBaseUrl]. */
    suspend fun prepareForBaseUrl(
        baseUrl: String?,
        timeoutMs: Long = SETTLE_TIMEOUT_MS,
    ): SshTunnelState = tunnels.prepareForBaseUrl(baseUrl, timeoutMs)

    fun stop() {
        tunnels.stop()
    }

    override fun acceptPendingHostKey(
        host: String,
        keyType: String,
        fingerprint: String,
    ) {
        SshTunnelManager.acceptPendingHostKey(host, keyType, fingerprint)
    }

    override fun forgetHostKey(
        host: String,
        port: Int,
    ) {
        SshTunnelManager.forgetHostKey(host, port)
    }
}
