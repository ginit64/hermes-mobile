package com.m57.hermescontrol.data.tunnel

import android.content.Context
import kotlinx.coroutines.flow.StateFlow
import okhttp3.ConnectionPool
import okhttp3.OkHttpClient
import java.io.Closeable

/**
 * Isolated tunnel controller for the Add Gateway flow.
 *
 * Uses its own [SshTunnelRoutingInstance] and SSH and WireGuard managers so
 * probing or configuring a candidate gateway never disrupts or closes sockets
 * on the active [SshTunnelController] singletons.
 */
internal class AddGatewayTunnel(
    context: Context? = null,
    knownHostsProvider: () -> KnownHostsFile? = { SshTunnelManager.currentKnownHosts() },
) : SshTunnelHost,
    WireGuardTunnelHost,
    Closeable {
    companion object {
        private const val SETTLE_TIMEOUT_MS = 20_000L
    }

    internal val routing = SshTunnelRoutingInstance()
    internal val manager = SshTunnelManagerInstance(routing, knownHostsProvider, context)
    internal val wireGuard = WireGuardTunnelManagerInstance(routing, context = context)
    private val tunnels = TunnelSelector(manager, wireGuard)

    init {
        // The candidate follows network changes like the main tunnel until the flow closes it.
        context?.let(wireGuard::initialize)
    }

    override val state: StateFlow<SshTunnelState> get() = manager.state
    override val activeOrigin: StateFlow<String?> get() = manager.activeOrigin
    override val wireGuardState: StateFlow<SshTunnelState> get() = wireGuard.state
    override val wireGuardActiveOrigin: StateFlow<String?> get() = wireGuard.activeOrigin

    /** Starts, restarts, or stops the candidate tunnels so they match [baseUrl]. */
    override fun applyForBaseUrl(baseUrl: String?) {
        tunnels.applyForBaseUrl(baseUrl)
    }

    /**
     * [applyForBaseUrl], then waits for the first settled state so a caller can
     * probe the candidate dashboard in the same breath.
     */
    suspend fun prepareForBaseUrl(
        baseUrl: String?,
        timeoutMs: Long = SETTLE_TIMEOUT_MS,
    ): SshTunnelState = tunnels.prepareForBaseUrl(baseUrl, timeoutMs)

    /** Configures a candidate [OkHttpClient.Builder] to route through this isolated tunnel. */
    fun configure(builder: OkHttpClient.Builder): OkHttpClient.Builder {
        builder.interceptors().remove(SshTunnelInterceptor)
        return routing.configureOkHttp(builder.connectionPool(ConnectionPool()))
    }

    override fun acceptPendingHostKey(
        host: String,
        keyType: String,
        fingerprint: String,
    ) {
        manager.acceptPendingHostKey(host, keyType, fingerprint)
    }

    override fun forgetHostKey(
        host: String,
        port: Int,
    ) {
        manager.forgetHostKey(host, port)
    }

    /** Stops the candidate tunnels and clears their routing without affecting the active gateway. */
    fun reset() {
        tunnels.stop()
        // This routing belongs to the candidate alone; clear it even if no manager claimed it.
        routing.configure(null, 0)
        routing.activate(null)
    }

    override fun close() {
        reset()
    }

    /** Ends the candidate for good, including its network watch; the owner is going away. */
    fun dispose() {
        reset()
        wireGuard.close()
    }
}
