package com.m57.hermescontrol.data.tunnel

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import androidx.annotation.VisibleForTesting
import androidx.core.content.ContextCompat
import com.m57.hermescontrol.data.remote.NetworkMonitor
import com.m57.hermescontrol.data.remote.requiresLocalNetworkPermission
import com.m57.hermescontrol.wireguard.WireGuardNative
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.filter
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.net.InetAddress
import java.net.UnknownHostException

/** Native calls behind [WireGuardTunnelManagerInstance]; JVM tests substitute a fake. */
internal interface WireGuardBackend {
    fun isAvailable(): Boolean

    fun start(
        settings: String,
        addresses: String,
        dns: String,
        mtu: Int,
    ): Int

    fun forward(
        handle: Int,
        target: String,
    ): Int

    fun probe(
        handle: Int,
        target: String,
        timeoutMs: Int,
    ): Int

    fun bindUpdate(handle: Int): Int

    fun stop(handle: Int)
}

internal object NativeWireGuardBackend : WireGuardBackend {
    override fun isAvailable(): Boolean = WireGuardNative.isAvailable()

    override fun start(
        settings: String,
        addresses: String,
        dns: String,
        mtu: Int,
    ): Int = WireGuardNative.start(settings, addresses, dns, mtu)

    override fun forward(
        handle: Int,
        target: String,
    ): Int = WireGuardNative.forward(handle, target)

    override fun probe(
        handle: Int,
        target: String,
        timeoutMs: Int,
    ): Int = WireGuardNative.probe(handle, target, timeoutMs)

    override fun bindUpdate(handle: Int): Int = WireGuardNative.bindUpdate(handle)

    override fun stop(handle: Int) = WireGuardNative.stop(handle)
}

/**
 * Owns the in-process WireGuard device that carries one dashboard origin.
 *
 * A supervisor coroutine resolves the endpoint outside the tunnel, starts the
 * device, opens a loopback forward to the dashboard and probes it, which also
 * performs the first handshake. Only then is the forward published to
 * [routing] as an [SshTunnelRoute]; from there on the shared OkHttp clients use
 * it exactly as they use an SSH forward. Failed attempts retry with backoff.
 *
 * A WireGuard device has no session that can drop: it re-handshakes on demand,
 * so a connected tunnel stays up until it is stopped or reconfigured. Network
 * changes rebind its UDP socket, and restart it when the endpoint's address
 * changed.
 *
 * States use [SshTunnelState]; a WireGuard tunnel never awaits a host key.
 */
internal open class WireGuardTunnelManagerInstance(
    private val routing: SshTunnelRoutingInstance,
    private val backend: WireGuardBackend = NativeWireGuardBackend,
    context: Context? = null,
) {
    private companion object {
        private const val PROBE_TIMEOUT_MS = 10_000
        private const val MIN_BACKOFF_MS = 2_000L
        private const val MAX_BACKOFF_MS = 60_000L
    }

    /** One dashboard origin plus the settings that reach it. */
    data class Target(
        val origin: String,
        val host: String,
        val port: Int,
        val config: WireGuardTunnelConfig,
    ) {
        fun changeToken(): String = "$origin|$host|$port|${config.changeToken()}"
    }

    private val _state = MutableStateFlow<SshTunnelState>(SshTunnelState.Disabled)
    val state: StateFlow<SshTunnelState> = _state.asStateFlow()

    private val _activeOrigin = MutableStateFlow<String?>(null)
    val activeOrigin: StateFlow<String?> = _activeOrigin.asStateFlow()

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    @Volatile
    private var appContext: Context? = context?.applicationContext

    @VisibleForTesting
    internal var resolveEndpoint: (String) -> InetAddress = { InetAddress.getByName(it) }

    private var job: Job? = null
    private var currentGen: Long = 0L
    private var target: Target? = null

    /** Native device of the current generation; whoever clears it stops it, exactly once. */
    private var handle: Int? = null
    private var endpointAddress: InetAddress? = null
    private var networkWatch: Job? = null

    fun initialize(context: Context) {
        appContext = context.applicationContext
        synchronized(this) {
            if (networkWatch != null) return
            networkWatch =
                scope.launch {
                    NetworkMonitor.networkChanges.filter { available -> available }.collect { onNetworkChanged() }
                }
        }
    }

    /**
     * Makes the running tunnel match [target], or stops it when [target] is
     * null. An unchanged, healthy tunnel is left alone.
     */
    @Synchronized
    fun apply(target: Target?) {
        if (target == null) {
            stopLocked()
            return
        }
        val running = job?.isActive == true
        val healthy = _state.value is SshTunnelState.Connected || _state.value is SshTunnelState.Connecting
        if (running && healthy && this.target?.changeToken() == target.changeToken()) return

        stopLocked()
        val generation = ++currentGen
        this.target = target
        _activeOrigin.value = target.origin
        _state.value = SshTunnelState.Connecting
        // Fail closed from now on: the origin must never be dialed directly.
        routing.configure(target.host, target.port)
        job = scope.launch { supervise(target, generation) }
    }

    @Synchronized
    fun stop() {
        stopLocked()
    }

    /** The default network changed: follow it without dropping tunneled connections. */
    @VisibleForTesting
    internal fun onNetworkChanged() {
        val running =
            synchronized(this) {
                RunningDevice(target ?: return, currentGen, handle ?: return, endpointAddress)
            }
        val host = running.target.config.endpointHost() ?: return
        val newAddress = runCatching { resolveEndpoint(host) }.getOrNull()
        synchronized(this) {
            if (running.generation != currentGen || handle != running.handle) return
            if (newAddress != null && running.endpointAddress != null && newAddress != running.endpointAddress) {
                // The endpoint moved (dynamic DNS): reconnect to the new address.
                stopLocked()
                apply(running.target)
                return
            }
            backend.bindUpdate(running.handle)
        }
    }

    private fun stopLocked() {
        val owned = target != null
        currentGen++
        job?.cancel()
        job = null
        target = null
        endpointAddress = null
        _activeOrigin.value = null
        takeHandleLocked()?.let { stale -> scope.launch { backend.stop(stale) } }
        // Leave the shared routing alone unless this manager set it: the SSH
        // tunnel may own it for the same origin slot.
        if (owned) {
            routing.configure(null, 0)
            routing.activate(null)
        }
        _state.value = SshTunnelState.Disabled
    }

    private fun takeHandleLocked(): Int? = handle.also { handle = null }

    private suspend fun supervise(
        target: Target,
        generation: Long,
    ) {
        var attempt = 0
        while (currentCoroutineContext().isActive) {
            synchronized(this) {
                if (generation != currentGen) return
                _state.value = SshTunnelState.Connecting
            }

            val localPort =
                try {
                    connect(target, generation)
                } catch (e: CancellationException) {
                    throw e
                } catch (e: WireGuardConnectException) {
                    synchronized(this) {
                        if (generation != currentGen) return
                        _state.value = SshTunnelState.Failed(e.failure)
                    }
                    // A device without the library will not grow one by retrying.
                    if (e.failure == SshTunnelFailure.WIREGUARD_UNAVAILABLE) return
                    attempt++
                    delay(backoffFor(attempt))
                    continue
                }

            synchronized(this) {
                if (generation != currentGen) return
                routing.activate(SshTunnelRoute(target.host, target.port, localPort))
                _state.value = SshTunnelState.Connected(localPort)
            }
            // Nothing to watch: the device re-handshakes on demand until it is stopped.
            awaitCancellation()
        }
    }

    /** Brings up the device and its forward; returns the forward's loopback port. */
    private fun connect(
        target: Target,
        generation: Long,
    ): Int {
        val config = target.config
        if (!backend.isAvailable()) throw WireGuardConnectException(SshTunnelFailure.WIREGUARD_UNAVAILABLE)
        val endpointHost = config.endpointHost() ?: throw WireGuardConnectException(SshTunnelFailure.WIREGUARD_ENDPOINT)

        // Every dial, including automatic reconnects, checks permission on the IO thread.
        val context = appContext
        if (context != null && Build.VERSION.SDK_INT >= 37 &&
            ContextCompat.checkSelfPermission(context, android.Manifest.permission.ACCESS_LOCAL_NETWORK) !=
            PackageManager.PERMISSION_GRANTED &&
            requiresLocalNetworkPermission(Build.VERSION.SDK_INT, target.origin, endpointHost)
        ) {
            throw WireGuardConnectException(SshTunnelFailure.WIREGUARD_ENDPOINT)
        }

        // Resolve outside the tunnel: Go's own resolver cannot find Android's DNS servers.
        val address =
            try {
                resolveEndpoint(endpointHost)
            } catch (_: UnknownHostException) {
                throw WireGuardConnectException(SshTunnelFailure.WIREGUARD_ENDPOINT)
            } catch (_: SecurityException) {
                throw WireGuardConnectException(SshTunnelFailure.WIREGUARD_ENDPOINT)
            }

        val started =
            backend.start(
                config.toUapi(address),
                config.interfaceAddresses(),
                config.dnsServers(),
                config.mtu,
            )
        if (started < 0) throw WireGuardConnectException(SshTunnelFailure.WIREGUARD_FAILED)
        synchronized(this) {
            if (generation != currentGen) {
                scope.launch { backend.stop(started) }
                throw CancellationException("Stale generation")
            }
            handle = started
            endpointAddress = address
        }

        val port = backend.forward(started, config.forwardTarget())
        val failure =
            if (port <= 0) {
                SshTunnelFailure.WIREGUARD_FAILED
            } else {
                when (backend.probe(started, config.forwardTarget(), PROBE_TIMEOUT_MS)) {
                    WireGuardNative.PROBE_OK -> return port
                    WireGuardNative.PROBE_NO_HANDSHAKE -> SshTunnelFailure.WIREGUARD_NO_HANDSHAKE
                    WireGuardNative.PROBE_TARGET_UNREACHABLE -> SshTunnelFailure.WIREGUARD_DASHBOARD
                    else -> SshTunnelFailure.WIREGUARD_FAILED
                }
            }
        val stale = synchronized(this) { if (handle == started) takeHandleLocked() else null }
        stale?.let(backend::stop)
        throw WireGuardConnectException(failure)
    }

    private fun backoffFor(attempt: Int): Long =
        minOf(
            MAX_BACKOFF_MS,
            MIN_BACKOFF_MS * (1L shl (attempt - 1).coerceIn(0, 5)),
        )

    private data class RunningDevice(
        val target: Target,
        val generation: Long,
        val handle: Int,
        val endpointAddress: InetAddress?,
    )

    private class WireGuardConnectException(
        val failure: SshTunnelFailure,
    ) : Exception("WireGuard tunnel failed: $failure")
}

internal object WireGuardTunnelManager : WireGuardTunnelManagerInstance(SshTunnelRouting)
