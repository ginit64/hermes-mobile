package com.m57.hermescontrol.data.tunnel

import com.m57.hermescontrol.wireguard.WireGuardNative
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/** Native device stand-in: records calls, hands out increasing handles. */
internal class FakeWireGuardBackend : WireGuardBackend {
    @Volatile var available = true

    @Volatile var probeResult = WireGuardNative.PROBE_OK

    /** When set, [probe] blocks until it is counted down. */
    @Volatile var probeGate: CountDownLatch? = null
    val probing = CountDownLatch(1)

    val started = CopyOnWriteArrayList<String>()
    val stopped = CopyOnWriteArrayList<Int>()
    val rebound = CopyOnWriteArrayList<Int>()
    private var next = 0

    override fun isAvailable(): Boolean = available

    @Synchronized
    override fun start(
        settings: String,
        addresses: String,
        dns: String,
        mtu: Int,
    ): Int {
        started += settings
        return next++
    }

    override fun forward(
        handle: Int,
        target: String,
    ): Int = 40_000 + handle

    override fun probe(
        handle: Int,
        target: String,
        timeoutMs: Int,
    ): Int {
        probing.countDown()
        probeGate?.await(5, TimeUnit.SECONDS)
        return probeResult
    }

    override fun bindUpdate(handle: Int): Int = 0.also { rebound += handle }

    override fun stop(handle: Int) {
        stopped += handle
    }
}

class WireGuardTunnelManagerTest {
    private val config =
        WireGuardTunnelConfig(
            privateKey = "EGzmn9I/pr4kYXTHN3LVpLN8mD2QpeWJD6Qma6MHnnY=",
            addresses = "10.66.0.2/32",
            peerPublicKey = "PmueBw7TgiHDyTijvYry7w1ImKcx0pL8gZ7o/5pOXFA=",
            endpoint = "vpn.example.com:51820",
            remoteHost = "10.66.0.1",
            remotePort = 9120,
        )
    private val target = WireGuardTunnelManagerInstance.Target("http://10.66.0.1:9120", "10.66.0.1", 9120, config)

    private lateinit var routing: SshTunnelRoutingInstance
    private lateinit var backend: FakeWireGuardBackend
    private lateinit var manager: WireGuardTunnelManagerInstance

    @Volatile private var endpointAddress = "203.0.113.7"

    @BeforeEach
    fun setUp() {
        SshTunnelStore.resetForTest()
        WireGuardTunnelStore.resetForTest()
        routing = SshTunnelRoutingInstance()
        backend = FakeWireGuardBackend()
        manager = WireGuardTunnelManagerInstance(routing, backend)
        manager.resolveEndpoint = { InetAddress.getByName(endpointAddress) }
    }

    @AfterEach
    fun tearDown() {
        manager.stop()
    }

    private fun awaitState(predicate: (SshTunnelState) -> Boolean): SshTunnelState =
        runBlocking { withTimeout(5_000) { manager.state.first(predicate) } }

    private fun eventually(check: () -> Boolean) {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
        while (!check()) {
            check(System.nanoTime() < deadline) { "condition not met in time" }
            Thread.sleep(10)
        }
    }

    @Test
    fun `connected tunnel sends dashboard sockets to its loopback forward`() {
        manager.apply(target)

        assertEquals(SshTunnelState.Connected(40_000), awaitState { it is SshTunnelState.Connected })
        assertEquals(SshTunnelRoute("10.66.0.1", 9120, 40_000), routing.current())
        assertEquals(
            InetSocketAddress(InetAddress.getByName("127.0.0.1"), 40_000),
            routing.remap(InetSocketAddress("10.66.0.1", 9120)),
        )
        // The endpoint is resolved outside the tunnel and handed over as an address.
        assertTrue(backend.started.single().contains("endpoint=203.0.113.7:51820"))
    }

    @Test
    fun `failed handshake fails closed and releases the device`() {
        backend.probeResult = WireGuardNative.PROBE_NO_HANDSHAKE
        manager.apply(target)

        assertEquals(
            SshTunnelState.Failed(SshTunnelFailure.WIREGUARD_NO_HANDSHAKE),
            awaitState { it is SshTunnelState.Failed },
        )
        assertThrows<IOException> { routing.requireReady("10.66.0.1", 9120) }
        assertEquals(listOf(0), backend.stopped)
    }

    @Test
    fun `unreachable dashboard is told apart from a missing handshake`() {
        backend.probeResult = WireGuardNative.PROBE_TARGET_UNREACHABLE
        manager.apply(target)

        assertEquals(
            SshTunnelState.Failed(SshTunnelFailure.WIREGUARD_DASHBOARD),
            awaitState { it is SshTunnelState.Failed },
        )
    }

    @Test
    fun `missing native library fails without starting a device`() {
        backend.available = false
        manager.apply(target)

        assertEquals(
            SshTunnelState.Failed(SshTunnelFailure.WIREGUARD_UNAVAILABLE),
            awaitState { it is SshTunnelState.Failed },
        )
        assertTrue(backend.started.isEmpty())
        assertThrows<IOException> { routing.requireReady("10.66.0.1", 9120) }
    }

    @Test
    fun `stop releases the device once and the routing it owned`() {
        manager.apply(target)
        awaitState { it is SshTunnelState.Connected }

        manager.stop()

        assertEquals(SshTunnelState.Disabled, manager.state.value)
        assertEquals(null, routing.current())
        routing.requireReady("10.66.0.1", 9120)
        eventually { backend.stopped == listOf(0) }
    }

    @Test
    fun `idle managers never clear a route another tunnel owns`() {
        val route = SshTunnelRoute("10.66.0.1", 9120, 41_000)
        routing.configure("10.66.0.1", 9120)
        routing.activate(route)

        manager.apply(null)
        SshTunnelManagerInstance(routing, sharedKnownHosts = { null }).apply(null)

        assertEquals(route, routing.current())
    }

    @Test
    fun `stop during the first handshake stops that device and no later one`() {
        val gate = CountDownLatch(1)
        backend.probeGate = gate
        manager.apply(target)
        assertTrue(backend.probing.await(5, TimeUnit.SECONDS))

        manager.stop()
        gate.countDown()
        backend.probeGate = null
        manager.apply(target)

        assertEquals(SshTunnelState.Connected(40_001), awaitState { it is SshTunnelState.Connected })
        eventually { backend.stopped.contains(0) }
        Thread.sleep(100)
        assertEquals(listOf(0), backend.stopped)
        assertEquals(SshTunnelRoute("10.66.0.1", 9120, 40_001), routing.current())
    }

    @Test
    fun `network change rebinds the device and reconnects when the endpoint moved`() {
        manager.apply(target)
        awaitState { it is SshTunnelState.Connected }

        manager.onNetworkChanged()
        assertEquals(listOf(0), backend.rebound)

        endpointAddress = "198.51.100.9"
        manager.onNetworkChanged()

        assertEquals(SshTunnelState.Connected(40_001), awaitState { it == SshTunnelState.Connected(40_001) })
        assertTrue(backend.started.last().contains("endpoint=198.51.100.9:51820"))
        eventually { backend.stopped == listOf(0) }
    }
}
