package com.m57.hermescontrol.data.tunnel

import android.content.SharedPreferences
import io.mockk.every
import io.mockk.mockk
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.builtins.MapSerializer
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.json.Json
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.io.IOException
import java.net.InetAddress
import java.util.concurrent.CyclicBarrier
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

class TunnelSelectorTest {
    private val wireGuardUrl = "http://10.66.0.1:9120/"
    private val sshUrl = "http://10.77.0.1:9120/"
    private val wireGuardOrigin = "http://10.66.0.1:9120"
    private val sshOrigin = "http://10.77.0.1:9120"
    private val config =
        WireGuardTunnelConfig(
            privateKey = "EGzmn9I/pr4kYXTHN3LVpLN8mD2QpeWJD6Qma6MHnnY=",
            addresses = "10.66.0.2/32",
            peerPublicKey = "PmueBw7TgiHDyTijvYry7w1ImKcx0pL8gZ7o/5pOXFA=",
            endpoint = "vpn.example.com:51820",
            remoteHost = "10.66.0.1",
            remotePort = 9120,
        )
    private val sshConfig =
        SshTunnelConfig(
            host = "127.0.0.1",
            port = 1,
            username = "admin",
            password = "secret",
            remoteHost = "127.0.0.1",
            remotePort = 9120,
        )

    private lateinit var routing: SshTunnelRoutingInstance
    private lateinit var backend: FakeWireGuardBackend
    private lateinit var ssh: SshTunnelManagerInstance
    private lateinit var wireGuard: WireGuardTunnelManagerInstance
    private lateinit var selector: TunnelSelector

    @BeforeEach
    fun setUp() {
        SshTunnelStore.resetForTest()
        WireGuardTunnelStore.resetForTest()
        val prefs = mockk<SharedPreferences>(relaxed = true)
        every { prefs.getString("wireguard_tunnel_configs", null) } returns
            Json.encodeToString(
                MapSerializer(String.serializer(), WireGuardTunnelConfig.serializer()),
                mapOf(wireGuardOrigin to config),
            )
        WireGuardTunnelStore.initialize(prefs)

        routing = SshTunnelRoutingInstance()
        backend = FakeWireGuardBackend()
        ssh = SshTunnelManagerInstance(routing, sharedKnownHosts = { null })
        wireGuard = WireGuardTunnelManagerInstance(routing, backend)
        wireGuard.resolveEndpoint = { InetAddress.getByName("203.0.113.7") }
        selector = TunnelSelector(ssh, wireGuard)
    }

    @AfterEach
    fun tearDown() {
        selector.stop()
        SshTunnelStore.resetForTest()
        WireGuardTunnelStore.resetForTest()
    }

    private fun enableSshStore() {
        val prefs = mockk<SharedPreferences>(relaxed = true)
        every { prefs.getString("ssh_tunnel_configs", null) } returns
            Json.encodeToString(
                MapSerializer(String.serializer(), SshTunnelConfig.serializer()),
                mapOf(sshOrigin to sshConfig),
            )
        SshTunnelStore.initialize(prefs)
    }

    @Test
    fun `WireGuard origin connects only WireGuard and survives re-syncs`() {
        val state = runBlocking { selector.prepareForBaseUrl(wireGuardUrl, 5_000) }

        assertEquals(SshTunnelState.Connected(40_000), state)
        assertEquals(SshTunnelState.Disabled, ssh.state.value)
        val route = routing.current()
        assertNotNull(route)
        assertEquals("10.66.0.1", route?.host)
        assertEquals(9120, route?.port)
        assertEquals(40_000, route?.localPort)
        assertEquals(ForwardSecret.SIZE, route?.secret?.size)
        // App start, profile switches and sign-in all re-apply the same URL.
        repeat(3) { selector.applyForBaseUrl(wireGuardUrl) }
        assertEquals(route, routing.current())
        assertEquals(1, backend.started.size)
    }

    @Test
    fun `switching to a direct origin stops the tunnel but keeps its origin fail-closed`() {
        runBlocking { selector.prepareForBaseUrl(wireGuardUrl, 5_000) }

        selector.applyForBaseUrl("http://192.168.1.5:9120/")

        assertEquals(SshTunnelState.Disabled, wireGuard.state.value)
        assertNull(routing.current())
        routing.requireReady("192.168.1.5", 9120)
        // The stored, enabled tunnel still forbids dialing its dashboard directly.
        assertThrows<IOException> { routing.requireReady("10.66.0.1", 9120) }
    }

    @Test
    fun `WireGuard origins gate on the endpoint and never fall back to direct`() {
        assertEquals("vpn.example.com", tunnelGateHostFor(wireGuardUrl))
        assertNull(tunnelGateHostFor("http://192.168.1.5:9120/"))
        assertTrue(tunnelRequiredFor("http://10.66.0.1:9120"))
        assertFalse(tunnelRequiredFor("http://192.168.1.5:9120"))
    }

    @Test
    fun `concurrent applies leave exactly one manager owning the tunnel`() {
        enableSshStore()
        val executor = Executors.newFixedThreadPool(2)
        try {
            repeat(50) {
                val barrier = CyclicBarrier(2)
                val toWireGuard =
                    executor.submit {
                        barrier.await(5, TimeUnit.SECONDS)
                        selector.applyForBaseUrl(wireGuardUrl)
                    }
                val toSsh =
                    executor.submit {
                        barrier.await(5, TimeUnit.SECONDS)
                        selector.applyForBaseUrl(sshUrl)
                    }
                toWireGuard.get(5, TimeUnit.SECONDS)
                toSsh.get(5, TimeUnit.SECONDS)

                val wireGuardActive = wireGuard.activeOrigin.value
                val sshActive = ssh.activeOrigin.value
                assertTrue(
                    (wireGuardActive != null) != (sshActive != null),
                    "exactly one manager must hold the active origin: wg=$wireGuardActive ssh=$sshActive",
                )
                if (wireGuardActive != null) {
                    assertEquals(wireGuardOrigin, wireGuardActive)
                } else {
                    assertEquals(sshOrigin, sshActive)
                }
            }
        } finally {
            executor.shutdownNow()
        }
    }
}
