package com.m57.hermescontrol.data.tunnel

import android.content.SharedPreferences
import com.m57.hermescontrol.data.remote.OkHttpProvider
import com.m57.hermescontrol.notification.push.ConnectorRelayClient
import com.m57.hermescontrol.voice.live.GeminiLiveTransport
import com.m57.hermescontrol.voice.live.RealtimeSocketTransport
import io.mockk.every
import io.mockk.mockk
import kotlinx.coroutines.runBlocking
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import java.net.InetAddress
import java.net.ServerSocket
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

class AuxiliaryClientRoutingTest {
    @BeforeEach
    fun setUp() {
        SshTunnelRouting.configure(null)
        SshTunnelRouting.activate(null)
        SshTunnelStore.resetForTest()
        WireGuardTunnelStore.resetForTest()
    }

    @AfterEach
    fun tearDown() {
        SshTunnelRouting.configure(null)
        SshTunnelRouting.activate(null)
        SshTunnelStore.resetForTest()
        WireGuardTunnelStore.resetForTest()
        OkHttpProvider.routedExternal.connectionPool.evictAll()
    }

    private fun assertRouted(client: okhttp3.OkHttpClient) {
        assertSame(SshTunnelRouting.dns, client.dns)
        assertSame(SshTunnelRouting.socketFactory, client.socketFactory)
        assertSame(SshTunnelRouting.proxySelector, client.proxySelector)
        assertTrue(client.interceptors.contains(SshTunnelRouting.interceptor))
    }

    @Test
    fun `auxiliary clients apply tunnel routing while third-party client stays unrouted`() {
        val external = OkHttpProvider.external
        assertFalse(external.interceptors.contains(SshTunnelRouting.interceptor))
        assertFalse(external.dns === SshTunnelRouting.dns)
        assertFalse(external.socketFactory === SshTunnelRouting.socketFactory)
        assertFalse(external.proxySelector === SshTunnelRouting.proxySelector)

        assertRouted(OkHttpProvider.routedExternal)
        assertRouted(GeminiLiveTransport.defaultWebSocketClient())
        assertRouted(RealtimeSocketTransport.defaultWebSocketClient())
    }

    @Test
    fun `connector relay reaches a tunneled origin through its forward with the secret`() {
        val direct = MockWebServer()
        direct.enqueue(MockResponse().setResponseCode(200))
        direct.start()
        val executor = Executors.newSingleThreadExecutor()
        ServerSocket(0, 1, InetAddress.getLoopbackAddress()).use { forward ->
            try {
                val received =
                    executor.submit(
                        Callable {
                            forward.accept().use { socket ->
                                socket.soTimeout = 3_000
                                val input = socket.getInputStream()
                                val secretBytes = ByteArray(ForwardSecret.SIZE)
                                var read = 0
                                while (read < secretBytes.size) {
                                    val count = input.read(secretBytes, read, secretBytes.size - read)
                                    if (count < 0) break
                                    read += count
                                }
                                val raw = java.io.ByteArrayOutputStream()
                                val marker = "\r\n\r\n".toByteArray()
                                val buffer = ByteArray(4096)
                                var headerEnd = -1
                                while (headerEnd < 0) {
                                    val count = input.read(buffer)
                                    if (count < 0) break
                                    raw.write(buffer, 0, count)
                                    val bytes = raw.toByteArray()
                                    for (i in 0..bytes.size - marker.size) {
                                        if (marker.indices.all { bytes[i + it] == marker[it] }) {
                                            headerEnd = i + marker.size
                                            break
                                        }
                                    }
                                }
                                val bytes = raw.toByteArray()
                                val header =
                                    if (headerEnd >= 0) {
                                        String(bytes, 0, headerEnd, Charsets.ISO_8859_1)
                                    } else {
                                        ""
                                    }
                                val contentLength =
                                    Regex("(?i)content-length:\\s*(\\d+)")
                                        .find(header)
                                        ?.groupValues
                                        ?.get(1)
                                        ?.toIntOrNull()
                                        ?: 0
                                var remaining = (contentLength - (bytes.size - headerEnd)).coerceAtLeast(0)
                                while (remaining > 0) {
                                    val count = input.read(buffer, 0, minOf(buffer.size, remaining))
                                    if (count < 0) break
                                    remaining -= count
                                }
                                socket.getOutputStream().write(
                                    "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                        .toByteArray(),
                                )
                                socket.getOutputStream().flush()
                                secretBytes to header
                            }
                        },
                    )
                val secret = ForwardSecret.generate()
                SshTunnelRouting.configure("127.0.0.1", direct.port)
                SshTunnelRouting.activate(
                    SshTunnelRoute("127.0.0.1", direct.port, forward.localPort, secret),
                )
                val ok =
                    runBlocking {
                        ConnectorRelayClient().registerEndpoint(
                            relayUrl = "http://127.0.0.1:${direct.port}/",
                            installKey = "install-key",
                            deviceId = "device-1",
                            unifiedPushEndpoint = "https://push.example/sub",
                        )
                    }
                assertTrue(ok)
                val (presentedSecret, header) = received.get(5, TimeUnit.SECONDS)
                assertArrayEquals(secret, presentedSecret)
                assertTrue(header.startsWith("POST /register "), header)
                assertEquals(0, direct.requestCount)
            } finally {
                executor.shutdownNow()
                direct.shutdown()
            }
        }
    }

    @Test
    fun `connector relay fails closed on required origin without active tunnel`() {
        val direct = MockWebServer()
        direct.enqueue(MockResponse().setResponseCode(200))
        direct.start()
        try {
            val origin = tunnelOriginOf("http://127.0.0.1:${direct.port}/")!!
            val prefs = mockk<SharedPreferences>(relaxed = true)
            every { prefs.getString("ssh_tunnel_configs", null) } returns
                """{"$origin":{"enabled":true}}"""
            SshTunnelStore.initialize(prefs)

            val ok =
                runBlocking {
                    ConnectorRelayClient().registerEndpoint(
                        relayUrl = "http://127.0.0.1:${direct.port}/",
                        installKey = "install-key",
                        deviceId = "device-1",
                        unifiedPushEndpoint = "https://push.example/sub",
                    )
                }
            assertFalse(ok)
            assertEquals(0, direct.requestCount)
        } finally {
            direct.shutdown()
        }
    }
}
