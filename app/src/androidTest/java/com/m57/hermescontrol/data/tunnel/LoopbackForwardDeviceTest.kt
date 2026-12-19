package com.m57.hermescontrol.data.tunnel

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.Socket
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * Routes dial a forward at 127.0.0.1. On Android `InetAddress.getLoopbackAddress()`
 * is ::1, so a forward bound there refuses every routed connection; only a
 * device shows the difference.
 */
@RunWith(AndroidJUnit4::class)
class LoopbackForwardDeviceTest {
    @Test
    fun sshForwardAcceptsRoutedConnectionsOnIpv4Loopback() {
        val secret = ForwardSecret.generate()
        val opened = CountDownLatch(1)
        val received = ByteArrayOutputStream()
        val forward =
            GatedLoopbackForward(secret) { _ ->
                opened.countDown()
                object : GatedLoopbackForward.ForwardChannel {
                    override val input: InputStream = ByteArrayInputStream(ByteArray(0))
                    override val output: OutputStream = received

                    override fun close() = Unit
                }
            }
        forward.start()
        try {
            Socket(InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1)), forward.localPort).use { socket ->
                socket.getOutputStream().apply {
                    write(secret)
                    write(PAYLOAD)
                    flush()
                }
                assertTrue(opened.await(5, TimeUnit.SECONDS))
                val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
                while (synchronized(received) { received.size() } < PAYLOAD.size && System.nanoTime() < deadline) {
                    Thread.sleep(20)
                }
                assertArrayEquals(PAYLOAD, synchronized(received) { received.toByteArray() })
            }
        } finally {
            forward.stop()
        }
    }

    private companion object {
        val PAYLOAD = "GET / HTTP/1.1\r\n\r\n".toByteArray(Charsets.US_ASCII)
    }
}
