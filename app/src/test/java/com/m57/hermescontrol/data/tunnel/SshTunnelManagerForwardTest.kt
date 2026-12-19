package com.m57.hermescontrol.data.tunnel

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.Socket
import java.net.SocketException
import java.net.SocketTimeoutException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

class SshTunnelManagerForwardTest {
    @Test
    fun `rejected secrets close without opening a channel`() {
        val secret = ForwardSecret.generate()
        val opened = AtomicInteger(0)
        val listener =
            GatedLoopbackForward(secret) { _ ->
                opened.incrementAndGet()
                error("No channel may be opened for a bad secret")
            }
        listener.start()
        try {
            val wrong = ByteArray(ForwardSecret.SIZE) { index -> (secret[index].toInt() xor 0x55).toByte() }
            connect(listener).use { socket ->
                socket.getOutputStream().apply {
                    write(wrong)
                    flush()
                }
                assertClosedByServer(socket)
            }

            connect(listener).use { socket ->
                socket.getOutputStream().apply {
                    write(secret.copyOf(8))
                    flush()
                }
                socket.shutdownOutput()
                assertClosedByServer(socket)
            }

            connect(listener).use { socket ->
                socket.shutdownOutput()
                assertClosedByServer(socket)
            }

            assertEquals(0, opened.get())
        } finally {
            listener.stop()
        }
    }

    @Test
    fun `valid secret opens one channel and relays both directions until either side closes`() {
        val secret = ForwardSecret.generate()
        val channelInput = FeedableInputStream()
        val channelOutput = RecordingOutputStream()
        val opened = CountDownLatch(1)
        val channelClosed = CountDownLatch(1)
        val opens = AtomicInteger(0)
        val listener =
            GatedLoopbackForward(secret) { _ ->
                opens.incrementAndGet()
                opened.countDown()
                FakeChannel(channelInput, channelOutput) { channelClosed.countDown() }
            }
        listener.start()
        try {
            connect(listener).use { client ->
                client.getOutputStream().apply {
                    write(secret)
                    flush()
                }
                assertTrue(opened.await(3, TimeUnit.SECONDS))

                client.getOutputStream().apply {
                    write("to-dashboard".toByteArray())
                    flush()
                }
                assertEquals(
                    "to-dashboard",
                    channelOutput.awaitLength("to-dashboard".length).decodeToString(),
                )

                channelInput.feed("to-client".toByteArray())
                assertEquals(
                    "to-client",
                    readExactly(client.getInputStream(), "to-client".length).decodeToString(),
                )
                assertEquals(1, opens.get())
            }
            assertTrue(channelClosed.await(3, TimeUnit.SECONDS))
            assertEquals(1, opens.get())
        } finally {
            listener.stop()
        }
    }

    @Test
    fun `more than 64 concurrent connections are capped`() {
        val secret = ForwardSecret.generate()
        val opened = CountDownLatch(64)
        val opens = AtomicInteger(0)
        val channels = mutableListOf<FakeChannel>()
        val listener =
            GatedLoopbackForward(secret) { _ ->
                opens.incrementAndGet()
                val channel = FakeChannel(FeedableInputStream(), RecordingOutputStream())
                synchronized(channels) { channels += channel }
                opened.countDown()
                channel
            }
        listener.start()
        val clients = mutableListOf<Socket>()
        try {
            repeat(64) {
                val socket = connect(listener)
                clients += socket
                socket.getOutputStream().apply {
                    write(secret)
                    flush()
                }
            }
            assertTrue(opened.await(5, TimeUnit.SECONDS), "Only ${opens.get()} channels opened")
            assertEquals(64, opens.get())

            val extra = connect(listener)
            try {
                runCatching {
                    extra.getOutputStream().apply {
                        write(secret)
                        flush()
                    }
                }
                assertClosedByServer(extra)
            } finally {
                runCatching { extra.close() }
            }
            assertEquals(64, opens.get())
            assertTrue(synchronized(channels) { channels.none { it.isClosed() } })
        } finally {
            listener.stop()
            clients.forEach { runCatching { it.close() } }
        }
    }

    @Test
    fun `stop closes every live connection and its channel`() {
        val secret = ForwardSecret.generate()
        val opened = CountDownLatch(1)
        val channelClosed = CountDownLatch(1)
        val listener =
            GatedLoopbackForward(secret) { _ ->
                opened.countDown()
                FakeChannel(FeedableInputStream(), RecordingOutputStream()) {
                    channelClosed.countDown()
                }
            }
        listener.start()
        var client: Socket? = null
        try {
            val connected = connect(listener)
            client = connected
            connected.getOutputStream().apply {
                write(secret)
                flush()
            }
            assertTrue(opened.await(3, TimeUnit.SECONDS))
            listener.stop()
            assertTrue(channelClosed.await(3, TimeUnit.SECONDS))
            assertClosedByServer(connected)
        } finally {
            listener.stop()
            runCatching { client?.close() }
        }
    }

    private fun connect(listener: GatedLoopbackForward): Socket =
        Socket(InetAddress.getLoopbackAddress(), listener.localPort).apply { soTimeout = 3_000 }

    private fun assertClosedByServer(socket: Socket) {
        socket.soTimeout = 3_000
        try {
            assertEquals(-1, socket.getInputStream().read())
        } catch (_: SocketException) {
            // A closed peer can surface as a connection reset.
        } catch (e: SocketTimeoutException) {
            throw AssertionError("Connection was not closed by the forward", e)
        }
    }

    private fun readExactly(
        input: InputStream,
        length: Int,
    ): ByteArray {
        val result = ByteArray(length)
        var read = 0
        while (read < length) {
            val count = input.read(result, read, length - read)
            if (count < 0) throw AssertionError("Stream closed after $read of $length bytes")
            read += count
        }
        return result
    }

    private class FakeChannel(
        override val input: InputStream,
        override val output: OutputStream,
        private val onClose: () -> Unit = {},
    ) : GatedLoopbackForward.ForwardChannel {
        private val closed = AtomicBoolean(false)

        fun isClosed(): Boolean = closed.get()

        override fun close() {
            if (!closed.compareAndSet(false, true)) return
            runCatching { input.close() }
            runCatching { output.close() }
            onClose()
        }
    }

    private class FeedableInputStream : InputStream() {
        private val lock = ReentrantLock()
        private val ready = lock.newCondition()
        private val chunks = ArrayDeque<ByteArray>()
        private var closed = false

        fun feed(bytes: ByteArray) {
            lock.withLock {
                chunks.addLast(bytes)
                ready.signalAll()
            }
        }

        override fun read(): Int {
            val one = ByteArray(1)
            return if (read(one, 0, 1) < 0) -1 else one[0].toInt() and 0xff
        }

        override fun read(
            b: ByteArray,
            off: Int,
            len: Int,
        ): Int {
            if (len == 0) return 0
            lock.withLock {
                while (true) {
                    if (closed) throw IOException("Stream closed")
                    val head = chunks.firstOrNull()
                    if (head != null) {
                        val count = minOf(len, head.size)
                        System.arraycopy(head, 0, b, off, count)
                        if (count == head.size) {
                            chunks.removeFirst()
                        } else {
                            chunks[0] = head.copyOfRange(count, head.size)
                        }
                        return count
                    }
                    ready.await()
                }
            }
        }

        override fun close() {
            lock.withLock {
                closed = true
                ready.signalAll()
            }
        }
    }

    private class RecordingOutputStream : OutputStream() {
        private val lock = ReentrantLock()
        private val grown = lock.newCondition()
        private val bytes = ByteArrayOutputStream()

        override fun write(b: Int) {
            write(byteArrayOf(b.toByte()), 0, 1)
        }

        override fun write(
            b: ByteArray,
            off: Int,
            len: Int,
        ) {
            lock.withLock {
                bytes.write(b, off, len)
                grown.signalAll()
            }
        }

        fun awaitLength(length: Int): ByteArray {
            lock.withLock {
                var remaining = TimeUnit.SECONDS.toNanos(3)
                while (bytes.size() < length) {
                    if (remaining <= 0) {
                        throw AssertionError("Expected $length bytes, received ${bytes.size()}")
                    }
                    remaining = grown.awaitNanos(remaining)
                }
                return bytes.toByteArray().copyOf(length)
            }
        }
    }
}
