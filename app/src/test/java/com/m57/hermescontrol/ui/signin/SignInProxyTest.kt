package com.m57.hermescontrol.ui.signin

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.IOException
import java.io.InputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketAddress
import java.util.Base64
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import javax.net.SocketFactory

class SignInProxyTest {
    @Test
    fun `missing proxy credentials return 407 without dialing`() {
        val dials = AtomicInteger(0)
        val proxy =
            SignInProxy(
                SignInDialer { _, _, _ ->
                    dials.incrementAndGet()
                    throw IOException("must not dial")
                },
            )
        try {
            Socket().connectTo(proxy).use { socket ->
                write(
                    socket,
                    "CONNECT 127.0.0.1:9 HTTP/1.1\r\nHost: 127.0.0.1:9\r\n\r\n",
                )
                val head = readHead(socket.getInputStream())
                assertTrue(head.startsWith("HTTP/1.1 407 Proxy Authentication Required"))
                assertTrue(head.contains("Proxy-Authenticate: Basic realm=\"${proxy.realm}\""))
            }
            assertEquals(0, dials.get())
        } finally {
            proxy.close()
        }
    }

    @Test
    fun `wrong proxy credentials return 407 without dialing`() {
        val dials = AtomicInteger(0)
        val proxy =
            SignInProxy(
                SignInDialer { _, _, _ ->
                    dials.incrementAndGet()
                    throw IOException("must not dial")
                },
            )
        try {
            Socket().connectTo(proxy).use { socket ->
                write(
                    socket,
                    "CONNECT 127.0.0.1:9 HTTP/1.1\r\n" +
                        "Host: 127.0.0.1:9\r\n" +
                        "Proxy-Authorization: ${basicAuth(proxy, password = "wrong")}\r\n\r\n",
                )
                val head = readHead(socket.getInputStream())
                assertTrue(head.startsWith("HTTP/1.1 407 Proxy Authentication Required"))
            }
            assertEquals(0, dials.get())
        } finally {
            proxy.close()
        }
    }

    @Test
    fun `CONNECT relays bytes to the injected destination`() {
        val destination = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        val serverError = AtomicReference<Throwable?>()
        val serverDone = CountDownLatch(1)
        val serverThread =
            Thread(
                {
                    try {
                        destination.accept().use { connection ->
                            connection.soTimeout = 5_000
                            val ping = ByteArray(4)
                            readFully(connection.getInputStream(), ping)
                            assertEquals("ping", String(ping, Charsets.US_ASCII))
                            connection.getOutputStream().write("pong".toByteArray(Charsets.US_ASCII))
                            connection.getOutputStream().flush()
                        }
                    } catch (t: Throwable) {
                        serverError.set(t)
                    } finally {
                        serverDone.countDown()
                    }
                },
                "fake-connect-destination",
            ).apply {
                isDaemon = true
                start()
            }
        val dialedHost = AtomicReference<String>()
        val dialedPort = AtomicInteger()
        val dialedTimeout = AtomicInteger()
        val proxy =
            SignInProxy(
                SignInDialer { host, port, timeoutMs ->
                    dialedHost.set(host)
                    dialedPort.set(port)
                    dialedTimeout.set(timeoutMs)
                    Socket().apply {
                        connect(InetSocketAddress(host, port), 5_000)
                        soTimeout = 5_000
                    }
                },
            )
        try {
            Socket().connectTo(proxy).use { socket ->
                write(
                    socket,
                    "CONNECT 127.0.0.1:${destination.localPort} HTTP/1.1\r\n" +
                        "Host: 127.0.0.1:${destination.localPort}\r\n" +
                        "Proxy-Authorization: ${basicAuth(proxy)}\r\n\r\n",
                )
                val head = readHead(socket.getInputStream())
                assertTrue(head.startsWith("HTTP/1.1 200 Connection Established"))
                socket.getOutputStream().write("ping".toByteArray(Charsets.US_ASCII))
                socket.getOutputStream().flush()
                val pong = ByteArray(4)
                readFully(socket.getInputStream(), pong)
                assertEquals("pong", String(pong, Charsets.US_ASCII))
            }
            assertTrue(serverDone.await(5, TimeUnit.SECONDS))
            assertNull(serverError.get())
            assertEquals("127.0.0.1", dialedHost.get())
            assertEquals(destination.localPort, dialedPort.get())
            assertEquals(PROXY_DIAL_TIMEOUT_MS, dialedTimeout.get())
        } finally {
            proxy.close()
            runCatching { destination.close() }
            serverThread.join(5_000)
        }
    }

    @Test
    fun `absolute GET rewrites request line headers and connection`() {
        val destination = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        val receivedHead = AtomicReference<String>()
        val serverError = AtomicReference<Throwable?>()
        val serverDone = CountDownLatch(1)
        Thread(
            {
                try {
                    destination.accept().use { connection ->
                        connection.soTimeout = 5_000
                        receivedHead.set(readHead(connection.getInputStream()))
                        val response =
                            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                        connection.getOutputStream().write(response.toByteArray(Charsets.US_ASCII))
                        connection.getOutputStream().flush()
                    }
                } catch (t: Throwable) {
                    serverError.set(t)
                } finally {
                    serverDone.countDown()
                }
            },
            "fake-http-destination",
        ).apply {
            isDaemon = true
            start()
        }
        val dialedPort = AtomicInteger()
        val proxy =
            SignInProxy(
                SignInDialer { host, port, _ ->
                    if (host != "127.0.0.1") throw IOException("unexpected host")
                    dialedPort.set(port)
                    Socket().apply {
                        connect(InetSocketAddress(host, port), 5_000)
                        soTimeout = 5_000
                    }
                },
            )
        try {
            Socket().connectTo(proxy).use { socket ->
                write(
                    socket,
                    "GET http://127.0.0.1:${destination.localPort}/a/b?x=1 HTTP/1.1\r\n" +
                        "Host: 127.0.0.1:${destination.localPort}\r\n" +
                        "Proxy-Authorization: ${basicAuth(proxy)}\r\n" +
                        "Proxy-Connection: keep-alive\r\n" +
                        "Connection: keep-alive\r\n" +
                        "X-Test: yes\r\n\r\n",
                )
                val response = String(socket.getInputStream().readBytes(), Charsets.ISO_8859_1)
                assertTrue(response.startsWith("HTTP/1.1 200 OK"))
                assertTrue(response.endsWith("ok"))
            }
            assertTrue(serverDone.await(5, TimeUnit.SECONDS))
            assertNull(serverError.get())
            val head = checkNotNull(receivedHead.get())
            val lines = head.trimEnd('\r', '\n').split(Regex("\r?\n"))
            assertEquals("GET /a/b?x=1 HTTP/1.1", lines[0])
            val headerNames = lines.drop(1).map { it.substringBefore(':').trim().lowercase() }
            assertFalse("proxy-authorization" in headerNames)
            assertFalse("proxy-connection" in headerNames)
            assertTrue(lines.any { it.equals("Connection: close", ignoreCase = true) })
            assertTrue(lines.any { it.startsWith("Host:", ignoreCase = true) })
            assertTrue(lines.any { it.startsWith("X-Test:", ignoreCase = true) })
            assertEquals(destination.localPort, dialedPort.get())
        } finally {
            proxy.close()
            runCatching { destination.close() }
        }
    }

    @Test
    fun `tunnel required uncovered destination returns 502`() {
        val failingFactory =
            object : SocketFactory() {
                override fun createSocket(): Socket =
                    object : Socket() {
                        override fun connect(
                            endpoint: SocketAddress,
                            timeout: Int,
                        ): Unit = throw IOException("Tunnel is not connected")
                    }

                override fun createSocket(
                    host: String,
                    port: Int,
                ): Socket = createSocket()

                override fun createSocket(
                    host: String,
                    port: Int,
                    localHost: InetAddress?,
                    localPort: Int,
                ): Socket = createSocket()

                override fun createSocket(
                    host: InetAddress,
                    port: Int,
                ): Socket = createSocket()

                override fun createSocket(
                    address: InetAddress,
                    port: Int,
                    localAddress: InetAddress?,
                    localPort: Int,
                ): Socket = createSocket()
            }
        val proxy = SignInProxy(failingFactory)
        try {
            Socket().connectTo(proxy).use { socket ->
                write(
                    socket,
                    "CONNECT 10.0.0.5:9120 HTTP/1.1\r\n" +
                        "Host: 10.0.0.5:9120\r\n" +
                        "Proxy-Authorization: ${basicAuth(proxy)}\r\n\r\n",
                )
                val head = readHead(socket.getInputStream())
                assertTrue(head.startsWith("HTTP/1.1 502 Bad Gateway"))
                val body = String(socket.getInputStream().readBytes(), Charsets.UTF_8)
                assertTrue(body.isNotBlank())
            }
        } finally {
            proxy.close()
        }
    }

    private fun Socket.connectTo(proxy: SignInProxy): Socket =
        apply {
            connect(InetSocketAddress(InetAddress.getByName("127.0.0.1"), proxy.port), 5_000)
            soTimeout = 5_000
        }

    private fun basicAuth(
        proxy: SignInProxy,
        username: String = proxy.username,
        password: String = proxy.password,
    ): String =
        "Basic " +
            Base64.getEncoder().encodeToString("$username:$password".toByteArray(Charsets.UTF_8))

    private fun write(
        socket: Socket,
        text: String,
    ) {
        socket.getOutputStream().write(text.toByteArray(Charsets.ISO_8859_1))
        socket.getOutputStream().flush()
    }

    private fun readHead(input: InputStream): String {
        val out = StringBuilder()
        var done = false
        while (!done) {
            val b = input.read()
            if (b < 0) {
                done = true
            } else {
                out.append(b.toChar())
                val text = out.toString()
                if (text.endsWith("\r\n\r\n") || text.endsWith("\n\n")) done = true
            }
        }
        return out.toString()
    }

    private fun readFully(
        input: InputStream,
        buffer: ByteArray,
    ) {
        var read = 0
        while (read < buffer.size) {
            val n = input.read(buffer, read, buffer.size - read)
            if (n < 0) throw IOException("Unexpected end of stream")
            read += n
        }
    }
}
