package com.m57.hermescontrol.ui.signin

import com.m57.hermescontrol.data.tunnel.SshTunnelRouting
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.io.IOException
import java.io.InputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import javax.net.SocketFactory

private const val PROXY_USERNAME = "hermes"
private const val PASSWORD_BYTES = 32
private const val REALM_BYTES = 18
private const val REQUEST_HEAD_MAX_BYTES = 32 * 1024
private const val REQUEST_HEAD_TIMEOUT_MS = 10_000
private const val ACCEPT_RETRY_DELAY_MS = 50L
private const val MAX_CONNECTIONS = 32
private const val ACCEPT_BACKLOG = 50
private const val RELAY_BUFFER_BYTES = 8 * 1024
private const val RELAY_JOIN_TIMEOUT_MS = 1_000L

internal const val PROXY_DIAL_TIMEOUT_MS = 15_000

internal fun interface SignInDialer {
    fun dial(
        host: String,
        port: Int,
        timeoutMs: Int,
    ): Socket
}

/**
 * Connects via [socketFactory] with a tunnel-aware unresolved address. The
 * routing socket factory sends covered destinations to the tunnel forward (with
 * the forward's secret), refuses tunnel-required-but-uncovered destinations,
 * and resolves other hosts with the system DNS.
 */
internal fun dialThroughSocketFactory(
    socketFactory: SocketFactory,
    host: String,
    port: Int,
    timeoutMs: Int,
): Socket {
    val socket = socketFactory.createSocket()
    try {
        socket.connect(InetSocketAddress.createUnresolved(host, port), timeoutMs)
        return socket
    } catch (e: Exception) {
        runCatching { socket.close() }
        throw e
    }
}

/**
 * Loopback HTTP proxy for the in-app tunnel sign-in browser. Every connection
 * must present the session's Basic credentials; CONNECT tunnels and
 * absolute-form HTTP requests are dialed through [SignInDialer].
 */
internal class SignInProxy(
    private val dialer: SignInDialer =
        SignInDialer { host, port, timeoutMs ->
            dialThroughSocketFactory(SshTunnelRouting.socketFactory, host, port, timeoutMs)
        },
) : Closeable {
    constructor(socketFactory: SocketFactory) : this(
        SignInDialer { host, port, timeoutMs ->
            dialThroughSocketFactory(socketFactory, host, port, timeoutMs)
        },
    )

    private val random = SecureRandom()
    val username: String = PROXY_USERNAME
    val password: String = randomToken(random, PASSWORD_BYTES)
    val realm: String = randomToken(random, REALM_BYTES)
    private val expectedToken: String =
        Base64.getEncoder().encodeToString("$username:$password".toByteArray(Charsets.UTF_8))
    private val server = ServerSocket(0, ACCEPT_BACKLOG, InetAddress.getByName("127.0.0.1"))
    val port: Int get() = server.localPort

    private val closed = AtomicBoolean(false)
    private val connections = AtomicInteger(0)
    private val activeSockets = ConcurrentHashMap.newKeySet<Socket>()
    private val acceptThread =
        Thread({ acceptLoop() }, "signin-proxy-accept").apply {
            isDaemon = true
            start()
        }

    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        runCatching { server.close() }
        acceptThread.interrupt()
        // Relay threads remove sockets concurrently. Iterate the key set itself: its iterator
        // is weakly consistent, while toList() threw when a socket left mid-copy.
        for (socket in activeSockets) runCatching { socket.close() }
        activeSockets.clear()
    }

    private fun acceptLoop() {
        while (!closed.get()) {
            val client =
                try {
                    server.accept()
                } catch (_: IOException) {
                    if (closed.get()) break
                    try {
                        Thread.sleep(ACCEPT_RETRY_DELAY_MS)
                    } catch (_: InterruptedException) {
                        Thread.currentThread().interrupt()
                        break
                    }
                    continue
                }
            if (closed.get()) {
                runCatching { client.close() }
                break
            }
            val count = connections.incrementAndGet()
            if (count > MAX_CONNECTIONS) {
                connections.decrementAndGet()
                runCatching { client.close() }
                continue
            }
            activeSockets.add(client)
            val handler =
                Thread(
                    {
                        try {
                            handle(client)
                        } catch (_: Exception) {
                            // handle() already released the client and its slot.
                        }
                    },
                    "signin-proxy-$count",
                )
            handler.isDaemon = true
            try {
                handler.start()
            } catch (_: Throwable) {
                activeSockets.remove(client)
                connections.decrementAndGet()
                runCatching { client.close() }
            }
        }
    }

    private fun handle(client: Socket) {
        try {
            client.soTimeout = REQUEST_HEAD_TIMEOUT_MS
            val head: HeadRead.Complete =
                when (val result = readRequestHead(client.getInputStream())) {
                    null -> {
                        return
                    }

                    HeadRead.TooLarge -> {
                        respond(client, 431, "Request Header Fields Too Large", "Request header too large.")
                        return
                    }

                    is HeadRead.Complete -> {
                        result
                    }
                }
            client.soTimeout = 0
            val request = parseRequest(head.head)
            if (request == null) {
                respond(client, 400, "Bad Request", "Bad request.")
                return
            }
            if (!authorized(request.proxyAuthorization)) {
                respond(
                    client,
                    407,
                    "Proxy Authentication Required",
                    "Proxy authentication required.",
                    extraHeaders = "Proxy-Authenticate: Basic realm=\"$realm\"\r\n",
                )
                return
            }
            if (request.method == "CONNECT") {
                handleConnect(client, request, head.extra)
            } else {
                handleHttp(client, request, head.extra)
            }
        } catch (_: SocketTimeoutException) {
            // Slow or idle client.
        } catch (_: IOException) {
            // The client closed or the upstream failed.
        } finally {
            connections.decrementAndGet()
            activeSockets.remove(client)
            runCatching { client.close() }
        }
    }

    private fun handleConnect(
        client: Socket,
        request: ProxyRequest,
        extra: ByteArray,
    ) {
        val authority = parseAuthority(request.target)
        if (authority == null) {
            respond(client, 400, "Bad Request", "Invalid CONNECT target.")
            return
        }
        val upstream = dialUpstream(client, authority.first, authority.second) ?: return
        try {
            val clientOut = client.getOutputStream()
            clientOut.write("HTTP/1.1 200 Connection Established\r\n\r\n".toByteArray(Charsets.US_ASCII))
            clientOut.flush()
            if (extra.isNotEmpty()) {
                val upstreamOut = upstream.getOutputStream()
                upstreamOut.write(extra)
                upstreamOut.flush()
            }
            relay(client, upstream)
        } finally {
            activeSockets.remove(upstream)
            runCatching { upstream.close() }
        }
    }

    private fun handleHttp(
        client: Socket,
        request: ProxyRequest,
        extra: ByteArray,
    ) {
        val url = request.target.toHttpUrlOrNull()
        if (url == null || url.scheme != "http") {
            respond(client, 400, "Bad Request", "Only CONNECT and absolute http:// requests are supported.")
            return
        }
        val upstream = dialUpstream(client, url.host, url.port) ?: return
        try {
            val originForm =
                buildString {
                    append(url.encodedPath)
                    url.encodedQuery?.let { query ->
                        append('?')
                        append(query)
                    }
                }
            val rewritten =
                buildString {
                    append(request.method)
                    append(' ')
                    append(originForm)
                    append(' ')
                    append(request.version)
                    append("\r\n")
                    request.headers.forEach { line ->
                        val colon = line.indexOf(':')
                        if (colon <= 0) return@forEach
                        val name = line.substring(0, colon).trim()
                        if (name.equals("Proxy-Authorization", ignoreCase = true) ||
                            name.equals("Proxy-Connection", ignoreCase = true) ||
                            name.equals("Connection", ignoreCase = true) ||
                            name.equals("Keep-Alive", ignoreCase = true)
                        ) {
                            return@forEach
                        }
                        append(line).append("\r\n")
                    }
                    append("Connection: close\r\n\r\n")
                }
            val upstreamOut = upstream.getOutputStream()
            upstreamOut.write(rewritten.toByteArray(Charsets.ISO_8859_1))
            if (extra.isNotEmpty()) upstreamOut.write(extra)
            upstreamOut.flush()
            relay(client, upstream)
        } finally {
            activeSockets.remove(upstream)
            runCatching { upstream.close() }
        }
    }

    private fun dialUpstream(
        client: Socket,
        host: String,
        port: Int,
    ): Socket? =
        try {
            dialer.dial(host, port, PROXY_DIAL_TIMEOUT_MS).also { socket -> activeSockets.add(socket) }
        } catch (_: Exception) {
            respond(client, 502, "Bad Gateway", "Bad Gateway.")
            null
        }

    private fun relay(
        client: Socket,
        upstream: Socket,
    ) {
        val clientToUpstream =
            Thread(
                { copyDirection(client, upstream, halfCloseOutput = true) },
                "signin-proxy-relay",
            ).apply {
                isDaemon = true
                start()
            }
        try {
            copyDirection(upstream, client, halfCloseOutput = false)
        } finally {
            runCatching { client.close() }
            runCatching { upstream.close() }
            runCatching { clientToUpstream.join(RELAY_JOIN_TIMEOUT_MS) }
        }
    }

    private fun copyDirection(
        from: Socket,
        to: Socket,
        halfCloseOutput: Boolean,
    ) {
        try {
            val input = from.getInputStream()
            val output = to.getOutputStream()
            val buffer = ByteArray(RELAY_BUFFER_BYTES)
            while (true) {
                val read = input.read(buffer)
                if (read < 0) break
                if (read > 0) {
                    output.write(buffer, 0, read)
                    output.flush()
                }
            }
            runCatching { output.flush() }
            if (halfCloseOutput) runCatching { to.shutdownOutput() }
        } catch (_: IOException) {
            // Peer closed.
        }
    }

    private fun authorized(header: String?): Boolean {
        val value = header?.trim() ?: return false
        val space = value.indexOf(' ')
        if (space <= 0) return false
        if (!value.substring(0, space).equals("Basic", ignoreCase = true)) return false
        val token = value.substring(space + 1).trim()
        return MessageDigest.isEqual(
            expectedToken.toByteArray(Charsets.US_ASCII),
            token.toByteArray(Charsets.US_ASCII),
        )
    }

    private fun readRequestHead(input: InputStream): HeadRead? {
        val accumulated = ByteArrayOutputStream()
        val buffer = ByteArray(RELAY_BUFFER_BYTES)
        while (true) {
            val read = input.read(buffer)
            if (read < 0) return null
            accumulated.write(buffer, 0, read)
            val bytes = accumulated.toByteArray()
            val end = headEnd(bytes)
            if (end != null) {
                if (end > REQUEST_HEAD_MAX_BYTES) return HeadRead.TooLarge
                val head = String(bytes, 0, end, Charsets.ISO_8859_1)
                val extra = if (end < bytes.size) bytes.copyOfRange(end, bytes.size) else ByteArray(0)
                return HeadRead.Complete(head, extra)
            }
            if (bytes.size > REQUEST_HEAD_MAX_BYTES) return HeadRead.TooLarge
        }
    }

    private fun parseRequest(head: String): ProxyRequest? {
        val lines = head.split(Regex("\\r?\\n"))
        val requestLine = lines.firstOrNull()?.trim().orEmpty()
        if (requestLine.isEmpty()) return null
        val tokens = requestLine.split(Regex("\\s+"))
        if (tokens.size != 3 || !tokens[2].startsWith("HTTP/")) return null
        val headers = lines.drop(1).filter { it.isNotEmpty() }
        var proxyAuthorization: String? = null
        for (line in headers) {
            val colon = line.indexOf(':')
            if (colon <= 0) return null
            val name = line.substring(0, colon).trim()
            if (name.equals("Proxy-Authorization", ignoreCase = true) && proxyAuthorization == null) {
                proxyAuthorization = line.substring(colon + 1).trim()
            }
        }
        return ProxyRequest(
            method = tokens[0],
            target = tokens[1],
            version = tokens[2],
            headers = headers,
            proxyAuthorization = proxyAuthorization,
        )
    }

    private fun parseAuthority(target: String): Pair<String, Int>? {
        val text = target.trim()
        if (text.isEmpty()) return null
        val (host, portText) =
            if (text.startsWith("[")) {
                val close = text.indexOf(']')
                if (close < 0 || text.getOrNull(close + 1) != ':') return null
                text.substring(1, close) to text.substring(close + 2)
            } else {
                val colon = text.lastIndexOf(':')
                if (colon <= 0 || ':' in text.substring(0, colon)) return null
                text.substring(0, colon) to text.substring(colon + 1)
            }
        val port = portText.toIntOrNull()?.takeIf { it in 1..65535 } ?: return null
        if (host.isBlank()) return null
        return host to port
    }

    private fun respond(
        client: Socket,
        code: Int,
        reason: String,
        body: String,
        extraHeaders: String = "",
    ) {
        val bytes = body.toByteArray(Charsets.UTF_8)
        val head =
            buildString {
                append("HTTP/1.1 ")
                append(code)
                append(' ')
                append(reason)
                append("\r\n")
                append("Content-Type: text/plain; charset=utf-8\r\n")
                append("Content-Length: ")
                append(bytes.size)
                append("\r\n")
                append(extraHeaders)
                append("Connection: close\r\n\r\n")
            }
        val output = client.getOutputStream()
        output.write(head.toByteArray(Charsets.US_ASCII))
        if (bytes.isNotEmpty()) output.write(bytes)
        output.flush()
    }

    private sealed interface HeadRead {
        class Complete(
            val head: String,
            val extra: ByteArray,
        ) : HeadRead

        data object TooLarge : HeadRead
    }

    private class ProxyRequest(
        val method: String,
        val target: String,
        val version: String,
        val headers: List<String>,
        val proxyAuthorization: String?,
    )

    private companion object {
        fun randomToken(
            random: SecureRandom,
            byteCount: Int,
        ): String =
            Base64
                .getUrlEncoder()
                .withoutPadding()
                .encodeToString(ByteArray(byteCount).also(random::nextBytes))

        fun headEnd(bytes: ByteArray): Int? {
            for (i in bytes.indices) {
                if (bytes[i] != '\n'.code.toByte()) continue
                if (i >= 3 &&
                    bytes[i - 1] == '\r'.code.toByte() &&
                    bytes[i - 2] == '\n'.code.toByte() &&
                    bytes[i - 3] == '\r'.code.toByte()
                ) {
                    return i + 1
                }
                if (i >= 1 && bytes[i - 1] == '\n'.code.toByte()) return i + 1
            }
            return null
        }
    }
}
