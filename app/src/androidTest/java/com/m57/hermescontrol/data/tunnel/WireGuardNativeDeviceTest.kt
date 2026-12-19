package com.m57.hermescontrol.data.tunnel

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.m57.hermescontrol.wireguard.WireGuardNative
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.ByteArrayOutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import java.security.MessageDigest
import java.util.Base64
import java.util.Random

/**
 * Loads the real `libhermeswg.so` on the device: catches a missing ABI build,
 * JNI names that no longer match, and 16 KB page-size load failures, none of
 * which a JVM test can see.
 */
@RunWith(AndroidJUnit4::class)
class WireGuardNativeDeviceTest {
    @Test
    fun keysMatchWireGuardTools() {
        assertTrue(WireGuardNative.isAvailable())
        // Pair from wg(8): `echo <private> | wg pubkey`.
        assertEquals(
            "PmueBw7TgiHDyTijvYry7w1ImKcx0pL8gZ7o/5pOXFA=",
            WireGuardNative.publicKey("EGzmn9I/pr4kYXTHN3LVpLN8mD2QpeWJD6Qma6MHnnY="),
        )
        assertNull(WireGuardNative.publicKey("not a key"))
        val generated = WireGuardNative.generatePrivateKey()!!
        assertTrue(WireGuardNative.publicKey(generated) != null)
    }

    @Test
    fun silentPeerIsReportedAsMissingHandshakeAndStopsCleanly() {
        assertTrue(WireGuardNative.isAvailable())
        // Nothing answers WireGuard on the discard port.
        val config =
            WireGuardTunnelConfig(
                privateKey = WireGuardNative.generatePrivateKey()!!,
                addresses = "10.99.0.2/32",
                peerPublicKey = "PmueBw7TgiHDyTijvYry7w1ImKcx0pL8gZ7o/5pOXFA=",
                endpoint = "127.0.0.1:9",
                remoteHost = "10.99.0.1",
                remotePort = 9120,
            )
        val handle =
            WireGuardNative.start(
                config.toUapi(InetAddress.getByName("127.0.0.1")),
                config.interfaceAddresses(),
                config.dnsServers(),
                config.effectiveMtu(1280),
            )
        assertTrue(handle >= 0)
        try {
            val port = WireGuardNative.forward(handle, config.forwardTarget(), ForwardSecret.generate())
            assertTrue(port > 0)
            assertEquals(WireGuardNative.FORWARD_OK, WireGuardNative.forwardStatus(handle, port))
            assertEquals(
                WireGuardNative.PROBE_NO_HANDSHAKE,
                WireGuardNative.probe(handle, config.forwardTarget(), 2_000),
            )
            assertEquals(0L, WireGuardNative.lastHandshake(handle))
        } finally {
            WireGuardNative.stop(handle)
        }
        assertEquals(-1L, WireGuardNative.lastHandshake(handle))
    }

    /**
     * Runs a large transfer through the real native tunnel when instrumentation
     * arguments supply a wg-quick config (`wgConfig`, base64) and sink URL
     * (`wgSinkUrl`, e.g. `http://10.66.0.1:9300`); skipped otherwise.
     */
    @Test(timeout = 120_000L)
    fun sinkTransferThroughRealDevice() {
        val arguments = InstrumentationRegistry.getArguments()
        val encodedConfig = arguments.getString("wgConfig").orEmpty()
        val sinkBaseUrl = arguments.getString("wgSinkUrl").orEmpty()
        assumeTrue(
            "wgConfig and wgSinkUrl instrumentation arguments are required",
            encodedConfig.isNotBlank() && sinkBaseUrl.isNotBlank(),
        )
        assertTrue(WireGuardNative.isAvailable())

        val mtu = arguments.getString("wgMtu")?.toIntOrNull() ?: 1200
        val quickText = String(Base64.getDecoder().decode(encodedConfig), Charsets.UTF_8)
        val parsed = parseWireGuardQuick(quickText)
        val handle = WireGuardNative.start(parsed.settings, parsed.addresses, "", mtu)
        assertTrue(handle >= 0)
        try {
            val base = sinkBaseUrl.trimEnd('/')
            val sinkUrl = URL(if (base.endsWith("/sink")) base else "$base/sink")
            val host = sinkUrl.host.removeSurrounding("[", "]")
            val port = sinkUrl.port.takeIf { it > 0 } ?: 80
            val target = if (':' in host) "[$host]:$port" else "$host:$port"
            val secret = ForwardSecret.generate()
            val localPort = WireGuardNative.forward(handle, target, secret)
            assertTrue(localPort > 0)

            val payloadSize = 8 * 1024 * 1024
            val digest = MessageDigest.getInstance("SHA-256")
            val random = Random(System.nanoTime())
            Socket().use { socket ->
                socket.connect(InetSocketAddress("127.0.0.1", localPort), 10_000)
                socket.soTimeout = 110_000
                socket.getOutputStream().apply {
                    write(secret)
                    write(
                        (
                            "POST ${sinkUrl.path} HTTP/1.1\r\n" +
                                "Host: $target\r\n" +
                                "Content-Type: application/octet-stream\r\n" +
                                "Content-Length: $payloadSize\r\n" +
                                "Connection: close\r\n\r\n"
                        ).toByteArray(Charsets.US_ASCII),
                    )
                    val buffer = ByteArray(64 * 1024)
                    var remaining = payloadSize
                    while (remaining > 0) {
                        random.nextBytes(buffer)
                        val chunk = minOf(buffer.size, remaining)
                        write(buffer, 0, chunk)
                        digest.update(buffer, 0, chunk)
                        remaining -= chunk
                    }
                    flush()
                }
                val input = socket.getInputStream().buffered()
                val header = ByteArrayOutputStream()
                while (true) {
                    val byte = input.read()
                    check(byte >= 0) { "connection closed before response headers" }
                    header.write(byte)
                    val bytes = header.toByteArray()
                    if (bytes.size >= 4 &&
                        bytes[bytes.size - 4] == '\r'.code.toByte() &&
                        bytes[bytes.size - 3] == '\n'.code.toByte() &&
                        bytes[bytes.size - 2] == '\r'.code.toByte() &&
                        bytes[bytes.size - 1] == '\n'.code.toByte()
                    ) {
                        break
                    }
                    check(header.size() < 16 * 1024) { "response headers too large" }
                }
                val statusLine = header.toString(Charsets.ISO_8859_1.name()).substringBefore("\r\n")
                assertTrue("status: $statusLine", statusLine.contains(" 200 "))
                val body = String(input.readBytes(), Charsets.UTF_8).trim()
                val json = JSONObject(body)
                assertEquals(payloadSize.toLong(), json.getLong("bytes"))
                assertEquals(digest.digest().toHex(), json.getString("sha256"))
            }
        } finally {
            WireGuardNative.stop(handle)
        }
    }
}

private data class ParsedWireGuardConfig(
    val settings: String,
    val addresses: String,
)

private fun parseWireGuardQuick(text: String): ParsedWireGuardConfig {
    var section = ""
    var privateKey = ""
    val addresses = mutableListOf<String>()
    var publicKey = ""
    var endpoint = ""
    val allowedIps = mutableListOf<String>()
    for (raw in text.lineSequence()) {
        val line = raw.substringBefore('#').trim()
        if (line.isEmpty()) continue
        if (line.startsWith("[") && line.endsWith("]")) {
            section = line.substring(1, line.length - 1).trim().lowercase()
            continue
        }
        val separator = line.indexOf('=')
        require(separator > 0) { "Bad wg-quick line: $line" }
        val key = line.substring(0, separator).trim().lowercase()
        val value = line.substring(separator + 1).trim()
        when (section) {
            "interface" -> {
                when (key) {
                    "privatekey" -> privateKey = value
                    "address" -> addresses += splitConfigList(value)
                }
            }

            "peer" -> {
                when (key) {
                    "publickey" -> publicKey = value
                    "endpoint" -> endpoint = value
                    "allowedips" -> allowedIps += splitConfigList(value)
                }
            }
        }
    }
    require(privateKey.isNotEmpty()) { "wgConfig has no PrivateKey" }
    require(addresses.isNotEmpty()) { "wgConfig has no Address" }
    require(publicKey.isNotEmpty()) { "wgConfig has no Peer PublicKey" }
    require(endpoint.isNotEmpty()) { "wgConfig has no Endpoint" }
    require(allowedIps.isNotEmpty()) { "wgConfig has no AllowedIPs" }
    val settings =
        buildString {
            appendLine("private_key=${keyHex(privateKey)}")
            appendLine("replace_peers=true")
            appendLine("public_key=${keyHex(publicKey)}")
            appendLine("endpoint=${uapiEndpoint(endpoint)}")
            appendLine("replace_allowed_ips=true")
            for (allowed in allowedIps) {
                appendLine("allowed_ip=${withPrefix(allowed)}")
            }
        }
    return ParsedWireGuardConfig(
        settings = settings,
        addresses = addresses.joinToString(",") { it.substringBefore('/') },
    )
}

private fun splitConfigList(value: String): List<String> = value.split(',').map { it.trim() }.filter { it.isNotEmpty() }

private fun keyHex(value: String): String {
    val decoded = Base64.getDecoder().decode(value.trim())
    require(decoded.size == 32) { "WireGuard key must be 32 bytes" }
    return decoded.toHex()
}

private fun uapiEndpoint(value: String): String {
    val host: String
    val port: String
    if (value.startsWith("[")) {
        val close = value.indexOf(']')
        require(close > 0 && value.getOrNull(close + 1) == ':') { "Bad endpoint: $value" }
        host = value.substring(1, close)
        port = value.substring(close + 2)
    } else {
        val colon = value.lastIndexOf(':')
        require(colon > 0) { "Bad endpoint: $value" }
        host = value.substring(0, colon)
        port = value.substring(colon + 1)
    }
    val resolved = InetAddress.getByName(host).hostAddress ?: error("Cannot resolve endpoint $host")
    return if (':' in resolved) "[$resolved]:$port" else "$resolved:$port"
}

private fun withPrefix(value: String): String =
    when {
        '/' in value -> value
        ':' in value -> "$value/128"
        else -> "$value/32"
    }

private fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }
