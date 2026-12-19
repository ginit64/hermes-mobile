package com.m57.hermescontrol.data.tunnel

import kotlinx.serialization.Serializable
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import java.net.Inet6Address
import java.net.InetAddress
import java.util.Base64
import java.util.Locale

/** Field that keeps a stored WireGuard tunnel from being used. */
enum class WireGuardTunnelProblem {
    PRIVATE_KEY,
    ADDRESS,
    DNS,
    MTU,
    PEER_PUBLIC_KEY,
    PRESHARED_KEY,
    ENDPOINT,
    ALLOWED_IPS,
    KEEPALIVE,
    REMOTE_HOST,
    REMOTE_PORT,
}

/**
 * One WireGuard peer that carries a dashboard origin, run inside the app
 * (wireguard-go + gVisor netstack) instead of through Android's VpnService,
 * so it works next to another VPN app.
 *
 * As with [SshTunnelConfig], the dashboard URL keeps the address the dashboard
 * has inside the WireGuard network, and only the TCP socket is re-routed to a
 * loopback forward. [remoteHost]:[remotePort] is that address as seen through
 * the tunnel; it defaults to the URL's own host and port.
 *
 * Field formats follow wg-quick: keys are base64, [addresses] and [allowedIps]
 * are comma-separated CIDRs, [dns] is a comma-separated list of IPs and
 * [endpoint] is `host:port` (`[v6]:port` for IPv6 literals).
 */
@Serializable
data class WireGuardTunnelConfig(
    val enabled: Boolean = true,
    val privateKey: String = "",
    val addresses: String = "",
    val dns: String = "",
    val mtu: Int = DEFAULT_MTU,
    val peerPublicKey: String = "",
    val presharedKey: String = "",
    val endpoint: String = "",
    val allowedIps: String = DEFAULT_ALLOWED_IPS,
    val persistentKeepalive: Int = 0,
    val remoteHost: String = "",
    val remotePort: Int = SshTunnelConfig.DEFAULT_REMOTE_PORT,
) {
    /** Null when every field is usable; the first bad field otherwise. */
    fun problem(): WireGuardTunnelProblem? =
        when {
            !isKey(privateKey) -> {
                WireGuardTunnelProblem.PRIVATE_KEY
            }

            !isCidrList(addresses) -> {
                WireGuardTunnelProblem.ADDRESS
            }

            dns.isNotBlank() && splitList(dns).any { parseIpLiteral(it) == null } -> {
                WireGuardTunnelProblem.DNS
            }

            mtu !in MIN_MTU..MAX_MTU -> {
                WireGuardTunnelProblem.MTU
            }

            !isKey(peerPublicKey) -> {
                WireGuardTunnelProblem.PEER_PUBLIC_KEY
            }

            presharedKey.isNotBlank() && !isKey(presharedKey) -> {
                WireGuardTunnelProblem.PRESHARED_KEY
            }

            parseEndpoint(endpoint) == null -> {
                WireGuardTunnelProblem.ENDPOINT
            }

            !isCidrList(allowedIps) -> {
                WireGuardTunnelProblem.ALLOWED_IPS
            }

            persistentKeepalive !in 0..MAX_KEEPALIVE -> {
                WireGuardTunnelProblem.KEEPALIVE
            }

            remoteHost.isBlank() || remoteHost.any { it.isWhitespace() || it == '/' } -> {
                WireGuardTunnelProblem.REMOTE_HOST
            }

            remotePort !in 1..65535 -> {
                WireGuardTunnelProblem.REMOTE_PORT
            }

            else -> {
                null
            }
        }

    /** Host part of [endpoint], or null when it does not parse. */
    fun endpointHost(): String? = parseEndpoint(endpoint)?.first

    /** Port part of [endpoint], or null when it does not parse. */
    fun endpointPort(): Int? = parseEndpoint(endpoint)?.second

    /** Interface addresses without prefixes, for the in-process network stack. */
    fun interfaceAddresses(): String = splitList(addresses).joinToString(",") { it.substringBefore('/') }

    /** DNS servers for resolving a [remoteHost] name inside the tunnel. */
    fun dnsServers(): String = splitList(dns).joinToString(",")

    /** `host:port` that the forward dials inside the tunnel. */
    fun forwardTarget(): String = if (':' in remoteHost) "[$remoteHost]:$remotePort" else "$remoteHost:$remotePort"

    /**
     * Settings in wg(8) `set` syntax for [endpointAddress], the endpoint host
     * already resolved outside the tunnel. Assumes [problem] is null.
     */
    fun toUapi(endpointAddress: InetAddress): String =
        buildString {
            appendLine("private_key=${keyHex(privateKey)}")
            appendLine("replace_peers=true")
            appendLine("public_key=${keyHex(peerPublicKey)}")
            if (presharedKey.isNotBlank()) appendLine("preshared_key=${keyHex(presharedKey)}")
            val host = endpointAddress.hostAddress?.substringBefore('%')
            val endpointText = if (endpointAddress is Inet6Address) "[$host]" else host
            appendLine("endpoint=$endpointText:${endpointPort()}")
            appendLine("persistent_keepalive_interval=$persistentKeepalive")
            appendLine("replace_allowed_ips=true")
            splitList(allowedIps).forEach { appendLine("allowed_ip=${withPrefix(it)}") }
        }

    /**
     * Identity of a usable tunnel. A running tunnel whose [changeToken] still
     * matches does not need to be restarted when the app re-syncs.
     */
    fun changeToken(): String =
        listOf(
            enabled,
            privateKey.hashCode(),
            addresses,
            dns,
            mtu,
            peerPublicKey,
            presharedKey.hashCode(),
            endpoint,
            allowedIps,
            persistentKeepalive,
            remoteHost,
            remotePort,
        ).joinToString("|")

    /** Copy without the keys, for logs and diagnostics. */
    override fun toString(): String =
        "WireGuardTunnelConfig(endpoint=$endpoint, addresses=$addresses, remoteHost=$remoteHost, remotePort=$remotePort)"

    companion object {
        /** Fits inside another VPN's tunnel on any common link. */
        const val DEFAULT_MTU = 1280
        const val DEFAULT_ALLOWED_IPS = "0.0.0.0/0, ::/0"
        private const val MIN_MTU = 576
        private const val MAX_MTU = 65535
        private const val MAX_KEEPALIVE = 65535
    }
}

/** Why a wg-quick file could not be imported. Mapped to strings by the UI. */
enum class WireGuardImportProblem {
    NO_INTERFACE,
    NO_PEER,
    MULTIPLE_PEERS,
    BAD_LINE,
}

class WireGuardImportException(
    val problem: WireGuardImportProblem,
) : IllegalArgumentException("Cannot import WireGuard configuration: $problem")

/**
 * Reads a wg-quick configuration (the `.conf` file WireGuard servers hand out)
 * into [base], keeping its [WireGuardTunnelConfig.enabled] flag and dashboard
 * address. Only the fields a single-peer user-space client needs are read;
 * wg-quick hooks such as PostUp or Table are ignored. Values are not validated
 * here: [WireGuardTunnelConfig.problem] reports the first bad one.
 */
fun importWireGuardQuickConfig(
    text: String,
    base: WireGuardTunnelConfig,
): WireGuardTunnelConfig {
    var section: String? = null
    var sawInterface = false
    var peers = 0
    val addresses = mutableListOf<String>()
    val dns = mutableListOf<String>()
    val allowedIps = mutableListOf<String>()
    var config = base.copy(addresses = "", dns = "", allowedIps = "", presharedKey = "", persistentKeepalive = 0)

    for (raw in text.lineSequence()) {
        val line = raw.substringBefore('#').trim()
        if (line.isEmpty()) continue
        if (line.startsWith("[") && line.endsWith("]")) {
            section = line.substring(1, line.length - 1).trim().lowercase(Locale.ROOT)
            when (section) {
                "interface" -> sawInterface = true
                "peer" -> peers++
            }
            continue
        }
        val separator = line.indexOf('=')
        if (separator <= 0 || section == null) throw WireGuardImportException(WireGuardImportProblem.BAD_LINE)
        val key = line.substring(0, separator).trim().lowercase(Locale.ROOT)
        val value = line.substring(separator + 1).trim()
        when (section) {
            "interface" -> {
                when (key) {
                    "privatekey" -> config = config.copy(privateKey = value)
                    "address" -> addresses += splitList(value)
                    "dns" -> dns += splitList(value).filter { parseIpLiteral(it) != null }
                    "mtu" -> config = config.copy(mtu = value.toIntOrNull() ?: -1)
                }
            }

            "peer" -> {
                if (peers > 1) throw WireGuardImportException(WireGuardImportProblem.MULTIPLE_PEERS)
                when (key) {
                    "publickey" -> {
                        config = config.copy(peerPublicKey = value)
                    }

                    "presharedkey" -> {
                        config = config.copy(presharedKey = value)
                    }

                    "endpoint" -> {
                        config = config.copy(endpoint = value)
                    }

                    "allowedips" -> {
                        allowedIps += splitList(value)
                    }

                    "persistentkeepalive" -> {
                        config =
                            config.copy(
                                persistentKeepalive =
                                    if (value.equals("off", ignoreCase = true)) 0 else value.toIntOrNull() ?: -1,
                            )
                    }
                }
            }
        }
    }
    if (!sawInterface) throw WireGuardImportException(WireGuardImportProblem.NO_INTERFACE)
    if (peers == 0) throw WireGuardImportException(WireGuardImportProblem.NO_PEER)
    if (peers > 1) throw WireGuardImportException(WireGuardImportProblem.MULTIPLE_PEERS)
    return config.copy(
        addresses = addresses.joinToString(", "),
        // wg-quick DNS may also list search domains; only server addresses apply here.
        dns = dns.joinToString(", "),
        allowedIps = allowedIps.joinToString(", ").ifEmpty { WireGuardTunnelConfig.DEFAULT_ALLOWED_IPS },
    )
}

private const val KEY_BYTES = 32

private fun splitList(value: String): List<String> = value.split(',').map { it.trim() }.filter { it.isNotEmpty() }

private fun isKey(value: String): Boolean = decodeKey(value) != null

private fun decodeKey(value: String): ByteArray? =
    runCatching { Base64.getDecoder().decode(value.trim()) }
        .getOrNull()
        ?.takeIf { it.size == KEY_BYTES }

private fun keyHex(value: String): String = decodeKey(value)!!.joinToString("") { "%02x".format(it) }

private fun withPrefix(cidr: String): String =
    when {
        '/' in cidr -> cidr
        ':' in cidr -> "$cidr/128"
        else -> "$cidr/32"
    }

private fun isCidrList(value: String): Boolean {
    val entries = splitList(value)
    return entries.isNotEmpty() &&
        entries.all { entry ->
            val address = parseIpLiteral(entry.substringBefore('/')) ?: return@all false
            val prefix = entry.substringAfter('/', missingDelimiterValue = "")
            val maxPrefix = if (address is Inet6Address) 128 else 32
            prefix.isEmpty() || prefix.toIntOrNull()?.let { it in 0..maxPrefix } == true
        }
}

private val IPV4 = Regex("""(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}""")

/** Parses an IPv4 or IPv6 literal without ever resolving a name. */
internal fun parseIpLiteral(value: String): InetAddress? {
    val text = value.removeSurrounding("[", "]")
    return when {
        IPV4.matches(text) -> {
            InetAddress.getByAddress(text.split('.').map { it.toInt().toByte() }.toByteArray())
        }

        ':' in text -> {
            // HttpUrl validates IPv6 literals itself and never touches DNS.
            val canonical = "http://[$text]/".toHttpUrlOrNull()?.host ?: return null
            InetAddress.getByName(canonical)
        }

        else -> {
            null
        }
    }
}

/** Splits `host:port` / `[v6]:port`; null when either part is invalid. */
internal fun parseEndpoint(value: String): Pair<String, Int>? {
    val text = value.trim()
    val (host, portText) =
        if (text.startsWith("[")) {
            val close = text.indexOf(']')
            if (close < 0 || text.getOrNull(close + 1) != ':') return null
            val literal = text.substring(1, close)
            if (parseIpLiteral(literal) !is Inet6Address) return null
            literal to text.substring(close + 2)
        } else {
            val colon = text.lastIndexOf(':')
            // An unbracketed IPv6 address leaves no way to tell where the port starts.
            if (colon <= 0 || ':' in text.substring(0, colon)) return null
            text.substring(0, colon) to text.substring(colon + 1)
        }
    val port = portText.toIntOrNull()?.takeIf { it in 1..65535 } ?: return null
    if (host.isBlank() || host.any { it.isWhitespace() || it == '/' }) return null
    return host to port
}

/** Per-origin WireGuard tunnel settings; they hold the private and preshared keys. */
object WireGuardTunnelStore : TunnelConfigStore<WireGuardTunnelConfig>(
    key = "wireguard_tunnel_configs",
    serializer = WireGuardTunnelConfig.serializer(),
    label = "WireGuard tunnel",
)
