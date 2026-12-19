package com.m57.hermescontrol.data.tunnel

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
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
    val mtu: Int = AUTO_MTU,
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

            !isInterfaceAddressList(addresses) -> {
                WireGuardTunnelProblem.ADDRESS
            }

            dns.isNotBlank() && splitList(dns).any { parseIpLiteral(it) == null } -> {
                WireGuardTunnelProblem.DNS
            }

            mtu != AUTO_MTU && mtu !in MIN_MTU..MAX_MTU -> {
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

    /**
     * MTU for the in-process network stack on a link with [underlyingMtu].
     *
     * WireGuard's IPv6 outer header costs 80 bytes (40 IPv6 + 8 UDP + 32
     * WireGuard). IPv6 inside the tunnel needs at least 1280 bytes, so when an
     * interface address or the dashboard target is IPv6 the effective MTU may
     * exceed the link budget; [mtuForcedAboveBudget] reports that case.
     */
    fun effectiveMtu(underlyingMtu: Int): Int {
        val budget = underlyingMtu - WG_HEADER_BUDGET
        val desired = if (mtu == AUTO_MTU) AUTO_MAX_MTU else mtu
        var effective = minOf(desired, budget)
        if (usesIpv6()) effective = maxOf(effective, IPV6_MIN_MTU)
        return maxOf(effective, MIN_MTU)
    }

    /** Whether [effectiveMtu] has to exceed the link budget because IPv6 requires 1280 bytes. */
    fun mtuForcedAboveBudget(underlyingMtu: Int): Boolean =
        usesIpv6() && effectiveMtu(underlyingMtu) > underlyingMtu - WG_HEADER_BUDGET

    private fun usesIpv6(): Boolean {
        if (parseIpLiteral(remoteHost) is Inet6Address) return true
        return splitList(addresses).any { entry ->
            parseIpLiteral(entry.substringBefore('/')) is Inet6Address
        }
    }

    /** Host part of [endpoint], or null when it does not parse. */
    fun endpointHost(): String? = parseEndpoint(endpoint)?.first

    /** Port part of [endpoint], or null when it does not parse. */
    fun endpointPort(): Int? = parseEndpoint(endpoint)?.second

    /** Interface addresses without prefixes, for the in-process network stack. */
    fun interfaceAddresses(): String =
        splitList(addresses).joinToString(",") { entry ->
            val (address, _) = parseCidr(entry) ?: throw IllegalArgumentException("Invalid interface address")
            address.hostAddress?.substringBefore('%') ?: throw IllegalArgumentException("Invalid interface address")
        }

    /** DNS servers for resolving a [remoteHost] name inside the tunnel. */
    fun dnsServers(): String =
        splitList(dns).joinToString(",") { entry ->
            parseIpLiteral(entry)?.hostAddress?.substringBefore('%')
                ?: throw IllegalArgumentException("Invalid DNS server")
        }

    /** `host:port` that the forward dials inside the tunnel. */
    fun forwardTarget(): String = if (':' in remoteHost) "[$remoteHost]:$remotePort" else "$remoteHost:$remotePort"

    /**
     * Settings in wg(8) `set` syntax for [endpointAddress], the endpoint host
     * already resolved outside the tunnel. Assumes [problem] is null.
     */
    fun toUapi(endpointAddress: InetAddress): String {
        require(
            listOf(privateKey, addresses, dns, peerPublicKey, presharedKey, endpoint, allowedIps, remoteHost)
                .none { value -> value.any { it == '\n' || it == '\r' } },
        ) { "WireGuard settings must not contain newlines" }
        val port = endpointPortOrThrow()
        val resolvedEndpoint = endpointHostOrThrow(endpointAddress)
        val endpointText = if (endpointAddress is Inet6Address) "[$resolvedEndpoint]" else resolvedEndpoint
        return buildString {
            appendLine("private_key=${keyHex(privateKey)}")
            appendLine("replace_peers=true")
            appendLine("public_key=${keyHex(peerPublicKey)}")
            if (presharedKey.isNotBlank()) appendLine("preshared_key=${keyHex(presharedKey)}")
            appendLine("endpoint=$endpointText:$port")
            appendLine("persistent_keepalive_interval=$persistentKeepalive")
            appendLine("replace_allowed_ips=true")
            splitList(allowedIps).forEach { entry -> appendLine("allowed_ip=${allowedIpLine(entry)}") }
        }
    }

    private fun endpointPortOrThrow(): Int =
        endpointPort() ?: throw IllegalArgumentException("Invalid WireGuard endpoint")

    private fun endpointHostOrThrow(address: InetAddress): String =
        address.hostAddress?.substringBefore('%')
            ?: throw IllegalArgumentException("Invalid WireGuard endpoint address")

    private fun allowedIpLine(entry: String): String {
        val (address, prefix) = parseCidr(entry) ?: throw IllegalArgumentException("Invalid allowed IP")
        val host =
            address.hostAddress?.substringBefore('%')
                ?: throw IllegalArgumentException("Invalid allowed IP")
        val resolvedPrefix = prefix ?: if (address is Inet6Address) 128 else 32
        return "$host/$resolvedPrefix"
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
        "WireGuardTunnelConfig(endpoint=$endpoint, addresses=$addresses, " +
            "remoteHost=$remoteHost, remotePort=$remotePort)"

    companion object {
        /** Automatic MTU: capped at 1280 and shrunk to the active link's budget. */
        const val AUTO_MTU = 0
        const val DEFAULT_ALLOWED_IPS = "0.0.0.0/0, ::/0"
        private const val AUTO_MAX_MTU = 1280
        private const val IPV6_MIN_MTU = 1280
        private const val WG_HEADER_BUDGET = 80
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

private fun importFailure(problem: WireGuardImportProblem): Nothing = throw WireGuardImportException(problem)

/**
 * Reads a wg-quick configuration (the `.conf` file WireGuard servers hand out)
 * into [base], keeping its [WireGuardTunnelConfig.enabled] flag and dashboard
 * address. Only the fields a single-peer user-space client needs are read;
 * wg-quick hooks such as PostUp or Table are ignored. Values are not validated
 * here: [WireGuardTunnelConfig.problem] reports the first bad one.
 */
@Suppress("CyclomaticComplexMethod")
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
    // Peer fields and MTU belong to the imported file, never to the previous
    // device settings; the dashboard target and enabled flag stay as set.
    var config =
        base.copy(
            addresses = "",
            dns = "",
            mtu = WireGuardTunnelConfig.AUTO_MTU,
            peerPublicKey = "",
            presharedKey = "",
            endpoint = "",
            allowedIps = "",
            persistentKeepalive = 0,
        )

    for (raw in text.lineSequence()) {
        val line = raw.substringBefore('#').trim()
        if (line.isEmpty()) {
            // Blank and comment-only lines are ignored.
        } else if (line.startsWith("[") && line.endsWith("]")) {
            section = line.substring(1, line.length - 1).trim().lowercase(Locale.ROOT)
            when (section) {
                "interface" -> sawInterface = true
                "peer" -> peers++
            }
        } else {
            val separator = line.indexOf('=')
            if (separator <= 0 || section == null) importFailure(WireGuardImportProblem.BAD_LINE)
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
                    if (peers > 1) importFailure(WireGuardImportProblem.MULTIPLE_PEERS)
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
    }
    if (!sawInterface) importFailure(WireGuardImportProblem.NO_INTERFACE)
    if (peers == 0) importFailure(WireGuardImportProblem.NO_PEER)
    if (peers > 1) importFailure(WireGuardImportProblem.MULTIPLE_PEERS)
    return config.copy(
        addresses = addresses.joinToString(", "),
        // wg-quick DNS may also list search domains; only server addresses apply here.
        dns = dns.joinToString(", "),
        allowedIps = allowedIps.joinToString(", ").ifEmpty { WireGuardTunnelConfig.DEFAULT_ALLOWED_IPS },
    )
}

/**
 * Default dashboard target for [baseUrl]: its host and effective port (80/443
 * when the URL omits the port). Null when it is not an http(s) URL.
 */
fun wireGuardDefaultTarget(baseUrl: String): Pair<String, Int>? {
    val parsed = baseUrl.trim().toHttpUrlOrNull() ?: return null
    if (parsed.scheme != "http" && parsed.scheme != "https") return null
    return parsed.host to parsed.port
}

/** Underlying link information used to pick the WireGuard tunnel's effective MTU. */
object WireGuardPath {
    private const val VPN_DEFAULT_MTU = 1280
    private const val DEFAULT_MTU = 1500

    /**
     * MTU of the active default network. Uses its LinkProperties MTU when
     * available (API 29+), otherwise 1280 on a VPN transport (conservative,
     * matching wireguard-android) and 1500 elsewhere.
     */
    fun underlyingMtu(context: Context): Int {
        val manager =
            runCatching {
                context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            }.getOrNull() ?: return DEFAULT_MTU
        val network = runCatching { manager.activeNetwork }.getOrNull() ?: return DEFAULT_MTU
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val mtu = runCatching { manager.getLinkProperties(network)?.mtu }.getOrNull()
            if (mtu != null && mtu > 0) return mtu
        }
        val onVpn =
            runCatching {
                manager.getNetworkCapabilities(network)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
            }.getOrDefault(false)
        return if (onVpn) VPN_DEFAULT_MTU else DEFAULT_MTU
    }
}

private const val KEY_BYTES = 32
private const val IP_LITERAL_CHARS = "0123456789abcdefABCDEF:."

private fun splitList(value: String): List<String> = value.split(',').map { it.trim() }.filter { it.isNotEmpty() }

private fun isKey(value: String): Boolean = decodeKey(value) != null

private fun decodeKey(value: String): ByteArray? =
    runCatching { Base64.getDecoder().decode(value.trim()) }
        .getOrNull()
        ?.takeIf { it.size == KEY_BYTES }

private fun keyHex(value: String): String =
    (decodeKey(value) ?: throw IllegalArgumentException("Invalid WireGuard key"))
        .joinToString("") { "%02x".format(it) }

@Suppress("ReturnCount")
private fun parseCidr(entry: String): Pair<InetAddress, Int?>? {
    val slash = entry.indexOf('/')
    val addressText: String
    val prefixText: String?
    if (slash < 0) {
        addressText = entry
        prefixText = null
    } else {
        if (entry.indexOf('/', slash + 1) >= 0) return null
        addressText = entry.substring(0, slash)
        prefixText = entry.substring(slash + 1)
    }
    val address = parseIpLiteral(addressText) ?: return null
    val prefix =
        if (prefixText == null) {
            null
        } else {
            if (prefixText.isEmpty() || prefixText.length > 3 || prefixText.any { it !in '0'..'9' }) return null
            val parsed = prefixText.toInt()
            val maxPrefix = if (address is Inet6Address) 128 else 32
            if (parsed !in 0..maxPrefix) return null
            parsed
        }
    return address to prefix
}

private fun isCidrList(value: String): Boolean {
    val entries = splitList(value)
    return entries.isNotEmpty() && entries.all { parseCidr(it) != null }
}

private fun isInterfaceAddressList(value: String): Boolean {
    val entries = splitList(value)
    if (entries.isEmpty()) return false
    val seen = HashSet<InetAddress>()
    return entries.all { entry ->
        val parsed = parseCidr(entry) ?: return@all false
        seen.add(parsed.first)
    }
}

private fun parseIpv4Bytes(text: String): ByteArray? {
    if (text.isEmpty()) return null
    val parts = text.split('.')
    if (parts.size != 4) return null
    val bytes = ByteArray(4)
    for ((index, part) in parts.withIndex()) {
        if (part.isEmpty() || part.length > 3 || part.any { it !in '0'..'9' }) return null
        if (part.length > 1 && part[0] == '0') return null
        val value = part.toInt()
        if (value !in 0..255) return null
        bytes[index] = value.toByte()
    }
    return bytes
}

@Suppress("ReturnCount")
private fun parseIpv6Groups(
    text: String,
    allowIpv4Tail: Boolean,
): List<Int>? {
    if (text.isEmpty()) return emptyList()
    val parts = text.split(':')
    val groups = ArrayList<Int>(8)
    for ((index, part) in parts.withIndex()) {
        if (part.isEmpty()) return null
        if ('.' in part) {
            if (!allowIpv4Tail || index != parts.lastIndex) return null
            val bytes = parseIpv4Bytes(part) ?: return null
            val high = ((bytes[0].toInt() and 0xFF) shl 8) or (bytes[1].toInt() and 0xFF)
            val low = ((bytes[2].toInt() and 0xFF) shl 8) or (bytes[3].toInt() and 0xFF)
            groups += high
            groups += low
        } else {
            if (part.length > 4) return null
            groups += (part.toIntOrNull(16) ?: return null)
        }
    }
    return groups
}

@Suppress("ReturnCount")
private fun parseIpv6Bytes(text: String): ByteArray? {
    if (text.isEmpty() || ":::" in text) return null
    var separators = 0
    var from = 0
    while (true) {
        val at = text.indexOf("::", from)
        if (at < 0) break
        separators++
        if (separators > 1) return null
        from = at + 2
    }
    val compressed = separators == 1
    val leftText: String
    val rightText: String?
    if (compressed) {
        val at = text.indexOf("::")
        leftText = text.substring(0, at)
        rightText = text.substring(at + 2)
    } else {
        leftText = text
        rightText = null
    }
    val left = parseIpv6Groups(leftText, allowIpv4Tail = rightText == null) ?: return null
    val right =
        if (rightText != null) {
            parseIpv6Groups(rightText, allowIpv4Tail = true) ?: return null
        } else {
            emptyList()
        }
    val total = left.size + right.size
    if (compressed) {
        if (total >= 8) return null
    } else if (total != 8) {
        return null
    }
    val groups = IntArray(8)
    for (index in left.indices) groups[index] = left[index]
    for (index in right.indices) groups[8 - right.size + index] = right[index]
    val bytes = ByteArray(16)
    for (index in 0 until 8) {
        bytes[index * 2] = (groups[index] ushr 8).toByte()
        bytes[index * 2 + 1] = groups[index].toByte()
    }
    return bytes
}

/**
 * Parses an IPv4 or IPv6 numeric literal without ever touching DNS. Only
 * `[0-9A-Fa-f:.]` is accepted, plus optional brackets around an IPv6 literal;
 * zone ids and host names are rejected.
 */
internal fun parseIpLiteral(value: String): InetAddress? {
    if (value.isEmpty()) return null
    val bracketed = value.startsWith("[") || value.endsWith("]")
    val text =
        if (bracketed) {
            if (!value.startsWith("[") || !value.endsWith("]") || value.length < 3) return null
            value.substring(1, value.length - 1)
        } else {
            value
        }
    if (text.isEmpty()) return null
    if (text.any { ch -> ch !in IP_LITERAL_CHARS }) return null
    return when {
        ':' in text -> parseIpv6Bytes(text)?.let { InetAddress.getByAddress(it) }
        bracketed -> null
        else -> parseIpv4Bytes(text)?.let { InetAddress.getByAddress(it) }
    }
}

/** Splits `host:port` / `[v6]:port`; null when either part is invalid. */
@Suppress("ReturnCount")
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
