package com.m57.hermescontrol.data.tunnel

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.net.Inet6Address
import java.net.InetAddress

class WireGuardTunnelConfigTest {
    private val privateKey = "EGzmn9I/pr4kYXTHN3LVpLN8mD2QpeWJD6Qma6MHnnY="
    private val privateHex = "106ce69fd23fa6be246174c73772d5a4b37c983d90a5e5890fa4266ba3079e76"
    private val peerKey = "PmueBw7TgiHDyTijvYry7w1ImKcx0pL8gZ7o/5pOXFA="
    private val peerHex = "3e6b9e070ed38221c3c938a3bd8af2ef0d4898a731d292fc819ee8ff9a4e5c50"
    private val presharedKey = "AcAIOH0d37ddpkN6l/D7dREfq8pKAvqLAMqTI+ryI+U="

    private val dashboard = WireGuardTunnelConfig(remoteHost = "10.66.0.1", remotePort = 9120)

    private val valid =
        dashboard.copy(
            privateKey = privateKey,
            addresses = "10.66.0.2/32",
            peerPublicKey = peerKey,
            endpoint = "vpn.example.com:51820",
        )

    @Test
    fun `default mtu is automatic and explicit mtu stays in range`() {
        assertEquals(WireGuardTunnelConfig.AUTO_MTU, valid.mtu)
        assertNull(valid.problem())
        assertNull(valid.copy(mtu = 576).problem())
        assertNull(valid.copy(mtu = 65535).problem())
        assertEquals(WireGuardTunnelProblem.MTU, valid.copy(mtu = 575).problem())
        assertEquals(WireGuardTunnelProblem.MTU, valid.copy(mtu = 65536).problem())
        assertEquals(WireGuardTunnelProblem.MTU, valid.copy(mtu = -1).problem())
    }

    @Test
    fun `server-issued wg-quick file imports into a usable tunnel`() {
        val imported =
            importWireGuardQuickConfig(
                """
                # Issued by the server
                [Interface]
                PrivateKey = $privateKey
                Address = 10.66.0.2/32
                address = fd66::2/128   # second family on its own line
                DNS = 10.66.0.1, home.lan
                MTU = 1380
                PostUp = iptables -A FORWARD -j ACCEPT

                [Peer]
                PublicKey = $peerKey
                PresharedKey = $presharedKey
                Endpoint = [2001:db8::7]:51820
                AllowedIPs = 10.66.0.0/24, fd66::/64
                PersistentKeepalive = 25
                """.trimIndent(),
                dashboard,
            )

        assertNull(imported.problem())
        assertEquals(privateKey, imported.privateKey)
        assertEquals("10.66.0.2/32, fd66::2/128", imported.addresses)
        // Search domains are not DNS servers.
        assertEquals("10.66.0.1", imported.dns)
        assertEquals(1380, imported.mtu)
        assertEquals(presharedKey, imported.presharedKey)
        assertEquals("2001:db8::7", imported.endpointHost())
        assertEquals(51820, imported.endpointPort())
        assertEquals("10.66.0.0/24, fd66::/64", imported.allowedIps)
        assertEquals(25, imported.persistentKeepalive)
        // The dashboard address is not part of a wg-quick file.
        assertEquals("10.66.0.1", imported.remoteHost)
        assertEquals(9120, imported.remotePort)
    }

    @Test
    fun `importing a peer-only file keeps the device key and clears stale peer settings`() {
        val stale =
            dashboard.copy(
                enabled = false,
                privateKey = privateKey,
                addresses = "10.9.9.2/32",
                dns = "9.9.9.9",
                mtu = 1400,
                peerPublicKey = "oldPeerKey",
                presharedKey = presharedKey,
                endpoint = "old.example.com:1",
                allowedIps = "10.9.0.0/16",
                persistentKeepalive = 10,
                remoteHost = "10.9.0.1",
                remotePort = 9220,
            )
        val imported =
            importWireGuardQuickConfig(
                """
                [Interface]
                Address = 10.66.0.2/32
                [Peer]
                PublicKey = $peerKey
                Endpoint = vpn.example.com:51820
                """.trimIndent(),
                stale,
            )

        assertEquals(privateKey, imported.privateKey)
        assertEquals(peerKey, imported.peerPublicKey)
        assertEquals("vpn.example.com:51820", imported.endpoint)
        assertEquals("", imported.presharedKey)
        assertEquals("", imported.dns)
        assertEquals("10.66.0.2/32", imported.addresses)
        assertEquals(WireGuardTunnelConfig.DEFAULT_ALLOWED_IPS, imported.allowedIps)
        assertEquals(WireGuardTunnelConfig.AUTO_MTU, imported.mtu)
        assertEquals(0, imported.persistentKeepalive)
        // Dashboard target and enabled flag are not part of a wg-quick file.
        assertEquals(false, imported.enabled)
        assertEquals("10.9.0.1", imported.remoteHost)
        assertEquals(9220, imported.remotePort)
        assertNull(imported.problem())
    }

    @Test
    fun `files that do not describe one peer are rejected`() {
        fun problemOf(text: String) =
            assertThrows<WireGuardImportException> { importWireGuardQuickConfig(text, dashboard) }.problem

        assertEquals(WireGuardImportProblem.NO_INTERFACE, problemOf("[Peer]\nPublicKey = $peerKey"))
        assertEquals(WireGuardImportProblem.NO_PEER, problemOf("[Interface]\nPrivateKey = $privateKey"))
        assertEquals(
            WireGuardImportProblem.MULTIPLE_PEERS,
            problemOf("[Interface]\n[Peer]\nPublicKey = $peerKey\n[Peer]\nPublicKey = $peerKey"),
        )
        assertEquals(WireGuardImportProblem.BAD_LINE, problemOf("[Interface]\nnot a setting"))
        assertEquals(WireGuardImportProblem.BAD_LINE, problemOf("PrivateKey = $privateKey\n[Interface]"))
    }

    @Test
    fun `validation catches values the native device would reject`() {
        assertNull(valid.problem())
        assertEquals(
            WireGuardTunnelProblem.PRIVATE_KEY,
            valid.copy(privateKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==").problem(),
        )
        assertEquals(WireGuardTunnelProblem.ADDRESS, valid.copy(addresses = "10.66.0.2/33").problem())
        assertEquals(WireGuardTunnelProblem.ADDRESS, valid.copy(addresses = "").problem())
        assertEquals(WireGuardTunnelProblem.DNS, valid.copy(dns = "dns.example.com").problem())
        assertEquals(WireGuardTunnelProblem.PRESHARED_KEY, valid.copy(presharedKey = "short").problem())
        // An unbracketed IPv6 endpoint is ambiguous about where the port starts.
        assertEquals(WireGuardTunnelProblem.ENDPOINT, valid.copy(endpoint = "2001:db8::7:51820").problem())
        assertEquals(WireGuardTunnelProblem.ENDPOINT, valid.copy(endpoint = "vpn.example.com:0").problem())
        assertEquals(WireGuardTunnelProblem.ENDPOINT, valid.copy(endpoint = "vpn.example.com").problem())
        assertEquals(WireGuardTunnelProblem.ALLOWED_IPS, valid.copy(allowedIps = "0.0.0.0/0, ::/129").problem())
        assertEquals(WireGuardTunnelProblem.REMOTE_HOST, valid.copy(remoteHost = "").problem())
        assertEquals(WireGuardTunnelProblem.REMOTE_PORT, valid.copy(remotePort = 70000).problem())
    }

    @Test
    fun `cidr prefix must be present and numeric within range`() {
        assertNull(valid.copy(allowedIps = "10.0.0.1/8, 10.0.0.1").problem())
        assertNull(valid.copy(addresses = "10.66.0.2/32, fd66::2/128").problem())
        for (bad in listOf("10.0.0.1/", "10.0.0.0/+8", "10.0.0.1/-1", "10.0.0.1/33", "::1/129", "10.0.0.1/24/1")) {
            assertEquals(WireGuardTunnelProblem.ALLOWED_IPS, valid.copy(allowedIps = bad).problem(), bad)
        }
        assertEquals(WireGuardTunnelProblem.ADDRESS, valid.copy(addresses = "10.66.0.2/").problem())
    }

    @Test
    fun `duplicate interface addresses are rejected`() {
        assertEquals(
            WireGuardTunnelProblem.ADDRESS,
            valid.copy(addresses = "10.66.0.2/32, 10.66.0.2/24").problem(),
        )
        assertEquals(
            WireGuardTunnelProblem.ADDRESS,
            valid.copy(addresses = "2001:db8::2/128, 2001:0db8:0:0:0:0:0:2/128").problem(),
        )
    }

    @Test
    fun `ip literal parser is strictly numeric and never treats input as a name`() {
        assertTrue(parseIpLiteral("10.66.0.1") is InetAddress)
        assertTrue(parseIpLiteral("2001:db8::7") is Inet6Address)
        assertTrue(parseIpLiteral("[2001:db8::7]") is Inet6Address)
        assertTrue(parseIpLiteral("::") is Inet6Address)
        assertNull(parseIpLiteral("localhost"))
        assertNull(parseIpLiteral("a:b@example.com?"))
        assertNull(parseIpLiteral("A@[::1]?"))
        assertNull(parseIpLiteral("fe80::1%eth0"))
        assertNull(parseIpLiteral("10.0.0.1/"))
        assertNull(parseIpLiteral("[1.2.3.4]"))
        assertNull(parseIpLiteral("1::2::3"))
        assertNull(parseIpLiteral("1:2:3:4:5:6:7:8:9"))
    }

    @Test
    fun `toUapi serializes canonical parsed values and rejects newlines`() {
        val settings =
            valid
                .copy(
                    presharedKey = "",
                    allowedIps = "10.66.0.1, FD66::0001/64",
                    persistentKeepalive = 25,
                ).toUapi(InetAddress.getByName("2001:db8::7"))

        assertEquals(
            listOf(
                "private_key=$privateHex",
                "replace_peers=true",
                "public_key=$peerHex",
                "endpoint=[2001:db8:0:0:0:0:0:7]:51820",
                "persistent_keepalive_interval=25",
                "replace_allowed_ips=true",
                "allowed_ip=10.66.0.1/32",
                "allowed_ip=fd66:0:0:0:0:0:0:1/64",
            ).joinToString("\n", postfix = "\n"),
            settings,
        )

        val resolver = InetAddress.getByName("203.0.113.7")
        val newlineConfigs =
            listOf(
                valid.copy(allowedIps = "0.0.0.0/0\nprivate_key=x"),
                valid.copy(peerPublicKey = "$peerKey\n"),
            )
        for (bad in newlineConfigs) {
            assertThrows<IllegalArgumentException> { bad.toUapi(resolver) }
        }
        assertNotNull(parseIpLiteral("fd66::1"))
    }

    @Test
    fun `effective mtu follows auto explicit link budget and ipv6 rules`() {
        val ipv4 =
            valid.copy(
                addresses = "10.66.0.2/32",
                remoteHost = "10.66.0.1",
            )
        val ipv6 =
            ipv4.copy(
                addresses = "fd66::2/128",
                remoteHost = "10.66.0.1",
            )
        val ipv6Target =
            ipv4.copy(remoteHost = "fd00::1")

        // underlying, auto ipv4, explicit 1400 ipv4, explicit 576 ipv4
        val v4Rows =
            listOf(
                Triple(1280, 1200, 1200),
                Triple(1420, 1280, 1340),
                Triple(1500, 1280, 1400),
            )
        for ((underlying, auto, explicit1400) in v4Rows) {
            assertEquals(auto, ipv4.effectiveMtu(underlying), "auto/$underlying")
            assertEquals(explicit1400, ipv4.copy(mtu = 1400).effectiveMtu(underlying), "1400/$underlying")
            assertEquals(576, ipv4.copy(mtu = 576).effectiveMtu(underlying), "576/$underlying")
            assertFalse(ipv4.effectiveMtu(underlying) > underlying - 80)
            assertFalse(ipv4.copy(mtu = 1400).mtuForcedAboveBudget(underlying))
        }

        // IPv6 inside the tunnel needs at least 1280 even when the link budget is smaller.
        val v6Rows =
            listOf(
                Triple(1280, 1280, 1280),
                Triple(1420, 1280, 1340),
                Triple(1500, 1280, 1400),
            )
        for ((underlying, auto, explicit1400) in v6Rows) {
            assertEquals(auto, ipv6.effectiveMtu(underlying), "v6 auto/$underlying")
            assertEquals(auto, ipv6Target.effectiveMtu(underlying), "v6 target auto/$underlying")
            assertEquals(explicit1400, ipv6.copy(mtu = 1400).effectiveMtu(underlying), "v6 1400/$underlying")
            assertEquals(1280, ipv6.copy(mtu = 576).effectiveMtu(underlying), "v6 576/$underlying")
        }
        assertTrue(ipv6.effectiveMtu(1280) == 1280 && ipv6.effectiveMtu(1280) > 1280 - 80)
        assertTrue(ipv6.mtuForcedAboveBudget(1280))
        assertFalse(ipv6.mtuForcedAboveBudget(1420))
        assertTrue(ipv6.copy(mtu = 1400).mtuForcedAboveBudget(1280))
        assertFalse(ipv6.copy(mtu = 1400).mtuForcedAboveBudget(1420))
        assertTrue(ipv6Target.mtuForcedAboveBudget(1280))

        // Floor is 576 even when the link budget is smaller still.
        assertEquals(576, ipv4.copy(mtu = 576).effectiveMtu(500))
        assertEquals(576, ipv4.effectiveMtu(500))
    }

    @Test
    fun `default target uses the url effective port`() {
        assertEquals("10.0.0.5" to 80, wireGuardDefaultTarget("http://10.0.0.5/"))
        assertEquals("gateway.example.com" to 443, wireGuardDefaultTarget("https://Gateway.Example.com/path?x=1"))
        assertEquals("gateway.example.com" to 9443, wireGuardDefaultTarget("https://gateway.example.com:9443/"))
        assertEquals("2001:db8::1" to 9120, wireGuardDefaultTarget("http://[2001:db8::1]:9120/"))
        assertNull(wireGuardDefaultTarget("not a url"))
        assertNull(wireGuardDefaultTarget("ftp://example.com/"))
    }

    @Test
    fun `logs never carry the keys`() {
        val text = valid.copy(presharedKey = presharedKey).toString()
        assertFalse(text.contains(privateKey))
        assertFalse(text.contains(presharedKey))
    }
}
