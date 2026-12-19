package com.m57.hermescontrol.data.tunnel

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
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
    fun `importing a peer-only file keeps the key generated on this device`() {
        val imported =
            importWireGuardQuickConfig(
                """
                [Interface]
                Address = 10.66.0.2/32
                [Peer]
                PublicKey = $peerKey
                Endpoint = vpn.example.com:51820
                """.trimIndent(),
                dashboard.copy(privateKey = privateKey),
            )

        assertEquals(privateKey, imported.privateKey)
        assertEquals(WireGuardTunnelConfig.DEFAULT_ALLOWED_IPS, imported.allowedIps)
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
    fun `native settings use hex keys and the resolved endpoint`() {
        val settings =
            valid
                .copy(presharedKey = "", allowedIps = "10.66.0.1, fd66::1", persistentKeepalive = 25)
                .toUapi(InetAddress.getByName("2001:db8::7"))

        assertEquals(
            listOf(
                "private_key=$privateHex",
                "replace_peers=true",
                "public_key=$peerHex",
                "endpoint=[2001:db8:0:0:0:0:0:7]:51820",
                "persistent_keepalive_interval=25",
                "replace_allowed_ips=true",
                "allowed_ip=10.66.0.1/32",
                "allowed_ip=fd66::1/128",
            ).joinToString("\n", postfix = "\n"),
            settings,
        )
    }

    @Test
    fun `logs never carry the keys`() {
        val text = valid.copy(presharedKey = presharedKey).toString()
        assertFalse(text.contains(privateKey))
        assertFalse(text.contains(presharedKey))
    }
}
