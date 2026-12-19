package com.m57.hermescontrol.data.tunnel

import androidx.test.ext.junit.runners.AndroidJUnit4
import com.m57.hermescontrol.wireguard.WireGuardNative
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.net.InetAddress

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
                config.mtu,
            )
        assertTrue(handle >= 0)
        try {
            assertTrue(WireGuardNative.forward(handle, config.forwardTarget()) > 0)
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
}
