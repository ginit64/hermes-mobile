package com.m57.hermescontrol.data.tunnel

import java.io.IOException
import java.io.InputStream
import java.security.MessageDigest
import java.security.SecureRandom

/**
 * The per-forward secret that gates a tunnel's loopback port. Any app on the
 * device can connect to 127.0.0.1, so a forward only relays a connection whose
 * first [SIZE] bytes are its secret; [SshTunnelRoutingInstance] sends them
 * right after connecting, before any TLS or HTTP bytes.
 */
object ForwardSecret {
    const val SIZE = 32

    private val random = SecureRandom()

    fun generate(): ByteArray = ByteArray(SIZE).also(random::nextBytes)

    /** Reads exactly [SIZE] bytes from [input] and compares them in constant time. */
    fun accepts(
        expected: ByteArray,
        input: InputStream,
    ): Boolean {
        val presented = ByteArray(SIZE)
        var read = 0
        try {
            while (read < SIZE) {
                val n = input.read(presented, read, SIZE - read)
                if (n < 0) return false
                read += n
            }
        } catch (_: IOException) {
            return false
        }
        return MessageDigest.isEqual(expected, presented)
    }
}
