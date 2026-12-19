package com.m57.hermescontrol.data.tunnel

import android.content.SharedPreferences
import kotlinx.serialization.KSerializer
import kotlinx.serialization.builtins.MapSerializer
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.json.Json
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import java.io.IOException

/**
 * Per-origin tunnel settings, persisted as one JSON map in AuthManager's
 * encrypted preferences (never in the plaintext `server_store.json`), because
 * the settings hold credentials or private keys.
 *
 * The origin key is `scheme://host:port` — the same dashboard address the
 * routing hooks match on. Error messages name only [label]: parser and
 * keystore messages might echo stored secrets.
 */
open class TunnelConfigStore<T>(
    private val key: String,
    serializer: KSerializer<T>,
    private val label: String,
) {
    private val json = Json { ignoreUnknownKeys = true }
    private val mapSerializer = MapSerializer(String.serializer(), serializer)

    @Volatile
    var loadFailed: Boolean = false
        private set

    @Volatile
    private var configured: Map<String, T> = emptyMap()

    private var preferences: SharedPreferences? = null

    @Synchronized
    fun initialize(encryptedPreferences: SharedPreferences) {
        preferences = encryptedPreferences
        configured = emptyMap()
        loadFailed = true
        try {
            val stored = encryptedPreferences.getString(key, null)
            configured = if (stored == null) emptyMap() else json.decodeFromString(mapSerializer, stored)
            loadFailed = false
        } catch (_: Exception) {
            configured = emptyMap()
            loadFailed = true
            throw IOException("Could not read $label settings")
        }
    }

    @androidx.annotation.VisibleForTesting
    @Synchronized
    internal fun resetForTest() {
        preferences = null
        configured = emptyMap()
        loadFailed = false
    }

    fun get(origin: String?): T? = origin?.let { configured[it] }

    fun all(): Map<String, T> = configured

    /** Call on IO. Publishes only after the encrypted write succeeds. */
    @Synchronized
    fun save(
        origin: String,
        config: T,
    ) {
        val prefs = writablePreferences()
        write(prefs, configured.toMutableMap().apply { put(origin, config) })
    }

    @Synchronized
    fun delete(origin: String) {
        val prefs = writablePreferences()
        write(prefs, configured.toMutableMap().apply { remove(origin) })
    }

    private fun writablePreferences(): SharedPreferences {
        if (loadFailed) {
            throw IOException("$label settings failed to load; cannot overwrite")
        }
        return preferences ?: throw IOException("$label settings are not initialized")
    }

    private fun write(
        prefs: SharedPreferences,
        updated: Map<String, T>,
    ) {
        val success =
            try {
                prefs.edit().putString(key, json.encodeToString(mapSerializer, updated)).commit()
            } catch (_: Exception) {
                throw IOException("Could not save $label settings")
            }
        if (!success) {
            throw IOException("Could not save $label settings")
        }
        configured = updated
    }
}

/** Canonical host spelling used by both tunnel routing and stored origins. */
internal fun canonicalTunnelHost(host: String): String =
    okhttp3.HttpUrl
        .Builder()
        .scheme("http")
        .host(host.removeSurrounding("[", "]"))
        .build()
        .host

/** Canonical host and effective port of an http(s) URL, or null when it does not parse. */
internal fun tunnelOriginHostPort(origin: String?): Pair<String, Int>? {
    val parsed = origin?.trim()?.toHttpUrlOrNull() ?: return null
    if (parsed.scheme != "http" && parsed.scheme != "https") return null
    return canonicalTunnelHost(parsed.host) to parsed.port
}

/**
 * Whether [origin]'s traffic must go through a tunnel of either kind. Also true
 * while either store failed to load, so an unreadable setting never turns into
 * a direct connection. Matches stored origins by canonical host and port across
 * both stores, exactly like the socket routing does (scheme-agnostic).
 */
fun tunnelRequiredFor(origin: String?): Boolean {
    if (SshTunnelStore.loadFailed || WireGuardTunnelStore.loadFailed) return true
    val destination = tunnelOriginHostPort(origin) ?: return false
    return (
        SshTunnelStore.all().filterValues { it.enabled }.keys +
            WireGuardTunnelStore.all().filterValues { it.enabled }.keys
    ).any { tunnelOriginHostPort(it) == destination }
}
