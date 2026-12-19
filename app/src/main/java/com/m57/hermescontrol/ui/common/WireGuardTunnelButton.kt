package com.m57.hermescontrol.ui.common

import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.m57.hermescontrol.R
import com.m57.hermescontrol.applock.AlertDialog
import com.m57.hermescontrol.data.remote.requiresLocalNetworkPermission
import com.m57.hermescontrol.data.tunnel.SshTunnelController
import com.m57.hermescontrol.data.tunnel.SshTunnelFailure
import com.m57.hermescontrol.data.tunnel.SshTunnelState
import com.m57.hermescontrol.data.tunnel.SshTunnelStore
import com.m57.hermescontrol.data.tunnel.WireGuardImportException
import com.m57.hermescontrol.data.tunnel.WireGuardImportProblem
import com.m57.hermescontrol.data.tunnel.WireGuardPath
import com.m57.hermescontrol.data.tunnel.WireGuardTunnelConfig
import com.m57.hermescontrol.data.tunnel.WireGuardTunnelHost
import com.m57.hermescontrol.data.tunnel.WireGuardTunnelProblem
import com.m57.hermescontrol.data.tunnel.WireGuardTunnelStore
import com.m57.hermescontrol.data.tunnel.importWireGuardQuickConfig
import com.m57.hermescontrol.data.tunnel.tunnelOriginOf
import com.m57.hermescontrol.data.tunnel.wireGuardDefaultTarget
import com.m57.hermescontrol.theme.HermesControlTheme
import com.m57.hermescontrol.theme.LocalHermesStatusColors
import com.m57.hermescontrol.wireguard.WireGuardNative
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.IOException
import com.m57.hermescontrol.ui.common.ExpressiveButton as Button
import com.m57.hermescontrol.ui.common.ExpressiveOutlinedButton as OutlinedButton
import com.m57.hermescontrol.ui.common.ExpressiveSwitch as Switch
import com.m57.hermescontrol.ui.common.ExpressiveTextButton as TextButton

/** Larger files are not WireGuard configurations; never read them into memory. */
private const val MAX_IMPORT_BYTES = 64 * 1024

private fun wireGuardProblemMessage(problem: WireGuardTunnelProblem): Int =
    when (problem) {
        WireGuardTunnelProblem.PRIVATE_KEY -> R.string.wireguard_tunnel_error_private_key
        WireGuardTunnelProblem.ADDRESS -> R.string.wireguard_tunnel_error_address
        WireGuardTunnelProblem.DNS -> R.string.wireguard_tunnel_error_dns
        WireGuardTunnelProblem.MTU -> R.string.wireguard_tunnel_error_mtu
        WireGuardTunnelProblem.PEER_PUBLIC_KEY -> R.string.wireguard_tunnel_error_peer_public_key
        WireGuardTunnelProblem.PRESHARED_KEY -> R.string.wireguard_tunnel_error_preshared_key
        WireGuardTunnelProblem.ENDPOINT -> R.string.wireguard_tunnel_error_endpoint
        WireGuardTunnelProblem.ALLOWED_IPS -> R.string.wireguard_tunnel_error_allowed_ips
        WireGuardTunnelProblem.KEEPALIVE -> R.string.wireguard_tunnel_error_keepalive
        WireGuardTunnelProblem.REMOTE_HOST -> R.string.wireguard_tunnel_error_remote_host
        WireGuardTunnelProblem.REMOTE_PORT -> R.string.wireguard_tunnel_error_remote_port
    }

private fun wireGuardImportMessage(problem: WireGuardImportProblem): Int =
    when (problem) {
        WireGuardImportProblem.NO_INTERFACE -> R.string.wireguard_tunnel_error_import_interface
        WireGuardImportProblem.NO_PEER -> R.string.wireguard_tunnel_error_import_peer
        WireGuardImportProblem.MULTIPLE_PEERS -> R.string.wireguard_tunnel_error_import_peers
        WireGuardImportProblem.BAD_LINE -> R.string.wireguard_tunnel_error_import_line
    }

/**
 * Opens the WireGuard tunnel editor for the dashboard URL currently being
 * configured. Like [SshTunnelButton], the settings belong to that URL's origin,
 * are stored encrypted, and never change the URL itself.
 */
@Composable
internal fun WireGuardTunnelButton(
    baseUrl: String,
    enabled: Boolean = true,
    onSaved: () -> Unit,
    tunnelHost: WireGuardTunnelHost = SshTunnelController,
) {
    val origin = remember(baseUrl) { tunnelOriginOf(baseUrl) }
    val defaultTarget = remember(baseUrl) { wireGuardDefaultTarget(baseUrl) }
    var editing by remember(baseUrl) { mutableStateOf(false) }
    OutlinedButton(
        onClick = { editing = true },
        enabled = enabled && origin != null && defaultTarget != null,
        modifier = Modifier.fillMaxWidth(),
    ) {
        Text(stringResource(R.string.wireguard_tunnel_title))
    }
    if (editing && origin != null && defaultTarget != null) {
        WireGuardTunnelDialog(
            origin = origin,
            dashboardHost = defaultTarget.first,
            dashboardPort = defaultTarget.second,
            tunnelHost = tunnelHost,
            onClosed = { saved ->
                editing = false
                if (saved) onSaved()
            },
        )
    }
}

@Suppress("CyclomaticComplexMethod")
@Composable
private fun WireGuardTunnelDialog(
    origin: String,
    dashboardHost: String,
    dashboardPort: Int,
    tunnelHost: WireGuardTunnelHost,
    onClosed: (saved: Boolean) -> Unit,
) {
    val context = LocalContext.current
    var persistedConfig by remember(origin) { mutableStateOf(WireGuardTunnelStore.get(origin)) }
    var draft by remember(origin) {
        mutableStateOf(persistedConfig ?: WireGuardTunnelConfig(remoteHost = dashboardHost, remotePort = dashboardPort))
    }
    var pasted by remember(origin) { mutableStateOf("") }
    var publicKey by remember(origin) { mutableStateOf<String?>(null) }
    var notice by remember(origin) { mutableStateOf<Int?>(null) }
    var error by remember(origin) {
        mutableStateOf<Int?>(if (WireGuardTunnelStore.loadFailed) R.string.wireguard_tunnel_error_load else null)
    }
    var saving by remember(origin) { mutableStateOf(false) }
    var saved by remember(origin) { mutableStateOf(false) }
    val tunnelState by tunnelHost.wireGuardState.collectAsStateWithLifecycle()
    val activeOrigin by tunnelHost.wireGuardActiveOrigin.collectAsStateWithLifecycle()
    val scope = rememberCoroutineScope()
    var pendingSaveConfig by remember(origin) { mutableStateOf<WireGuardTunnelConfig?>(null) }
    val underlyingMtu = remember(context) { WireGuardPath.underlyingMtu(context) }
    val editable = draft.enabled && !saving

    fun edit(update: WireGuardTunnelConfig) {
        draft = update
        error = null
        notice = null
    }

    fun import(text: String) {
        pasted = ""
        try {
            edit(importWireGuardQuickConfig(text, draft))
            notice = R.string.wireguard_tunnel_imported
        } catch (e: WireGuardImportException) {
            error = wireGuardImportMessage(e.problem)
        }
    }

    LaunchedEffect(draft.privateKey) {
        val key = draft.privateKey.trim()
        publicKey =
            if (key.isEmpty()) {
                null
            } else {
                withContext(Dispatchers.IO) {
                    if (WireGuardNative.isAvailable()) WireGuardNative.publicKey(key) else null
                }
            }
    }

    val fileLauncher =
        rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
            if (uri == null) return@rememberLauncherForActivityResult
            scope.launch {
                val text =
                    withContext(Dispatchers.IO) {
                        runCatching {
                            context.contentResolver.openInputStream(uri)?.use { input ->
                                val limited = ByteArrayOutputStream()
                                val buffer = ByteArray(8 * 1024)
                                while (limited.size() <= MAX_IMPORT_BYTES) {
                                    val read = input.read(buffer)
                                    if (read < 0) break
                                    limited.write(buffer, 0, read)
                                }
                                limited.takeIf { it.size() <= MAX_IMPORT_BYTES }?.toString(Charsets.UTF_8.name())
                            }
                        }.getOrNull()
                    }
                if (text == null) {
                    pasted = ""
                    error = R.string.wireguard_tunnel_error_import_file
                } else {
                    import(text)
                }
            }
        }

    suspend fun saveConfig(config: WireGuardTunnelConfig) {
        saving = true
        error = null
        try {
            withContext(Dispatchers.IO) {
                WireGuardTunnelStore.save(origin, config)
                tunnelHost.applyForBaseUrl(origin)
            }
            persistedConfig = config
            saved = true
            notice = null
        } catch (_: IOException) {
            error = R.string.wireguard_tunnel_error_save
        } finally {
            saving = false
        }
    }

    val lanPermissionLauncher =
        rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
            val pending = pendingSaveConfig
            pendingSaveConfig = null
            if (pending != null) {
                if (granted) {
                    scope.launch { saveConfig(pending) }
                } else {
                    error = R.string.connect_error_lan_permission_denied
                }
            }
        }

    fun persist() {
        if (WireGuardTunnelStore.loadFailed) {
            error = R.string.wireguard_tunnel_error_load
            return
        }
        val toSave = draft
        val problem = toSave.problem()
        if (toSave.enabled && problem != null) {
            error = wireGuardProblemMessage(problem)
            return
        }
        // One transport per origin: both would claim the same routing slot.
        if (toSave.enabled && SshTunnelStore.get(origin)?.enabled == true) {
            error = R.string.wireguard_tunnel_error_ssh_enabled
            return
        }
        error = null
        saving = true
        scope.launch {
            // The endpoint decides the local-network gate; classifying it can resolve DNS.
            val requiresLan =
                withContext(Dispatchers.IO) {
                    toSave.enabled &&
                        requiresLocalNetworkPermission(Build.VERSION.SDK_INT, origin, toSave.endpointHost())
                }
            if (requiresLan && ContextCompat.checkSelfPermission(
                    context,
                    android.Manifest.permission.ACCESS_LOCAL_NETWORK,
                ) != PackageManager.PERMISSION_GRANTED
            ) {
                pendingSaveConfig = toSave
                saving = false
                lanPermissionLauncher.launch(android.Manifest.permission.ACCESS_LOCAL_NETWORK)
                return@launch
            }
            saveConfig(toSave)
        }
    }

    AlertDialog(
        onDismissRequest = { if (!saving) onClosed(saved) },
        title = { Text(stringResource(R.string.wireguard_tunnel_title)) },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Text(
                    text = stringResource(R.string.wireguard_tunnel_desc),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Text(
                        text = stringResource(R.string.wireguard_tunnel_enable),
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    Switch(
                        checked = draft.enabled,
                        enabled = !saving,
                        onCheckedChange = { edit(draft.copy(enabled = it)) },
                    )
                }
                // Masked/value-based TextField compatibility boundary; keep VisualTransformation.
                @Suppress("DEPRECATION")
                OutlinedTextField(
                    value = pasted,
                    onValueChange = { pasted = it },
                    label = { Text(stringResource(R.string.wireguard_tunnel_import_text)) },
                    enabled = editable,
                    minLines = 2,
                    maxLines = 6,
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(autoCorrectEnabled = false, keyboardType = KeyboardType.Password),
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    TextButton(onClick = { import(pasted) }, enabled = editable && pasted.isNotBlank()) {
                        Text(stringResource(R.string.wireguard_tunnel_import_pasted))
                    }
                    TextButton(onClick = { fileLauncher.launch(arrayOf("*/*")) }, enabled = editable) {
                        Text(stringResource(R.string.wireguard_tunnel_import_file))
                    }
                }

                SectionLabel(R.string.wireguard_tunnel_interface_desc)
                // Masked/value-based TextField compatibility boundary; keep VisualTransformation.
                @Suppress("DEPRECATION")
                OutlinedTextField(
                    value = draft.privateKey,
                    onValueChange = { edit(draft.copy(privateKey = it.trim())) },
                    label = { Text(stringResource(R.string.wireguard_tunnel_private_key)) },
                    singleLine = true,
                    enabled = editable,
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                    modifier = Modifier.fillMaxWidth(),
                )
                TextButton(
                    onClick = {
                        scope.launch {
                            val generated =
                                withContext(Dispatchers.IO) {
                                    if (WireGuardNative.isAvailable()) WireGuardNative.generatePrivateKey() else null
                                }
                            if (generated == null) {
                                error = R.string.wireguard_tunnel_error_unavailable
                            } else {
                                edit(draft.copy(privateKey = generated))
                            }
                        }
                    },
                    enabled = editable,
                ) {
                    Text(stringResource(R.string.wireguard_tunnel_generate_key))
                }
                publicKey?.let {
                    SelectionContainer {
                        Text(
                            text = stringResource(R.string.wireguard_tunnel_public_key, it),
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                }
                ConfigField(
                    R.string.wireguard_tunnel_addresses,
                    draft.addresses,
                    editable,
                    KeyboardType.Uri,
                    Modifier.fillMaxWidth(),
                ) { edit(draft.copy(addresses = it)) }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    ConfigField(
                        R.string.wireguard_tunnel_dns,
                        draft.dns,
                        editable,
                        KeyboardType.Uri,
                        Modifier.weight(2f),
                    ) { edit(draft.copy(dns = it)) }
                    MtuField(
                        config = draft,
                        enabled = editable,
                        modifier = Modifier.weight(1f),
                        onValueChange = { edit(draft.copy(mtu = it)) },
                    )
                }
                MtuSummary(config = draft, underlyingMtu = underlyingMtu)

                SectionLabel(R.string.wireguard_tunnel_peer_desc)
                ConfigField(
                    R.string.wireguard_tunnel_peer_public_key,
                    draft.peerPublicKey,
                    editable,
                    KeyboardType.Ascii,
                    Modifier.fillMaxWidth(),
                ) { edit(draft.copy(peerPublicKey = it.trim())) }
                // Masked/value-based TextField compatibility boundary; keep VisualTransformation.
                @Suppress("DEPRECATION")
                OutlinedTextField(
                    value = draft.presharedKey,
                    onValueChange = { edit(draft.copy(presharedKey = it.trim())) },
                    label = { Text(stringResource(R.string.wireguard_tunnel_preshared_key)) },
                    singleLine = true,
                    enabled = editable,
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                    modifier = Modifier.fillMaxWidth(),
                )
                ConfigField(
                    R.string.wireguard_tunnel_endpoint,
                    draft.endpoint,
                    editable,
                    KeyboardType.Uri,
                    Modifier.fillMaxWidth(),
                ) { edit(draft.copy(endpoint = it.trim())) }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    ConfigField(
                        R.string.wireguard_tunnel_allowed_ips,
                        draft.allowedIps,
                        editable,
                        KeyboardType.Uri,
                        Modifier.weight(2f),
                    ) { edit(draft.copy(allowedIps = it)) }
                    NumberField(
                        R.string.wireguard_tunnel_keepalive,
                        draft.persistentKeepalive,
                        editable,
                        Modifier.weight(1f),
                    ) { edit(draft.copy(persistentKeepalive = it)) }
                }

                SectionLabel(R.string.wireguard_tunnel_remote_desc)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    ConfigField(
                        R.string.ssh_tunnel_remote_host,
                        draft.remoteHost,
                        editable,
                        KeyboardType.Uri,
                        Modifier.weight(1f),
                    ) { edit(draft.copy(remoteHost = it.trim())) }
                    NumberField(R.string.ssh_tunnel_remote_port, draft.remotePort, editable, Modifier.weight(1f)) {
                        edit(draft.copy(remotePort = it))
                    }
                }

                notice?.let {
                    Text(
                        text = stringResource(it),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                error?.let { Text(stringResource(it), color = MaterialTheme.colorScheme.error) }
                if (activeOrigin == origin && persistedConfig != null) {
                    WireGuardTunnelStatus(tunnelState)
                }
            }
        },
        confirmButton = {
            Button(onClick = ::persist, enabled = !saving) {
                Text(stringResource(R.string.action_save))
            }
        },
        dismissButton = {
            TextButton(onClick = { onClosed(saved) }, enabled = !saving) {
                Text(stringResource(R.string.action_done))
            }
        },
    )
}

@Composable
private fun SectionLabel(text: Int) {
    Text(
        text = stringResource(text),
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
    )
}

@Composable
private fun ConfigField(
    label: Int,
    value: String,
    enabled: Boolean,
    keyboardType: KeyboardType,
    modifier: Modifier = Modifier,
    onValueChange: (String) -> Unit,
) {
    OutlinedTextField(
        value = value,
        onValueChange = onValueChange,
        label = { Text(stringResource(label)) },
        singleLine = true,
        enabled = enabled,
        keyboardOptions = KeyboardOptions(keyboardType = keyboardType),
        modifier = modifier,
    )
}

@Composable
private fun NumberField(
    label: Int,
    value: Int,
    enabled: Boolean,
    modifier: Modifier,
    onValueChange: (Int) -> Unit,
) {
    OutlinedTextField(
        value = value.toString(),
        onValueChange = { text -> onValueChange(text.filter { it.isDigit() }.take(6).toIntOrNull() ?: 0) },
        label = { Text(stringResource(label)) },
        singleLine = true,
        enabled = enabled,
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
        modifier = modifier,
    )
}

/** The MTU field: blank means automatic ([WireGuardTunnelConfig.AUTO_MTU]). */
@Composable
private fun MtuField(
    config: WireGuardTunnelConfig,
    enabled: Boolean,
    modifier: Modifier,
    onValueChange: (Int) -> Unit,
) {
    OutlinedTextField(
        value = if (config.mtu == WireGuardTunnelConfig.AUTO_MTU) "" else config.mtu.toString(),
        onValueChange = { text ->
            val digits = text.filter { it.isDigit() }.take(5)
            onValueChange(digits.toIntOrNull() ?: WireGuardTunnelConfig.AUTO_MTU)
        },
        label = { Text(stringResource(R.string.wireguard_tunnel_mtu)) },
        placeholder = { Text(stringResource(R.string.wireguard_tunnel_mtu_auto)) },
        singleLine = true,
        enabled = enabled,
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
        modifier = modifier,
    )
}

/** The packet size the tunnel will really use on the current network, below the narrow MTU field. */
@Composable
private fun MtuSummary(
    config: WireGuardTunnelConfig,
    underlyingMtu: Int,
) {
    Text(
        text = stringResource(R.string.wireguard_tunnel_mtu_effective, config.effectiveMtu(underlyingMtu)),
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
    )
    if (config.mtuForcedAboveBudget(underlyingMtu)) {
        Text(
            text = stringResource(R.string.wireguard_tunnel_mtu_ipv6_warning),
            style = MaterialTheme.typography.bodySmall,
            color = LocalHermesStatusColors.current.warning,
        )
    }
}

@Composable
private fun WireGuardTunnelStatus(state: SshTunnelState) {
    val message =
        when (state) {
            SshTunnelState.Disabled -> stringResource(R.string.ssh_tunnel_status_off)

            SshTunnelState.Connecting -> stringResource(R.string.wireguard_tunnel_status_connecting)

            is SshTunnelState.Connected -> stringResource(R.string.ssh_tunnel_status_connected, state.localPort)

            is SshTunnelState.Failed -> stringResource(sshTunnelFailureMessage(state.reason))

            // WireGuard has no host keys; the SSH editor handles this state.
            is SshTunnelState.AwaitingHostKey -> stringResource(R.string.ssh_tunnel_status_connecting)
        }
    Text(
        text = message,
        style = MaterialTheme.typography.bodySmall,
        color =
            if (state is SshTunnelState.Failed) {
                MaterialTheme.colorScheme.error
            } else {
                MaterialTheme.colorScheme.onSurfaceVariant
            },
    )
}

@Preview(showBackground = true)
@Composable
private fun WireGuardTunnelStatusConnectedPreview() {
    HermesControlTheme {
        WireGuardTunnelStatus(SshTunnelState.Connected(localPort = 41873))
    }
}

@Preview(showBackground = true)
@Composable
private fun WireGuardTunnelStatusNoHandshakePreview() {
    HermesControlTheme {
        WireGuardTunnelStatus(SshTunnelState.Failed(SshTunnelFailure.WIREGUARD_NO_HANDSHAKE))
    }
}
