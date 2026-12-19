package com.m57.hermescontrol.data.tunnel

/** Per-origin SSH tunnel settings; they hold the SSH password or private key. */
object SshTunnelStore : TunnelConfigStore<SshTunnelConfig>(
    key = "ssh_tunnel_configs",
    serializer = SshTunnelConfig.serializer(),
    label = "SSH tunnel",
)
