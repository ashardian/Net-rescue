# Changelog

## 3.0.0
- **Simple mode is the default screen**: six numbered choices in plain language, Enter accepts the recommended one,
  asks for administrator permission itself (no `sudo` knowledge needed), plain-English results and next steps
  (restart-the-router instructions, when to call the provider), "Undo" menu, shareable redacted report. The full
  technical menu is still available via option 5 or `--menu advanced`.
Complete rewrite of the diagnosis and repair engines (single file, standard library only).

- **Layered diagnosis**: link -> IP -> gateway -> internet -> DNS -> web, with a root-cause verdict and health score.
  Recognises upstream/ISP faults and refuses destructive "repairs" for them.
- **Targeted repair**: findings map to ~20 individual fixes; plan + exact commands shown first; health re-measured
  after every step; a step that makes things worse is undone automatically.
- **Safety net**: checksummed backups (symlink-aware, mode 0700), real `--restore`, out-of-band watchdog that restores
  the backup if connectivity is lost (survives SSH disconnects), truthful `--dry-run`.
- **New detections**: DHCP failure (169.254.x.x), rfkill/airplane mode, dead systemd-resolved stub, broken resolv.conf
  symlink, nsswitch without DNS, captive portals, MTU black holes, broken IPv6, clock skew, firewall outbound blocks,
  conntrack exhaustion, NIC driver errors/firmware, gateway outside subnet, VPN default route, subnet overlaps,
  unmanaged interfaces, manager conflicts, proxy settings.
- **Respects your stack**: NetworkManager / systemd-networkd / netplan / ifupdown / dhcpcd / OpenRC; no more blindly
  disabling systemd-networkd (which broke Ubuntu Server) or starting only NetworkManager.
- **New tools**: monitor mode with outage log + `--auto-heal`, DNS benchmark, path-MTU probe, traceroute, port/TLS check,
  Wi-Fi scan, quick `--check` with exit codes.
- **Reports**: text, JSON, Markdown, HTML; `--redact` for sharing; exit codes for scripting.
- **Fixed from 2.x**: interface state misread (NO-CARRIER shown as UP), ICMP-blocked networks reported as "offline",
  `dhclient -r` releasing every lease, firewall always flushed on reset, symlinked `/etc/resolv.conf` not backed up,
  restore menu that only printed a command, hard-coded driver list, always-green progress ticks, false Python 3.6 claim.
