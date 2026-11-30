# NetRescue Ultimate v3.0

A layered network doctor for Linux. It finds *which layer* of your connection is broken, plans the smallest set of fixes,
shows you the exact commands, applies them one at a time, re-tests after every step and **undoes anything that makes things worse**.

Single file, standard library only, Python 3.7+. Works with NetworkManager, systemd-networkd, netplan, ifupdown, dhcpcd, systemd-resolved
on Debian/Ubuntu, RHEL/Fedora, Arch, openSUSE and Alpine.

## Quick start - for everyone
Broken internet? Open a terminal and run:

```bash
sudo python3 netrescue.py
```

You get a short numbered menu. Type a number and press Enter - or just press Enter to take the recommended choice:

```
 Your internet right now:  ✗ Your internet is NOT working (your router has no internet).

 What would you like to do?
   [1]  🔧 Fix my internet automatically (recommended)
   [2]  🔍 Find out what's wrong (changes nothing)
   [3]  🌐 Test my internet again
   [4]  💾 Undo - go back to my earlier settings
   [5]  ⚙ More options (advanced)
   [0]  Exit
```
- Plain language only; no commands to type. If administrator permission is needed it asks (option "Give permission") and restarts itself - you never have to know what `sudo` is.
- Every question is a numbered choice. Before changing anything it shows what it will do, saves your old settings, and undoes any step that makes things worse.
- If the fault is your router or provider, it tells you what to do (restart steps, when to call the provider) and does **not** touch your computer.
- "Find out what's wrong" can save a report with your private details hidden, safe to send to someone who is helping you.

## Quick start - command line (advanced)
```bash
sudo install -m 755 netrescue.py /usr/local/bin/netrescue     # or just: sudo python3 netrescue.py
netrescue --check                  # 3-second health check (exit 0 ok / 1 degraded / 2 down)
netrescue --diagnose               # full technical report (sudo adds firewall + kernel-log checks)
sudo netrescue --repair --dry-run  # show exactly what would be done
sudo netrescue --repair            # targeted repair with automatic rollback
netrescue --menu advanced          # the full technical menu
```

## What the diagnosis looks like
```
 ✓ Link / carrier     wlan0 'HomeWiFi' -52 dBm
 ✓ IP address         192.168.1.23/24 (DHCP)
 ✓ Default gateway    192.168.1.1 - 2.1 ms
 ✗ Internet (by IP)   1.1.1.1 / 8.8.8.8 / 9.9.9.9 unreachable
 ○ DNS / Web          needs internet
 Verdict: Router is reachable, but the internet is not  -> power-cycle modem; NetRescue will NOT "repair" an upstream fault
```

## Safety model
| Protection | What it does |
|---|---|
| **Truthful dry-run** | Every state-changing command goes through one gate; `--dry-run` prints them and runs none. |
| **Plan first** | You see each fix, its risk level and real commands before anything runs. |
| **Verify + auto-rollback** | Connectivity is re-measured after each step; a step that lowers it is undone (service states, files, routes, MTU, DNS). |
| **Checksummed backups** | Config files *including symlinks* (`/etc/resolv.conf`), firewall rules, sysctls, service states. Mode 0700 (may contain Wi-Fi passwords). |
| **Watchdog** | A detached process restores the backup if the network is still down after N seconds - survives losing your SSH session. |
| **Upstream guard** | If the fault is outside your machine, destructive fixes are refused unless `--force`. |
| **SSH guard** | Refuses to reload the driver of the interface carrying your SSH session. |
| **Nothing silent** | No firewall flush, no disabling of your network manager unless it is clearly the conflicting one. |

## Commands
| | |
|---|---|
| `--diagnose` `[--format json\|md\|html] [--output FILE] [--redact] [--fast]` | Full report. `--redact` masks public IP, MACs, hostname, SSIDs. |
| `--check` | Fast health ladder, scriptable exit code. |
| `--repair` / `--deep-repair` | Targeted fixes / plus escalation (manager reset, driver reload) only while still broken. |
| `--repair --fix id1,id2` `[--dns IP,IP] [--interface IF]` | Apply specific fixes (`--list-fixes`). |
| `--reset-network` `[--reset-firewall]` | Rebuild the stack (typed `RESET` confirmation unless `--force`). |
| `--backup` `--list-backups` `--restore [ID]` `--verify-backup [ID]` `--prune-backups [N]` | Backup management; restore saves the current state first. |
| `--monitor` `[--interval S] [--duration S] [--auto-heal] [--monitor-log FILE]` | Watch for outages, report availability. |
| `--dns-benchmark` `--mtu-probe [HOST]` `--traceroute HOST` `--port-check HOST:PORT` `--wifi-scan` | Tools. |
| `--dry-run` `-y/--yes` `--force` `--no-backup` `--no-watchdog` `--watchdog-timeout S` `--config FILE` `--no-color` `-q` `-v` | Modifiers. |

## What it detects
DHCP failure (169.254.x.x) - airplane mode / rfkill - cable unplugged / Wi-Fi not associated - weak signal - duplicate IP - subnet overlap (Docker/VPN vs LAN) -
gateway outside subnet - dead default route - VPN swallowing the default route - broken/dangling `resolv.conf` - dead systemd-resolved stub -
`nsswitch` without DNS - unresponsive or error-returning DNS servers - UDP/53 blocked - captive portals - TLS interception / missing CA - wrong system clock -
MTU black holes - broken IPv6 - firewall blocking outbound - conntrack table full - NIC hangs / missing firmware / no driver - NIC errors, half duplex, 10/100 Mb fallback -
conflicting or stopped network managers - unmanaged interfaces - proxies.

## Configuration
Copy `netrescue.conf.example` to `/etc/netrescue.conf` to change probe targets (useful where 1.1.1.1/8.8.8.8 are blocked), DNS test names, retention, watchdog delay.

## Tests
```bash
python3 -m unittest discover -s tests      # fake filesystem + fake commands, never touches your real network
```

## Notes
- Logs: `/var/log/netrescue/`, backups: `/var/backups/netrescue/` (do not share backups - they can contain Wi-Fi passwords; reports are safe with `--redact`).
- Network changes made by DNS/MTU fixes are runtime-only; make them permanent in your network manager once confirmed.
- Use only on systems you own or are authorised to administer. MIT licensed.
