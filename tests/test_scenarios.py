"""High-risk behaviour: diagnosis scenarios, dry-run safety, rollback, backup/restore, watchdog."""
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from helpers import nr, LOG, FakeFS, FakeRunner, ROUTE_OK, ADDR_OK, PING_OK, PING_FAIL

ADDR_LL = "2: eth0    inet 169.254.12.3/16 scope link eth0\\ x\n"


def diagnose(fs, table, have=(), tcp_ok=False, local_drop=False, site_ips=()):
    runner = FakeRunner(table, have=have)
    d = nr.NetworkDiagnostic(LOG, runner, nr.Config(public_ip_lookup=False), nr.ServiceManager(runner))
    tcp = nr.ProbeResult(tcp_ok, 5.0 if tcp_ok else None, "x")
    def tcp_fn(host, port, timeout=2.0):
        return nr.ProbeResult(True, 7.0, "ok") if host in site_ips else tcp

    with mock.patch.object(nr, "tcp_probe", side_effect=tcp_fn), \
            mock.patch.object(nr, "udp_send_blocked", return_value=local_drop), \
            mock.patch.object(nr, "resolve_ips", return_value=list(site_ips)), \
            mock.patch.object(nr, "dns_query", return_value=nr.DnsResult(False, False, None, [], None, "timeout")), \
            mock.patch.object(nr, "system_resolve", return_value=(False, None, "timeout")), \
            mock.patch.object(nr, "tls_probe", return_value=nr.TlsResult(False, "network", "x", None)):
        diag = d.run_full_diagnostic(show_progress=False, fast=True)
    return diag, runner


class TestDiagnosisScenarios(unittest.TestCase):
    def setUp(self):
        self.fs = FakeFS()
        self.fs.baseline()

    def tearDown(self):
        self.fs.close()

    def test_dhcp_failure_detected(self):
        self.fs.add_iface("eth0")
        diag, _ = diagnose(self.fs, {"ip -o addr show": nr.Res(0, ADDR_LL, ""), "ip -4 route show": nr.Res(0, "169.254.0.0/16 dev eth0 scope link\n", ""),
                                     "ip -6 route show": nr.Res(0, "", "")})
        f = {x.id: x for x in diag.findings}
        self.assertIn("dhcp_failed_eth0", f)
        self.assertIn("renew_dhcp", f["dhcp_failed_eth0"].fixes)
        self.assertEqual(diag.verdict.code, "ip")

    def test_upstream_outage_is_not_blamed_on_this_machine(self):
        self.fs.add_iface("eth0")
        gw_ok = lambda cmd: nr.Res(0, PING_OK, "") if cmd[-1] == "192.168.1.1" else nr.Res(1, PING_FAIL, "")
        diag, _ = diagnose(self.fs, {"ip -o addr show": nr.Res(0, ADDR_OK, ""), "ip -4 route show": nr.Res(0, ROUTE_OK, ""),
                                     "ip -6 route show": nr.Res(0, "", ""), "ping": gw_ok,
                                     "ip neigh": nr.Res(0, "192.168.1.1 lladdr aa:bb:cc:dd:ee:ff REACHABLE\n", "")}, have={"ping"})
        self.assertEqual(diag.verdict.code, "upstream")
        self.assertFalse(diag.verdict.local_fix_likely)
        # the engine must refuse destructive fixes for an upstream fault
        rep = nr.NetworkRepair(LOG, FakeRunner(), dry_run=True)
        plan, _, _ = rep.build_plan(diag)
        self.assertTrue({p.fix.id for p in plan} <= nr.UPSTREAM_SAFE)

    def test_dead_dns_stub_and_rfkill(self):
        self.fs.add_iface("eth0")
        self.fs.write("/etc/resolv.conf", "nameserver 127.0.0.53\n")
        self.fs.write("/sys/class/rfkill/rfkill0/type", "wlan")
        self.fs.write("/sys/class/rfkill/rfkill0/soft", "1")
        self.fs.write("/sys/class/rfkill/rfkill0/hard", "0")
        diag, _ = diagnose(self.fs, {"ip -o addr show": nr.Res(0, ADDR_OK, ""), "ip -4 route show": nr.Res(0, ROUTE_OK, ""),
                                     "ip -6 route show": nr.Res(0, "", "")})
        ids = {f.id: f for f in diag.findings}
        self.assertIn("stub_without_resolved", ids)
        self.assertEqual(ids["rfkill_soft"].fixes, ["unblock_rfkill"])

    def test_no_carrier_cable(self):
        self.fs.add_iface("eth0", up=True, carrier=False)
        diag, _ = diagnose(self.fs, {"ip -o addr show": nr.Res(0, "", ""), "ip -4 route show": nr.Res(0, "", ""),
                                     "ip -6 route show": nr.Res(0, "", "")})
        self.assertEqual(diag.verdict.code, "link")
        self.assertTrue(any(f.id == "no_active_iface" for f in diag.findings))

    def test_reports_render_and_redact(self):
        self.fs.add_iface("eth0")
        diag, _ = diagnose(self.fs, {"ip -o addr show": nr.Res(0, ADDR_OK, ""), "ip -4 route show": nr.Res(0, ROUTE_OK, ""),
                                     "ip -6 route show": nr.Res(0, "", "")})
        import json
        self.assertEqual(json.loads(nr.render_report(diag, "json"))["version"], nr.VERSION)
        self.assertIn("Connectivity ladder", nr.render_report(diag, "md"))
        self.assertIn("<html", nr.render_report(diag, "html"))
        red = nr.render_report(diag, "json", redact=True)
        self.assertNotIn("52:54:00:12:34:56", red)
        self.assertIn("xx:xx:xx:xx:xx:xx", red)


class TestRepairSafety(unittest.TestCase):
    def setUp(self):
        self.fs = FakeFS()
        self.fs.baseline()
        self.fs.add_iface("eth0")
        self.diag, _ = diagnose(self.fs, {"ip -o addr show": nr.Res(0, ADDR_LL, ""), "ip -4 route show": nr.Res(0, "169.254.0.0/16 dev eth0 scope link\n", ""),
                                          "ip -6 route show": nr.Res(0, "", "")})

    def tearDown(self):
        self.fs.close()

    def test_dry_run_executes_no_mutating_command(self):
        runner = FakeRunner({"ip -o addr show": nr.Res(0, ADDR_LL, "")}, have={"dhclient"}, dry_run=True)
        rep = nr.NetworkRepair(LOG, runner, dry_run=True, opts=nr.RepairOptions(explicit_fixes=["renew_dhcp", "fix_hosts", "set_dns"]))
        plan, _, _ = rep.build_plan(self.diag)
        rep.apply_plan(plan)
        self.assertEqual(runner.mutating_calls(), [])
        self.assertTrue(any(r.dry for r in runner.history))
        self.assertTrue(any("dhclient" in c for p in plan for c in p.commands), "plan must preview real commands")

    def test_plan_is_derived_from_findings(self):
        rep = nr.NetworkRepair(LOG, FakeRunner(), dry_run=True)
        plan, optional, _ = rep.build_plan(self.diag)
        ids = [p.fix.id for p in plan]
        self.assertIn("renew_dhcp", ids)
        self.assertEqual(ids, sorted(ids, key=lambda i: nr.FIXES[i].order))
        self.assertNotIn("reset_firewall", ids)           # dangerous fixes never auto-selected

    def test_step_that_hurts_connectivity_is_rolled_back(self):
        self.fs.write("/etc/hosts", "10.0.0.1 something\n")
        before = self.fs.path("/etc/hosts").read_text()
        rep = nr.NetworkRepair(LOG, FakeRunner(), opts=nr.RepairOptions(explicit_fixes=["fix_hosts"]))
        plan, _, _ = rep.build_plan(self.diag)
        item = plan[0]
        with mock.patch.object(rep, "wait_health", return_value=nr.Health(2, {})), \
                mock.patch.object(rep, "quick_health", return_value=nr.Health(2, {})):
            result, level = rep.execute_fix(item, prev_level=5)
        self.assertEqual(result.status, "rolled_back")
        self.assertEqual(self.fs.path("/etc/hosts").read_text(), before)   # file restored

    def test_good_step_is_kept(self):
        self.fs.write("/etc/hosts", "10.0.0.1 something\n")
        rep = nr.NetworkRepair(LOG, FakeRunner(), opts=nr.RepairOptions(explicit_fixes=["fix_hosts"]))
        plan, _, _ = rep.build_plan(self.diag)
        with mock.patch.object(rep, "wait_health", return_value=nr.Health(5, {})):
            result, _ = rep.execute_fix(plan[0], prev_level=5)
        self.assertEqual(result.status, "ok")
        self.assertIn("localhost", self.fs.path("/etc/hosts").read_text())

    def test_driver_reload_refuses_ssh_interface(self):
        self.diag.interfaces["eth0"]["driver"] = "e1000e"
        self.fs.path("/sys/module/e1000e").mkdir(parents=True)
        rep = nr.NetworkRepair(LOG, FakeRunner(), opts=nr.RepairOptions())
        rep.diag = self.diag
        with mock.patch.object(nr, "ssh_session", return_value={"active": True, "interface": "eth0", "client": "x", "server_ip": "y"}):
            res = rep._fx_reload_driver()
        self.assertEqual(res.status, "skipped")
        self.assertIn("SSH", res.message)


class TestBackupRestore(unittest.TestCase):
    def setUp(self):
        self.fs = FakeFS()
        self.fs.baseline()
        self.fs.symlink("/etc/resolv.conf", "../run/systemd/resolve/stub-resolv.conf")
        self.fs.write("/etc/NetworkManager/system-connections/home.nmconnection", "psk=secret\n", 0o600)
        self.out = Path(tempfile.mkdtemp(prefix="nrbk-"))
        self.bm = nr.BackupManager(LOG, FakeRunner(), backup_root=self.out, keep=3)

    def tearDown(self):
        self.fs.close()

    def test_roundtrip_preserves_symlink_content_and_modes(self):
        b = self.bm.create_backup(quiet=True)
        self.assertEqual(oct(b.stat().st_mode & 0o777), "0o700")            # backups may hold Wi-Fi passwords
        ok, problems = self.bm.verify(b)
        self.assertTrue(ok, problems)
        # damage the system
        self.fs.path("/etc/resolv.conf").unlink()
        self.fs.write("/etc/resolv.conf", "nameserver 6.6.6.6\n")
        self.fs.write("/etc/hosts", "broken\n")
        self.fs.write("/etc/NetworkManager/system-connections/home.nmconnection", "oops\n", 0o644)
        self.assertTrue(self.bm.restore(b, pre_backup=False))
        self.assertTrue(self.fs.path("/etc/resolv.conf").is_symlink())
        self.assertEqual(os.readlink(self.fs.path("/etc/resolv.conf")), "../run/systemd/resolve/stub-resolv.conf")
        self.assertIn("localhost", self.fs.path("/etc/hosts").read_text())
        nm = self.fs.path("/etc/NetworkManager/system-connections/home.nmconnection")
        self.assertEqual(nm.read_text(), "psk=secret\n")
        self.assertEqual(oct(nm.stat().st_mode & 0o777), "0o600")

    def test_corruption_is_detected_and_blocks_restore(self):
        b = self.bm.create_backup(quiet=True)
        (b / "configs/etc/hosts").write_text("tampered\n")
        ok, problems = self.bm.verify(b)
        self.assertFalse(ok)
        self.assertIn("checksum", problems[0])
        self.assertFalse(self.bm.restore(b, pre_backup=False))
        self.assertIn("localhost", self.fs.path("/etc/hosts").read_text())    # nothing was overwritten

    def test_dry_run_restore_changes_nothing(self):
        b = self.bm.create_backup(quiet=True)
        self.fs.write("/etc/hosts", "changed\n")
        self.bm.restore(b, dry_run=True, pre_backup=False)
        self.assertEqual(self.fs.path("/etc/hosts").read_text(), "changed\n")

    def test_prune_and_standalone_script(self):
        for _ in range(5):
            self.bm.create_backup(quiet=True)
        self.assertLessEqual(len(self.bm.list_backups()), 3)
        script = (self.bm.list_backups()[0] / "restore.sh").read_text()
        self.assertTrue(script.startswith("#!/bin/sh"))
        self.assertIn("ln -s", script)


class TestWatchdog(unittest.TestCase):
    def _backup_dir(self):
        d = Path(tempfile.mkdtemp(prefix="nrwd-"))
        self.marker = d / "RESTORED"
        (d / "restore.sh").write_text(f"#!/bin/sh\ntouch {self.marker}\n")
        return d

    def test_restores_when_network_stays_down(self):
        d = self._backup_dir()
        wd = nr.Watchdog(d, 1, ["256.256.256.256"], LOG)       # unresolvable => 'network down'
        self.assertTrue(wd.arm())
        for _ in range(60):
            if self.marker.exists():
                break
            time.sleep(0.1)
        self.assertTrue(self.marker.exists(), (d / "watchdog.log").read_text() if (d / "watchdog.log").exists() else "no log")

    def test_disarm_prevents_restore(self):
        d = self._backup_dir()
        wd = nr.Watchdog(d, 2, ["256.256.256.256"], LOG)
        wd.arm()
        wd.disarm()
        time.sleep(3.2)
        self.assertFalse(self.marker.exists())


if __name__ == "__main__":
    unittest.main()
