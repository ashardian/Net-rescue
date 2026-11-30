"""The tool must not blame the firewall unless the kernel really refuses to send packets."""
import unittest

from helpers import nr, FakeFS
from test_scenarios import diagnose

IPT_DROP = "-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT DROP\n"
IPT_OK = "-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n"
NFT_DROP = """table inet filter {
\tchain input {
\t\ttype filter hook input priority filter; policy accept;
\t}
\tchain output {
\t\ttype filter hook output priority filter; policy drop;
\t\toif "lo" accept
\t}
}
"""
NFT_ACCEPT = NFT_DROP.replace("policy drop", "policy accept")
BASE = {"ip -o addr show": nr.Res(0, "2: eth0    inet 192.168.1.50/24 scope global dynamic eth0\\ x\n", ""),
        "ip -4 route show": nr.Res(0, "default via 192.168.1.1 dev eth0 metric 100\n192.168.1.0/24 dev eth0 scope link\n", ""),
        "ip -6 route show": nr.Res(0, "", ""),
        "ip neigh": nr.Res(0, "192.168.1.1 lladdr aa:bb:cc:dd:ee:ff REACHABLE\n", "")}


class TestFirewallBlame(unittest.TestCase):
    def setUp(self):
        self.fs = FakeFS()
        self.fs.baseline()
        self.fs.add_iface("eth0")

    def tearDown(self):
        self.fs.close()

    def run_diag(self, extra, **kw):
        diag, _ = diagnose(self.fs, {**BASE, **extra}, **kw)
        return diag, {f.id: f for f in diag.findings}

    def test_drop_policy_but_packets_leave_is_not_blamed(self):
        diag, f = self.run_diag({"iptables -S": nr.Res(0, IPT_DROP, "")}, local_drop=False)
        self.assertEqual(f["fw_output_policy"].severity, nr.WARN)
        self.assertIn("probably not why the internet is down", f["fw_output_policy"].detail)
        self.assertEqual(f["fw_output_policy"].fixes, [])            # no firewall reset suggested without proof
        self.assertNotEqual(diag.verdict.code, "local")

    def test_confirmed_by_kernel_refusing_to_send(self):
        diag, f = self.run_diag({"iptables -S": nr.Res(0, IPT_DROP, "")}, local_drop=True)
        self.assertEqual(f["fw_output_policy"].severity, nr.CRIT)
        self.assertIn("CONFIRMED", f["fw_output_policy"].detail)
        self.assertIn("reset_firewall", f["fw_output_policy"].fixes)
        self.assertEqual(diag.verdict.code, "local")

    def test_evidence_names_the_exact_source(self):
        _, f = self.run_diag({"iptables -S": nr.Res(0, IPT_DROP, "")})
        self.assertIn("iptables", f["fw_output_policy"].detail)
        self.assertIn("OUTPUT", f["fw_output_policy"].detail)
        _, f = self.run_diag({"nft list ruleset": nr.Res(0, NFT_DROP, "")})
        self.assertIn("chain 'output' in table 'inet filter'", f["fw_output_policy"].detail)
        self.assertIn("1 rule(s) do allow", f["fw_output_policy"].detail)

    def test_accepting_policies_and_inactive_ufw_raise_nothing(self):
        _, f = self.run_diag({"iptables -S": nr.Res(0, IPT_OK, ""), "nft list ruleset": nr.Res(0, NFT_ACCEPT, ""),
                              "ufw status verbose": nr.Res(0, "Status: inactive\n", "")})
        self.assertNotIn("fw_output_policy", f)

    def test_drop_that_cannot_be_read_is_still_caught_by_the_live_test(self):
        diag, f = self.run_diag({}, local_drop=True)          # no firewall tool readable at all
        self.assertIn("local_firewall_drop", f)
        self.assertEqual(diag.verdict.code, "local")

    def test_restrictive_policy_with_working_internet_is_only_info(self):
        _, f = self.run_diag({"iptables -S": nr.Res(0, IPT_DROP, "")}, tcp_ok=True)
        self.assertEqual(f["fw_output_policy"].severity, nr.INFO)

    def test_blocked_test_addresses_do_not_cause_a_false_outage(self):
        diag, f = self.run_diag({}, site_ips=("93.184.216.34",))   # 1.1.1.1/8.8.8.8/9.9.9.9 blocked, websites work
        self.assertTrue(diag.internet_status["reachable"])
        self.assertIn("anchors_blocked", f)
        self.assertNotIn("no_internet", f)

    def test_optional_fix_is_not_labelled_automatic(self):
        import io, contextlib
        diag, _ = self.run_diag({"iptables -S": nr.Res(0, IPT_DROP, "")}, local_drop=True)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            nr.print_report(diag)
        out = buf.getvalue()
        self.assertIn("optional, never automatic: reset_firewall", out)
        self.assertNotIn("auto-fix: reset_firewall", out)


if __name__ == "__main__":
    unittest.main()
