import io
import contextlib
import unittest
from types import SimpleNamespace
from unittest import mock

from helpers import nr


def feed(*answers):
    return mock.patch("builtins.input", side_effect=list(answers))


class TestNumberedChoices(unittest.TestCase):
    OPTS = [("1", "Fix"), ("2", "Look"), ("0", "Exit")]

    def test_enter_accepts_default(self):
        with feed(""), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(nr.UI.choose(self.OPTS, default="1"), "1")

    def test_bad_input_reasks_then_accepts(self):
        with feed("fix", "9", " 2 "), contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(nr.UI.choose(self.OPTS, default="1"), "2")
        self.assertIn("Please type one of", out.getvalue())

    def test_eof_falls_back_to_default(self):
        with mock.patch("builtins.input", side_effect=EOFError), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(nr.UI.choose(self.OPTS, default="0"), "0")


class TestPlainLanguage(unittest.TestCase):
    def _diag(self, code, **kw):
        v = nr.Verdict(code, "x", local_fix_likely=kw.get("fixable", True))
        return SimpleNamespace(verdict=v, internet_status=kw.get("inet", {}))

    def test_every_verdict_has_jargon_free_advice(self):
        cases = [self._diag(c) for c in ("healthy", "link", "ip", "gateway", "upstream", "local", "dns", "web", "unknown")]
        cases += [self._diag("dns", fixable=False), self._diag("web", inet={"captive_portal": True}),
                  self._diag("web", inet={"tls": {"kind": "clock"}})]
        for d in cases:
            headline, steps = nr.simple_advice(d)
            text = " ".join([headline] + steps)
            self.assertTrue(steps, d.verdict.code)
            for banned in ("--", "sudo", "DHCP", "resolv", "systemd", "iptables", "MTU", "rfkill"):
                self.assertNotIn(banned, text, f"{d.verdict.code}: jargon '{banned}'")

    def test_every_fix_has_a_plain_description(self):
        self.assertEqual(set(nr.FIXES) - set(nr.PLAIN_FIX), set())

    def test_upstream_advice_does_not_promise_local_changes(self):
        _, steps = nr.simple_advice(self._diag("upstream"))
        self.assertIn("won't touch anything", " ".join(steps))


class TestPermissionPrompt(unittest.TestCase):
    def _menu(self):
        app = SimpleNamespace(repair=SimpleNamespace(plain_labels=False), dry_run=False)
        return nr.SimpleMenu(app)

    def test_look_only_does_not_elevate(self):
        m = self._menu()
        with mock.patch.object(nr, "check_root", return_value=False), feed("2"), \
                mock.patch.object(m, "elevate") as el, contextlib.redirect_stdout(io.StringIO()):
            self.assertFalse(m.ensure_root("fix"))
        el.assert_not_called()

    def test_grant_permission_elevates_to_the_requested_action(self):
        m = self._menu()
        with mock.patch.object(nr, "check_root", return_value=False), feed("1"), \
                mock.patch.object(m, "elevate") as el, contextlib.redirect_stdout(io.StringIO()):
            m.ensure_root("fix")
        el.assert_called_once_with("fix")

    def test_root_needs_no_prompt(self):
        with mock.patch.object(nr, "check_root", return_value=True):
            self.assertTrue(self._menu().ensure_root("fix"))

    def test_elevation_command_keeps_arguments_and_adds_action(self):
        m = self._menu()
        with mock.patch.object(nr.shutil, "which", return_value="/usr/bin/sudo"), \
                mock.patch.object(nr.sys, "argv", ["netrescue.py", "--no-color", "--then", "undo"]), \
                mock.patch.object(nr.os, "execvp") as ex, contextlib.redirect_stdout(io.StringIO()):
            m.elevate("fix")
        argv = ex.call_args[0][1]
        self.assertEqual(argv[0], "/usr/bin/sudo")
        self.assertIn("--no-color", argv)
        self.assertEqual(argv[-2:], ["--then", "fix"])
        self.assertEqual(argv.count("--then"), 1)


if __name__ == "__main__":
    unittest.main()


class TestFixFlowEndToEnd(unittest.TestCase):
    """The headline flow on a simulated DHCP failure: plan -> confirm -> apply (dry-run) -> result."""

    def test_fix_flow_uses_plain_words_and_never_executes_changes(self):
        from helpers import FakeFS, FakeRunner, LOG
        from test_scenarios import diagnose, ADDR_LL
        fs = FakeFS()
        try:
            fs.baseline()
            fs.add_iface("eth0")
            diag, _ = diagnose(fs, {"ip -o addr show": nr.Res(0, ADDR_LL, ""), "ip -6 route show": nr.Res(0, "", ""),
                                    "ip -4 route show": nr.Res(0, "169.254.0.0/16 dev eth0 scope link\n", "")})
            runner = FakeRunner({}, have={"dhclient"}, dry_run=True)
            repair = nr.NetworkRepair(LOG, runner, dry_run=True)
            app = SimpleNamespace(repair=repair, dry_run=True, backups=None, diagnose=lambda show=False: diag)
            menu = nr.SimpleMenu(app)
            buf = io.StringIO()
            with feed("1"), contextlib.redirect_stdout(buf):      # "1" = Yes, fix it now
                code = menu.fix_internet()
            out = buf.getvalue()
            self.assertEqual(code, 0)
            self.assertIn("I can try to fix this", out)
            self.assertIn("Ask your router for a fresh address", out)     # plain wording, not 'Renew the DHCP lease'
            self.assertIn("Nothing was changed", out)
            self.assertEqual(runner.mutating_calls(), [])
        finally:
            fs.close()
