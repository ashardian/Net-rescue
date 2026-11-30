"""Shared fixtures: load netrescue.py as a module, fake filesystem tree, fake command runner."""
import importlib.util
import logging
import os
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("netrescue", ROOT / "netrescue.py")
nr = importlib.util.module_from_spec(_spec)
sys.modules["netrescue"] = nr            # dataclasses need the module to be registered
_spec.loader.exec_module(nr)
nr.Colors.disable()
nr.UI.quiet = True

LOG = logging.getLogger("netrescue-test")
LOG.addHandler(logging.NullHandler())


class FakeRunner(nr.Runner):
    """Runner whose commands are answered from a table (longest matching prefix wins)."""

    def __init__(self, table=None, have=(), dry_run=False):
        super().__init__(LOG, dry_run)
        self.table = dict(table or {})
        self.have_set = set(have)
        self.calls = []        # every command that reached _exec (i.e. was really "executed")

    def have(self, name):
        return name in self.have_set

    def which(self, name):
        return "/usr/bin/" + name if name in self.have_set else None

    def _exec(self, cmd, timeout, env, input_text):
        text = " ".join(cmd)
        self.calls.append(text)
        for prefix in sorted(self.table, key=len, reverse=True):
            if text.startswith(prefix):
                resp = self.table[prefix]
                return resp(cmd) if callable(resp) else resp
        return nr.Res(127, "", f"Command not found: {cmd[0]}")

    def mutating_calls(self):
        return [r.cmd for r in self.history if r.mutate and not r.dry]


class FakeFS:
    """A throw-away root filesystem; sets nr.FS_ROOT for the duration."""

    def __init__(self):
        self.dir = Path(tempfile.mkdtemp(prefix="nrfs-"))
        self._old = nr.FS_ROOT
        nr.FS_ROOT = str(self.dir)

    def close(self):
        nr.FS_ROOT = self._old
        shutil.rmtree(self.dir, ignore_errors=True)

    def path(self, p):
        return self.dir / p.lstrip("/")

    def write(self, p, text="", mode=None):
        f = self.path(p)
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text)
        if mode:
            os.chmod(f, mode)
        return f

    def symlink(self, p, target):
        f = self.path(p)
        f.parent.mkdir(parents=True, exist_ok=True)
        if f.is_symlink() or f.exists():
            f.unlink()
        os.symlink(target, f)

    def add_iface(self, name, up=True, carrier=True, mtu=1500, wireless=False, driver="e1000e",
                  device=True, itype=1, speed=1000, flags=None, mac="52:54:00:12:34:56", stats=None):
        base = f"/sys/class/net/{name}"
        f = flags if flags is not None else (0x1003 if up else 0x1002)
        self.write(f"{base}/flags", hex(f))
        self.write(f"{base}/operstate", "up" if (up and carrier) else "down")
        if up:
            self.write(f"{base}/carrier", "1" if carrier else "0")
        self.write(f"{base}/mtu", str(mtu))
        self.write(f"{base}/type", str(itype))
        self.write(f"{base}/address", mac)
        if speed and carrier and up:
            self.write(f"{base}/speed", str(speed))
        if wireless:
            self.path(f"{base}/wireless").mkdir(parents=True, exist_ok=True)
        if device:
            self.path(f"{base}/device").mkdir(parents=True, exist_ok=True)
            if driver:
                os.symlink(f"../../../bus/pci/drivers/{driver}", self.path(f"{base}/device/driver"))
        for k, v in (stats or {}).items():
            self.write(f"{base}/statistics/{k}", str(v))

    def baseline(self, hostname="testbox"):
        self.write("/etc/os-release", 'ID=ubuntu\nID_LIKE=debian\nPRETTY_NAME="Ubuntu 24.04 LTS"\n')
        self.write("/etc/hosts", f"127.0.0.1 localhost\n127.0.1.1 {hostname}\n")
        self.write("/etc/nsswitch.conf", "hosts: files dns\n")
        self.write("/etc/resolv.conf", "nameserver 192.168.1.1\nsearch lan\n")
        self.add_iface("lo", itype=772, device=False, flags=0x9, speed=None)


ROUTE_OK = "default via 192.168.1.1 dev eth0 proto dhcp metric 100\n192.168.1.0/24 dev eth0 proto kernel scope link src 192.168.1.50\n"
ADDR_OK = ("1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever\n"
           "2: eth0    inet 192.168.1.50/24 brd 192.168.1.255 scope global dynamic noprefixroute eth0\\       valid_lft 80000sec\n")
PING_OK = ("PING 1.1.1.1 (1.1.1.1) 56(84) bytes of data.\n\n--- 1.1.1.1 ping statistics ---\n"
           "3 packets transmitted, 3 received, 0% packet loss, time 402ms\n"
           "rtt min/avg/max/mdev = 9.1/10.2/12.0/1.3 ms\n")
PING_FAIL = "--- x ping statistics ---\n3 packets transmitted, 0 received, 100% packet loss, time 2003ms\n"
