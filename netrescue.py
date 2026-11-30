#!/usr/bin/env python3
"""
NetRescue Ultimate v3.0 - Linux Network Recovery & Diagnostic Tool
===================================================================

A layered network doctor for Linux. Instead of blindly restarting services it
works the way an engineer would:

    1. DIAGNOSE  - test every layer (link -> IP -> gateway -> internet -> DNS -> web)
                   and name the first layer that is broken.
    2. PLAN      - turn findings into a minimal, ordered list of fixes and show the
                   exact commands before anything is touched.
    3. APPLY     - run each fix, re-test after every step, and automatically roll a
                   step back if it made connectivity worse.
    4. PROTECT   - full config backups (with checksums), an out-of-band watchdog that
                   restores the backup if you get locked out (e.g. over SSH), and a
                   real dry-run mode.

Highlights of v3.0
    * Layer ladder + root-cause verdict ("upstream/ISP problem" vs "local problem")
    * Detects: DHCP failure (169.254.x.x), rfkill / airplane mode, dead DNS stub,
      captive portals, MTU black holes, broken IPv6, clock skew, firewall output
      blocks, conntrack exhaustion, NIC driver errors, wrong gateway/subnet, VPN
      default routes, unmanaged interfaces, manager conflicts, and more.
    * Works with NetworkManager, systemd-networkd, netplan, ifupdown, dhcpcd,
      wpa_supplicant, systemd-resolved (Debian/Ubuntu, RHEL/Fedora, Arch, SUSE,
      Alpine) - and respects the manager you actually use.
    * Monitor mode with outage log and optional auto-heal.
    * Network tools: DNS benchmark, MTU probe, traceroute, port check, Wi-Fi scan.
    * Reports in text, JSON, Markdown or HTML (with optional redaction).
    * Standard library only. Python 3.7+.

USAGE:
    sudo python3 netrescue.py                 # interactive menu
    sudo python3 netrescue.py --wizard        # guided troubleshooting
    python3 netrescue.py --diagnose           # full diagnostic (root recommended)
    sudo python3 netrescue.py --repair        # smart, targeted repair
    sudo python3 netrescue.py --deep-repair   # repair + escalation ladder
    python3 netrescue.py --check              # 3-second health check (exit code)
    python3 netrescue.py --help               # everything else

WARNING: Use only on systems you own or are authorized to modify.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import configparser
import contextlib
import copy
import datetime
import email.utils
import errno
import fcntl
import hashlib
import html as html_lib
import http.client
import ipaddress
import json
import logging
import os
import platform
import random
import re
import shlex
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import textwrap
import threading
import time
import unicodedata
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, NamedTuple, Optional, Tuple

VERSION = "3.0.0"
APP_NAME = "netrescue"

BACKUP_DIR = Path("/var/backups/netrescue")
LOG_DIR = Path("/var/log/netrescue")
DEFAULT_CONFIG_PATH = Path("/etc/netrescue.conf")

# All *file reads/writes* of system paths go through P() so the test-suite can
# point the whole tool at a fake filesystem tree.
FS_ROOT = "/"


def P(path: str) -> Path:
    """Map an absolute system path into FS_ROOT (identity in production)."""
    if FS_ROOT in ("", "/"):
        return Path(path)
    return Path(FS_ROOT) / str(path).lstrip("/")


def glob_paths(pattern: str) -> List[Path]:
    """Expand '/dir/*.conf' style patterns relative to FS_ROOT."""
    p = Path(pattern)
    parent = P(str(p.parent))
    if not parent.is_dir():
        return []
    try:
        return sorted(parent.glob(p.name))
    except OSError:
        return []


# Files that matter for networking. Backed up (including symlink targets) and
# restorable. NOTE: some of these contain secrets (Wi-Fi passwords), so backup
# directories are created with mode 0700.
CONFIG_FILES = [
    "/etc/network/interfaces",
    "/etc/network/interfaces.d/*",
    "/etc/netplan/*.yaml",
    "/etc/netplan/*.yml",
    "/etc/NetworkManager/NetworkManager.conf",
    "/etc/NetworkManager/conf.d/*.conf",
    "/etc/NetworkManager/system-connections/*",
    "/etc/systemd/network/*",
    "/etc/systemd/resolved.conf",
    "/etc/systemd/resolved.conf.d/*.conf",
    "/etc/resolv.conf",
    "/etc/resolvconf.conf",
    "/etc/nsswitch.conf",
    "/etc/hosts",
    "/etc/hostname",
    "/etc/gai.conf",
    "/etc/dhcp/dhclient.conf",
    "/etc/dhcpcd.conf",
    "/etc/wpa_supplicant/*.conf",
    "/etc/sysconfig/network",
    "/etc/sysconfig/network-scripts/ifcfg-*",
    "/etc/sysctl.conf",
    "/etc/sysctl.d/*.conf",
]

# Runtime sysctls that NetRescue may change; snapshotted so they can be restored.
SYSCTL_KEYS = [
    "net.ipv4.ip_forward",
    "net.ipv4.conf.all.rp_filter",
    "net.ipv4.conf.default.rp_filter",
    "net.ipv4.icmp_echo_ignore_all",
    "net.ipv6.conf.all.disable_ipv6",
    "net.ipv6.conf.default.disable_ipv6",
]

# Severity levels
OK, INFO, WARN, CRIT = 0, 1, 2, 3
SEV_NAMES = {OK: "ok", INFO: "info", WARN: "warning", CRIT: "critical"}


# ============================================================================
# ANSI COLOR CODES, SYMBOLS & TEXT HELPERS
# ============================================================================

class Colors:
    """ANSI color codes (cleared by Colors.disable() for NO_COLOR / pipes)."""
    RESET = '\033[0m'
    BOLD = '\033[1m'
    DIM = '\033[2m'
    ITALIC = '\033[3m'
    UNDERLINE = '\033[4m'

    BLACK = '\033[30m'
    RED = '\033[91m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    BLUE = '\033[94m'
    MAGENTA = '\033[95m'
    CYAN = '\033[96m'
    WHITE = '\033[97m'

    BG_RED = '\033[101m'
    BG_GREEN = '\033[102m'
    BG_YELLOW = '\033[103m'
    BG_BLUE = '\033[104m'

    @classmethod
    def disable(cls) -> None:
        for key, value in list(vars(cls).items()):
            if key.isupper() and isinstance(value, str):
                setattr(cls, key, "")


class Symbols:
    """Unicode symbols (falls back to ASCII on non-UTF-8 terminals)."""
    CHECK = '✓'
    CROSS = '✗'
    NEUTRAL = '○'
    ARROW = '→'
    BULLET = '•'
    STAR = '★'
    WARN = '⚠'
    INFO = 'ℹ'
    GEAR = '⚙'
    ROCKET = '🚀'
    SHIELD = '🛡'
    WRENCH = '🔧'
    SEARCH = '🔍'
    BACKUP = '💾'
    NETWORK = '🌐'
    WIFI = '📶'
    SUCCESS = '✅'
    FAILURE = '❌'
    WARNING = '⚠️'
    HOURGLASS = '⏳'
    BOX_H = '─'
    BOX_V = '│'
    BOX_TL = '╭'
    BOX_TR = '╮'
    BOX_BL = '╰'
    BOX_BR = '╯'
    BOX_VR = '├'
    BOX_VL = '┤'
    BAR_FULL = '█'
    BAR_EMPTY = '░'

    @classmethod
    def use_ascii(cls) -> None:
        table = {
            'CHECK': 'OK', 'CROSS': 'X', 'NEUTRAL': 'o', 'ARROW': '->', 'BULLET': '*',
            'STAR': '*', 'WARN': '!', 'INFO': 'i', 'GEAR': '*', 'ROCKET': '', 'SHIELD': '',
            'WRENCH': '', 'SEARCH': '', 'BACKUP': '', 'NETWORK': '', 'WIFI': '',
            'SUCCESS': '[OK]', 'FAILURE': '[FAIL]', 'WARNING': '[!]', 'HOURGLASS': '...',
            'BOX_H': '-', 'BOX_V': '|', 'BOX_TL': '+', 'BOX_TR': '+', 'BOX_BL': '+',
            'BOX_BR': '+', 'BOX_VR': '+', 'BOX_VL': '+', 'BAR_FULL': '#', 'BAR_EMPTY': '.',
        }
        for key, value in table.items():
            setattr(cls, key, value)


ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def strip_ansi(text: str) -> str:
    return ANSI_RE.sub("", text)


def _char_width(ch: str) -> int:
    if ch in ("\u200d", "\ufe0f", "\ufe0e") or unicodedata.combining(ch):
        return 0
    if unicodedata.east_asian_width(ch) in ("W", "F"):
        return 2
    return 1


def visible_len(text: str) -> int:
    """Printable width of a string, ignoring ANSI codes and counting wide chars."""
    return sum(_char_width(c) for c in strip_ansi(text))


def truncate_visible(text: str, width: int) -> str:
    """Truncate to a printable width while keeping ANSI sequences intact."""
    if visible_len(text) <= width:
        return text
    out, used, i = [], 0, 0
    limit = max(0, width - 1)
    while i < len(text):
        m = ANSI_RE.match(text, i)
        if m:
            out.append(m.group(0))
            i = m.end()
            continue
        w = _char_width(text[i])
        if used + w > limit:
            break
        out.append(text[i])
        used += w
        i += 1
    return "".join(out) + "…" + Colors.RESET


def human_duration(seconds: float) -> str:
    seconds = int(round(seconds))
    if seconds < 60:
        return f"{seconds}s"
    m, s = divmod(seconds, 60)
    if m < 60:
        return f"{m}m{s:02d}s"
    h, m = divmod(m, 60)
    return f"{h}h{m:02d}m"


def now_iso() -> str:
    return datetime.datetime.now().isoformat(timespec="seconds")


# ============================================================================
# UI COMPONENTS
# ============================================================================

class UI:
    """Terminal UI helpers."""
    interactive = True       # False when stdin is not a TTY or --yes style automation
    assume_yes = False       # --yes: auto-confirm routine prompts
    quiet = False

    @staticmethod
    def width() -> int:
        cols = shutil.get_terminal_size((80, 24)).columns
        return max(50, min(cols, 80))

    @staticmethod
    def is_tty() -> bool:
        try:
            return sys.stdout.isatty()
        except Exception:
            return False

    @staticmethod
    def clear_screen() -> None:
        if UI.is_tty():
            print("\033[2J\033[H", end="")

    @staticmethod
    def print_banner() -> None:
        banner = (
            f"\n{Colors.CYAN}   _  __     __  ___                           \n"
            f"  / |/ /__  / /_/ _ \\___ ___ ______ _____      \n"
            f" /    / -_)/ __/ , _/ -_|_-</ __/ // / -_)     \n"
            f"/_/|_/\\__/ \\__/_/|_|\\__/___/\\__/\\_,_/\\__/{Colors.RESET} "
            f"{Colors.YELLOW}v{VERSION}{Colors.RESET}\n"
            f"{Colors.DIM}  Linux Network Recovery & Diagnostic Tool{Colors.RESET}\n"
        )
        print(banner)

    @staticmethod
    def print_box(title: str, content: List[str], color: Optional[str] = None,
                  width: Optional[int] = None) -> None:
        color = color if color is not None else Colors.CYAN
        width = width or UI.width()
        inner = width - 4
        print(f"\n{color}{Symbols.BOX_TL}{Symbols.BOX_H * (width - 2)}{Symbols.BOX_TR}{Colors.RESET}")
        if title:
            title = truncate_visible(title, inner)
            pad_total = inner - visible_len(title)
            left = pad_total // 2
            right = pad_total - left
            print(f"{color}{Symbols.BOX_V}{Colors.RESET} {' ' * left}{Colors.BOLD}{Colors.WHITE}"
                  f"{title}{Colors.RESET}{' ' * right} {color}{Symbols.BOX_V}{Colors.RESET}")
            print(f"{color}{Symbols.BOX_VR}{Symbols.BOX_H * (width - 2)}{Symbols.BOX_VL}{Colors.RESET}")
        for line in content:
            line = truncate_visible(line, inner)
            padding = inner - visible_len(line)
            print(f"{color}{Symbols.BOX_V}{Colors.RESET} {line}{' ' * padding} "
                  f"{color}{Symbols.BOX_V}{Colors.RESET}")
        print(f"{color}{Symbols.BOX_BL}{Symbols.BOX_H * (width - 2)}{Symbols.BOX_BR}{Colors.RESET}")

    @staticmethod
    def print_menu(title: str, options: List[Tuple[str, str]], color: Optional[str] = None) -> None:
        color = color if color is not None else Colors.CYAN
        lines = [f"{Colors.YELLOW}{Colors.BOLD}[{key}]{Colors.RESET} {Colors.WHITE}{desc}{Colors.RESET}"
                 for key, desc in options]
        UI.print_box(title, lines, color)

    @staticmethod
    def print_status(message: str, status: str = "info") -> None:
        icons = {
            "info": f"{Colors.CYAN}{Symbols.INFO}{Colors.RESET}",
            "success": f"{Colors.GREEN}{Symbols.CHECK}{Colors.RESET}",
            "error": f"{Colors.RED}{Symbols.CROSS}{Colors.RESET}",
            "warning": f"{Colors.YELLOW}{Symbols.WARN}{Colors.RESET}",
            "working": f"{Colors.CYAN}{Symbols.GEAR}{Colors.RESET}",
        }
        print(f"{icons.get(status, icons['info'])}  {message}")

    @staticmethod
    def heading(text: str, color: Optional[str] = None) -> None:
        color = color if color is not None else Colors.CYAN
        print(f"\n{color}{text}{Colors.RESET}")
        print(f"{Colors.DIM}{Symbols.BOX_H * UI.width()}{Colors.RESET}")

    @staticmethod
    def print_progress_bar(progress: float, width: int = 40, label: str = "") -> None:
        progress = max(0.0, min(1.0, progress))
        filled = int(width * progress)
        bar = Symbols.BAR_FULL * filled + Symbols.BAR_EMPTY * (width - filled)
        color = Colors.GREEN if progress >= 1.0 else Colors.CYAN
        end = "\n" if progress >= 1.0 or not UI.is_tty() else ""
        lead = "\r" if UI.is_tty() else ""
        print(f"{lead}{label} {color}[{bar}]{Colors.RESET} {int(progress * 100)}%", end=end, flush=True)

    @staticmethod
    def score_bar(score: int, width: int = 24) -> str:
        filled = int(width * score / 100)
        color = Colors.GREEN if score >= 85 else Colors.YELLOW if score >= 50 else Colors.RED
        return f"{color}{Symbols.BAR_FULL * filled}{Colors.DIM}{Symbols.BAR_EMPTY * (width - filled)}{Colors.RESET}"

    @staticmethod
    def prompt_input(message: str, default: str = "") -> str:
        prompt = f"{Colors.CYAN}{Symbols.ARROW}{Colors.RESET} {Colors.WHITE}{message}{Colors.RESET}"
        if default:
            prompt += f" {Colors.DIM}[{default}]{Colors.RESET}"
        prompt += ": "
        try:
            response = input(prompt).strip()
        except EOFError:
            return default
        return response if response else default

    @staticmethod
    def confirm(message: str, default: bool = False, assume_yes_ok: bool = True) -> bool:
        """Ask y/n. With --yes (and assume_yes_ok) answers yes; without a TTY answers the default."""
        if UI.assume_yes and assume_yes_ok:
            return True
        if not sys.stdin.isatty():
            return default
        default_str = "Y/n" if default else "y/N"
        response = UI.prompt_input(f"{message} ({default_str})", "y" if default else "n").lower()
        if response in ("y", "yes"):
            return True
        if response in ("n", "no"):
            return False
        return default

    @staticmethod
    def choose(options: List[Tuple[str, str]], default: Optional[str] = None,
               header: str = "", prompt: str = "Type a number and press Enter") -> str:
        """Numbered menu for non-technical users. Enter accepts the default; bad input re-asks."""
        valid = [k for k, _ in options]
        if header:
            print(f"\n{Colors.BOLD}{header}{Colors.RESET}")
        print()
        for key, label in options:
            star = f" {Colors.GREEN}(recommended){Colors.RESET}" if key == default and len(options) > 2 else ""
            print(f"   {Colors.YELLOW}{Colors.BOLD}[{key}]{Colors.RESET}  {label}{star}")
        print()
        for _ in range(4):
            try:
                ans = UI.prompt_input(prompt, default or "").strip().lower()
            except KeyboardInterrupt:
                return valid[-1]
            if ans in valid:
                return ans
            print(f"{Colors.YELLOW}Please type one of: {', '.join(valid)}{Colors.RESET}")
        return default or valid[-1]

    @staticmethod
    def pause() -> None:
        if sys.stdin.isatty():
            try:
                input(f"\n{Colors.DIM}Press Enter to continue...{Colors.RESET}")
            except EOFError:
                pass


class Spinner:
    """Animated spinner (static one-liner when stdout is not a terminal)."""
    FRAMES = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏']

    def __init__(self, message: str = "Working..."):
        self.message = message
        self.running = False
        self.thread: Optional[threading.Thread] = None
        self._frame = 0
        self._tty = UI.is_tty() and not UI.quiet

    def _spin(self) -> None:
        frames = self.FRAMES if Symbols.CHECK == '✓' else ['|', '/', '-', '\\']
        while self.running:
            frame = frames[self._frame % len(frames)]
            print(f"\r{Colors.CYAN}{frame}{Colors.RESET} {self.message}", end="", flush=True)
            self._frame += 1
            time.sleep(0.1)

    def update(self, message: str) -> None:
        self.message = message

    def start(self) -> "Spinner":
        if self._tty:
            self.running = True
            self.thread = threading.Thread(target=self._spin, daemon=True)
            self.thread.start()
        return self

    def stop(self, final_message: Optional[str] = None, success: bool = True) -> None:
        was_running = self.running
        self.running = False
        if self.thread:
            self.thread.join()
        if self._tty and was_running:
            print("\r" + " " * (visible_len(self.message) + 6) + "\r", end="")
        if final_message and not UI.quiet:
            icon = f"{Colors.GREEN}{Symbols.CHECK}" if success else f"{Colors.RED}{Symbols.CROSS}"
            print(f"{icon}{Colors.RESET} {final_message}")

    def __enter__(self) -> "Spinner":
        return self.start()

    def __exit__(self, *exc) -> None:
        if self.running:
            self.stop()


# ============================================================================
# CONFIGURATION
# ============================================================================

@dataclass
class Config:
    """User-tunable settings (/etc/netrescue.conf, section [netrescue])."""
    ping_targets: List[str] = field(default_factory=lambda: ["1.1.1.1", "8.8.8.8", "9.9.9.9"])
    tcp_ports: List[int] = field(default_factory=lambda: [443, 53])
    dns_test_names: List[str] = field(default_factory=lambda: ["example.com", "cloudflare.com", "wikipedia.org"])
    fallback_dns: List[str] = field(default_factory=lambda: ["1.1.1.1", "9.9.9.9", "8.8.8.8"])
    captive_url: str = "http://connectivitycheck.gstatic.com/generate_204"
    captive_url_alt: str = "http://detectportal.firefox.com/success.txt"
    tls_probe_ip: str = "1.1.1.1"
    tls_probe_sni: str = "one.one.one.one"
    public_ip_url: str = "https://api.ipify.org"
    public_ip_lookup: bool = True
    probe_timeout: float = 2.0
    backup_keep: int = 20
    log_keep: int = 30
    watchdog_timeout: int = 90
    settle_timeout: int = 12
    clock_skew_warn: int = 300

    @classmethod
    def load(cls, path: Optional[Path] = None) -> "Config":
        cfg = cls()
        path = Path(path) if path else DEFAULT_CONFIG_PATH
        if not path.exists():
            return cfg
        parser = configparser.ConfigParser()
        try:
            parser.read(path)
        except configparser.Error:
            return cfg
        if not parser.has_section("netrescue"):
            return cfg
        sect = parser["netrescue"]
        for fld in cfg.__dataclass_fields__.values():
            if fld.name not in sect:
                continue
            raw = sect[fld.name].strip()
            cur = getattr(cfg, fld.name)
            try:
                if isinstance(cur, bool):
                    setattr(cfg, fld.name, sect.getboolean(fld.name))
                elif isinstance(cur, int):
                    setattr(cfg, fld.name, int(raw))
                elif isinstance(cur, float):
                    setattr(cfg, fld.name, float(raw))
                elif isinstance(cur, list):
                    items = [x.strip() for x in raw.split(",") if x.strip()]
                    if cur and isinstance(cur[0], int):
                        items = [int(x) for x in items]
                    setattr(cfg, fld.name, items)
                else:
                    setattr(cfg, fld.name, raw)
            except ValueError:
                continue
        return cfg


# ============================================================================
# COMMAND RUNNER (single gate for every external command)
# ============================================================================

class Res(NamedTuple):
    rc: int
    out: str
    err: str

    @property
    def ok(self) -> bool:
        return self.rc == 0

    @property
    def missing(self) -> bool:
        return self.rc == 127


@dataclass
class CmdRecord:
    cmd: str
    rc: int
    mutate: bool
    dry: bool
    seconds: float
    time: str


def _ensure_sbin_in_path() -> None:
    parts = os.environ.get("PATH", "").split(os.pathsep)
    for extra in ("/usr/local/sbin", "/usr/sbin", "/sbin", "/usr/local/bin", "/usr/bin", "/bin"):
        if extra not in parts:
            parts.append(extra)
    os.environ["PATH"] = os.pathsep.join(p for p in parts if p)


class Runner:
    """Executes commands. Every state-changing command must pass mutate=True so
    that --dry-run and plan previews are *truthful* (nothing mutating can leak)."""

    def __init__(self, logger: Optional[logging.Logger] = None, dry_run: bool = False):
        self.logger = logger or logging.getLogger(APP_NAME)
        self.dry_run = dry_run
        self.history: List[CmdRecord] = []
        self.capture: Optional[List[str]] = None   # when set, mutating cmds are only captured
        self._lock = threading.Lock()

    @staticmethod
    def fmt(cmd: List[str]) -> str:
        return " ".join(shlex.quote(str(c)) for c in cmd)

    def which(self, name: str) -> Optional[str]:
        return shutil.which(name)

    def have(self, name: str) -> bool:
        return self.which(name) is not None

    def _exec(self, cmd: List[str], timeout: float, env: Dict[str, str],
              input_text: Optional[str]) -> Res:
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                                  env=env, input=input_text)
            return Res(proc.returncode, proc.stdout or "", proc.stderr or "")
        except subprocess.TimeoutExpired:
            return Res(124, "", f"Command timed out after {timeout}s")
        except FileNotFoundError:
            return Res(127, "", f"Command not found: {cmd[0]}")
        except PermissionError as exc:
            return Res(126, "", f"Permission denied: {exc}")
        except Exception as exc:  # pragma: no cover - defensive
            return Res(1, "", str(exc))

    def run(self, cmd: List[str], mutate: bool = False, timeout: float = 30,
            input_text: Optional[str] = None) -> Res:
        cmd = [str(c) for c in cmd]
        text = self.fmt(cmd)
        if mutate and (self.capture is not None or self.dry_run):
            if self.capture is not None:
                self.capture.append(text)
            else:
                UI.print_status(f"{Colors.YELLOW}[DRY-RUN]{Colors.RESET} would run: {Colors.DIM}{text}{Colors.RESET}",
                                "warning")
            self._record(text, 0, mutate, True, 0.0)
            return Res(0, "", "")
        env = dict(os.environ)
        env.update({"LC_ALL": "C", "LANG": "C", "LANGUAGE": "C"})
        start = time.time()
        res = self._exec(cmd, timeout, env, input_text)
        self._record(text, res.rc, mutate, False, time.time() - start)
        if res.rc != 0:
            self.logger.debug("  rc=%s err=%s", res.rc, res.err.strip()[:200])
        return res

    def _record(self, text: str, rc: int, mutate: bool, dry: bool, seconds: float) -> None:
        with self._lock:
            self.history.append(CmdRecord(text, rc, mutate, dry, round(seconds, 3), now_iso()))
        self.logger.debug("%s%s -> rc=%s", "[DRY] " if dry else ("[MUT] " if mutate else ""), text, rc)

    def skip_mutation(self, description: str) -> bool:
        """Gate for non-command changes (file edits...). True => do NOT perform it."""
        if self.capture is not None:
            self.capture.append(description)
            return True
        if self.dry_run:
            UI.print_status(f"{Colors.YELLOW}[DRY-RUN]{Colors.RESET} would: {Colors.DIM}{description}{Colors.RESET}",
                            "warning")
            return True
        return False

    @contextlib.contextmanager
    def preview(self):
        """Capture (instead of execute) mutating commands."""
        previous = self.capture
        self.capture = []
        try:
            yield self.capture
        finally:
            self.capture = previous


# ============================================================================
# SYSTEM HELPERS
# ============================================================================

def setup_logging(log_file: Optional[str] = None, verbose: bool = False, keep: int = 30) -> logging.Logger:
    logger = logging.getLogger(APP_NAME)
    if logger.handlers:
        return logger
    logger.setLevel(logging.DEBUG)
    path: Optional[Path] = None
    try:
        if log_file:
            path = Path(log_file)
        else:
            LOG_DIR.mkdir(parents=True, exist_ok=True)
            os.chmod(LOG_DIR, 0o750)
            path = LOG_DIR / f"netrescue_{datetime.datetime.now():%Y%m%d_%H%M%S}.log"
            old = sorted(LOG_DIR.glob("netrescue_*.log"))
            for stale in old[:-keep] if len(old) > keep else []:
                with contextlib.suppress(OSError):
                    stale.unlink()
        fh = logging.FileHandler(path)
        fh.setLevel(logging.DEBUG)
        fh.setFormatter(logging.Formatter('%(asctime)s %(levelname)s %(message)s'))
        logger.addHandler(fh)
        logger.log_path = path  # type: ignore[attr-defined]
    except OSError:
        logger.addHandler(logging.NullHandler())   # unprivileged: log nowhere
    ch = logging.StreamHandler(sys.stderr)
    ch.setLevel(logging.DEBUG if verbose else logging.ERROR)
    ch.setFormatter(logging.Formatter('%(levelname)s: %(message)s'))
    logger.addHandler(ch)
    return logger


def check_root() -> bool:
    return os.geteuid() == 0


def read_text(path: Any, default: Optional[str] = None) -> Optional[str]:
    try:
        return Path(path).read_text(errors="replace").strip()
    except (OSError, ValueError):
        return default


def parse_os_release() -> Dict[str, str]:
    data: Dict[str, str] = {}
    for candidate in ("/etc/os-release", "/usr/lib/os-release"):
        text = read_text(P(candidate))
        if text:
            for line in text.splitlines():
                if "=" in line and not line.startswith("#"):
                    key, _, value = line.partition("=")
                    data[key.strip()] = value.strip().strip('"').strip("'")
            break
    return data


def detect_distro() -> str:
    """Return the distribution family: debian, redhat, arch, suse, alpine or unknown."""
    info = parse_os_release()
    ids = f"{info.get('ID', '')} {info.get('ID_LIKE', '')}".lower().split()
    families = {
        "debian": {"debian", "ubuntu", "raspbian", "linuxmint", "kali", "pop"},
        "redhat": {"rhel", "centos", "fedora", "rocky", "almalinux", "ol", "amzn"},
        "arch": {"arch", "manjaro", "endeavouros", "archarm"},
        "suse": {"suse", "opensuse", "opensuse-leap", "opensuse-tumbleweed", "sles"},
        "alpine": {"alpine"},
    }
    for family, members in families.items():
        if members & set(ids):
            return family
    if P("/etc/debian_version").exists():
        return "debian"
    if P("/etc/arch-release").exists():
        return "arch"
    if P("/etc/redhat-release").exists():
        return "redhat"
    if P("/etc/alpine-release").exists():
        return "alpine"
    return "unknown"


def distro_pretty() -> str:
    info = parse_os_release()
    return info.get("PRETTY_NAME") or info.get("NAME") or detect_distro().title()


def atomic_write(path: Path, content: str, mode: Optional[int] = None) -> None:
    """Write via temp file + rename, preserving mode/owner of an existing file."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    st = None
    with contextlib.suppress(OSError):
        st = os.stat(path)
    tmp = path.with_name(f".{path.name}.nr-{os.getpid()}.tmp")
    tmp.write_text(content)
    if mode is not None:
        os.chmod(tmp, mode)
    elif st is not None:
        os.chmod(tmp, st.st_mode & 0o7777)
        with contextlib.suppress(OSError, PermissionError):
            os.chown(tmp, st.st_uid, st.st_gid)
    os.replace(tmp, path)


class ProcessLock:
    """Prevent two mutating NetRescue runs at once."""

    def __init__(self) -> None:
        self.fd: Optional[int] = None

    def __enter__(self) -> "ProcessLock":
        for candidate in ("/run/netrescue.lock", "/var/lock/netrescue.lock", "/tmp/netrescue.lock"):
            try:
                self.fd = os.open(P(candidate), os.O_CREAT | os.O_RDWR, 0o600)
                break
            except OSError:
                continue
        if self.fd is not None:
            try:
                fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                raise RuntimeError("Another NetRescue instance is already running")
        return self

    def __exit__(self, *exc) -> None:
        if self.fd is not None:
            with contextlib.suppress(OSError):
                fcntl.flock(self.fd, fcntl.LOCK_UN)
                os.close(self.fd)


# ============================================================================
# DATA MODELS
# ============================================================================

@dataclass
class Finding:
    """One diagnostic observation, optionally linked to automatic fixes."""
    id: str
    severity: int
    title: str
    detail: str = ""
    layer: str = "general"
    fixes: List[str] = field(default_factory=list)
    data: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {"id": self.id, "severity": SEV_NAMES[self.severity], "title": self.title,
                "detail": self.detail, "layer": self.layer, "fixes": list(self.fixes), "data": self.data}


@dataclass
class Layer:
    """One rung of the connectivity ladder."""
    id: str
    name: str
    status: str            # ok | fail | warn | skip
    detail: str = ""


@dataclass
class Verdict:
    code: str              # healthy | link | ip | gateway | upstream | dns | web | unknown
    summary: str
    explanation: str = ""
    local_fix_likely: bool = True
    next_steps: List[str] = field(default_factory=list)


@dataclass
class NetworkDiagnostics:
    """Container for network diagnostic results (superset of the v2.x JSON schema)."""
    interfaces: Dict[str, Dict]
    ip_addresses: List[Dict]
    routes: List[Dict]
    dns_config: Dict
    firewall_status: Dict
    kernel_params: Dict
    services: Dict
    internet_status: Dict
    issues: List[str]
    warnings: List[str]
    timestamp: str
    findings: List[Finding] = field(default_factory=list)
    layers: List[Layer] = field(default_factory=list)
    verdict: Optional[Verdict] = None
    health_score: int = 0
    system: Dict[str, Any] = field(default_factory=dict)
    stack: Dict[str, Any] = field(default_factory=dict)
    gateway: Dict[str, Any] = field(default_factory=dict)
    version: str = VERSION

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["findings"] = [f.to_dict() for f in self.findings]
        return d

    def worst(self) -> int:
        return max([f.severity for f in self.findings] + [OK])

    def exit_code(self) -> int:
        worst = self.worst()
        return 2 if worst >= CRIT else 1 if worst >= WARN else 0


class CheckResult(NamedTuple):
    name: str
    data: Any
    findings: List[Finding]
    seconds: float


# ============================================================================
# NETWORK PROBES (pure functions; no side effects on the system)
# ============================================================================

class ProbeResult(NamedTuple):
    ok: bool
    ms: Optional[float]
    detail: str = ""


def tcp_probe(host: str, port: int, timeout: float = 2.0) -> ProbeResult:
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    start = time.time()
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((host, port))
        return ProbeResult(True, round((time.time() - start) * 1000, 1), "connected")
    except socket.timeout:
        return ProbeResult(False, None, "timeout")
    except OSError as exc:
        return ProbeResult(False, None, exc.strerror or str(exc))
    finally:
        sock.close()


# ---- DNS -------------------------------------------------------------------

class DnsResult(NamedTuple):
    ok: bool                 # got an answer with at least one record
    responded: bool          # server answered at all (even NXDOMAIN/SERVFAIL)
    rcode: Optional[int]
    answers: List[str]
    ms: Optional[float]
    error: str = ""


def build_dns_query(name: str, qtype: int = 1) -> Tuple[int, bytes]:
    tid = random.randint(0, 0xFFFF)
    header = struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    qname = b""
    for label in name.rstrip(".").split("."):
        raw = label.encode("idna") if not label.isascii() else label.encode("ascii")
        qname += bytes([len(raw)]) + raw
    qname += b"\x00"
    return tid, header + qname + struct.pack(">HH", qtype, 1)


def _skip_dns_name(data: bytes, pos: int) -> int:
    while True:
        if pos >= len(data):
            raise ValueError("truncated name")
        length = data[pos]
        if length == 0:
            return pos + 1
        if length & 0xC0 == 0xC0:
            return pos + 2
        pos += 1 + length


def parse_dns_response(data: bytes, tid: int) -> Tuple[bool, Optional[int], List[str]]:
    """Returns (valid_response_for_tid, rcode, address_answers)."""
    if len(data) < 12:
        return False, None, []
    rid, flags, qd, an, _, _ = struct.unpack(">HHHHHH", data[:12])
    if rid != tid or not flags & 0x8000:
        return False, None, []
    rcode = flags & 0xF
    pos = 12
    answers: List[str] = []
    try:
        for _ in range(qd):
            pos = _skip_dns_name(data, pos) + 4
        for _ in range(an):
            pos = _skip_dns_name(data, pos)
            rtype, _cls, _ttl, rdlen = struct.unpack(">HHIH", data[pos:pos + 10])
            pos += 10
            rdata = data[pos:pos + rdlen]
            pos += rdlen
            if rtype == 1 and rdlen == 4:
                answers.append(socket.inet_ntoa(rdata))
            elif rtype == 28 and rdlen == 16:
                answers.append(socket.inet_ntop(socket.AF_INET6, rdata))
    except (ValueError, struct.error):
        pass
    return True, rcode, answers


def dns_query(server: str, name: str, qtype: int = 1, timeout: float = 2.0,
              tcp: bool = False, port: int = 53) -> DnsResult:
    tid, packet = build_dns_query(name, qtype)
    family = socket.AF_INET6 if ":" in server else socket.AF_INET
    start = time.time()
    sock = socket.socket(family, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        if tcp:
            sock.connect((server, port))
            sock.sendall(struct.pack(">H", len(packet)) + packet)
            hdr = b""
            while len(hdr) < 2:
                chunk = sock.recv(2 - len(hdr))
                if not chunk:
                    raise OSError("connection closed")
                hdr += chunk
            need = struct.unpack(">H", hdr)[0]
            data = b""
            while len(data) < need:
                chunk = sock.recv(need - len(data))
                if not chunk:
                    break
                data += chunk
        else:
            sock.sendto(packet, (server, port))
            deadline = start + timeout
            data = b""
            while True:
                sock.settimeout(max(0.05, deadline - time.time()))
                data, _addr = sock.recvfrom(4096)
                valid, _, _ = parse_dns_response(data, tid)
                if valid:
                    break
        valid, rcode, answers = parse_dns_response(data, tid)
        ms = round((time.time() - start) * 1000, 1)
        if not valid:
            return DnsResult(False, False, None, [], ms, "invalid response")
        return DnsResult(rcode == 0 and bool(answers), True, rcode, answers, ms,
                         "" if rcode == 0 else f"rcode={rcode}")
    except socket.timeout:
        return DnsResult(False, False, None, [], None, "timeout")
    except OSError as exc:
        return DnsResult(False, False, None, [], None, exc.strerror or str(exc))
    finally:
        sock.close()


def udp_send_blocked(host: str, port: int = 53) -> Optional[bool]:
    """True if THIS computer's kernel refuses to send a UDP packet (EPERM = a local netfilter OUTPUT drop).
    False = the packet left. None = inconclusive (e.g. no route)."""
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_DGRAM)
    sock.settimeout(1.0)
    try:
        sock.connect((host, port))
        sock.send(b"\x00")
        return False
    except OSError as exc:
        return True if exc.errno == errno.EPERM else None
    finally:
        sock.close()


def resolve_ips(name: str, timeout: float = 4.0) -> List[str]:
    """IPv4 addresses for a name via the OS resolver (with a real timeout)."""
    box: Dict[str, List[str]] = {}

    def work() -> None:
        try:
            box["ips"] = [ai[4][0] for ai in socket.getaddrinfo(name, 443, family=socket.AF_INET,
                                                                proto=socket.IPPROTO_TCP)]
        except OSError:
            box["ips"] = []

    t = threading.Thread(target=work, daemon=True)
    t.start()
    t.join(timeout)
    return box.get("ips", [])


def system_resolve(name: str, timeout: float = 4.0) -> Tuple[bool, Optional[float], str]:
    """Resolve via the OS resolver (nsswitch/glibc). getaddrinfo has no timeout, so use a thread."""
    box: Dict[str, Any] = {}

    def work() -> None:
        start = time.time()
        try:
            socket.getaddrinfo(name, 443, proto=socket.IPPROTO_TCP)
            box["ok"] = True
        except OSError as exc:
            box["ok"] = False
            box["err"] = str(exc)
        box["ms"] = round((time.time() - start) * 1000, 1)

    t = threading.Thread(target=work, daemon=True)
    t.start()
    t.join(timeout)
    if "ok" not in box:
        return False, None, "timeout"
    return box["ok"], box["ms"], box.get("err", "")


# ---- ICMP via the ping binary ----------------------------------------------

@dataclass
class PingResult:
    host: str
    available: bool = True
    sent: int = 0
    received: int = 0
    loss: float = 100.0
    rtt_min: Optional[float] = None
    rtt_avg: Optional[float] = None
    rtt_max: Optional[float] = None
    jitter: Optional[float] = None
    error: str = ""
    blocked_locally: bool = False     # "sendmsg: Operation not permitted" => a LOCAL firewall rule dropped it

    @property
    def ok(self) -> bool:
        return self.available and self.received > 0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


_PING_STATS = re.compile(r"(\d+) packets transmitted, (\d+) (?:packets )?received.*?(\d+(?:\.\d+)?)% packet loss")
_PING_RTT = re.compile(r"=\s*([\d.]+)/([\d.]+)/([\d.]+)(?:/([\d.]+))?\s*ms")


def parse_ping_output(host: str, text: str) -> PingResult:
    res = PingResult(host=host)
    m = _PING_STATS.search(text)
    if m:
        res.sent, res.received, res.loss = int(m.group(1)), int(m.group(2)), float(m.group(3))
    m = _PING_RTT.search(text)
    if m:
        res.rtt_min, res.rtt_avg, res.rtt_max = float(m.group(1)), float(m.group(2)), float(m.group(3))
        res.jitter = float(m.group(4)) if m.group(4) else None
    return res


def icmp_ping(runner: Runner, host: str, count: int = 3, timeout: int = 2, size: Optional[int] = None,
              df: bool = False, interval: Optional[float] = None, iface: Optional[str] = None) -> PingResult:
    if not runner.have("ping"):
        return PingResult(host=host, available=False, error="ping not installed")
    cmd = ["ping", "-n", "-c", str(count), "-W", str(timeout)]
    if ":" in host:
        cmd.insert(1, "-6")
    if interval is not None:
        cmd += ["-i", str(interval)]
    if size is not None:
        cmd += ["-s", str(size)]
    if df:
        cmd += ["-M", "do"]
    if iface:
        cmd += ["-I", iface]
    cmd.append(host)
    res = runner.run(cmd, timeout=count * (timeout + 1) + 5)
    parsed = parse_ping_output(host, res.out)
    if res.rc == 127:
        parsed.available = False
        parsed.error = "ping not installed"
    elif not parsed.sent:
        parsed.error = (res.err or res.out).strip()[:120]
    if "not permitted" in (res.err + res.out).lower():
        parsed.blocked_locally = True
    return parsed


# ---- HTTP / TLS -------------------------------------------------------------

class HttpResult(NamedTuple):
    ok: bool
    status: Optional[int]
    headers: Dict[str, str]
    body: str
    ms: Optional[float]
    error: str = ""


def http_probe(url: str, timeout: float = 3.0) -> HttpResult:
    """Single GET without following redirects (needed to spot captive portals)."""
    parts = urllib.parse.urlsplit(url)
    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    start = time.time()
    try:
        cls = http.client.HTTPSConnection if parts.scheme == "https" else http.client.HTTPConnection
        conn = cls(parts.hostname, parts.port, timeout=timeout)
        conn.request("GET", path, headers={"User-Agent": f"netrescue/{VERSION}", "Connection": "close"})
        resp = conn.getresponse()
        body = resp.read(2048).decode("utf-8", "replace")
        headers = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        return HttpResult(True, resp.status, headers, body, round((time.time() - start) * 1000, 1))
    except (OSError, http.client.HTTPException) as exc:
        return HttpResult(False, None, {}, "", None, str(exc) or exc.__class__.__name__)


class TlsResult(NamedTuple):
    ok: bool
    error_kind: str       # "", clock, untrusted, other, network
    detail: str
    ms: Optional[float]


def tls_probe(ip: str, sni: str, port: int = 443, timeout: float = 3.0) -> TlsResult:
    """TLS handshake with full certificate validation (detects clock skew / interception)."""
    start = time.time()
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((ip, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=sni):
                return TlsResult(True, "", "handshake ok", round((time.time() - start) * 1000, 1))
    except ssl.SSLCertVerificationError as exc:
        msg = (exc.verify_message or str(exc)).lower()
        if "not yet valid" in msg or "expired" in msg:
            return TlsResult(False, "clock", exc.verify_message or str(exc), None)
        return TlsResult(False, "untrusted", exc.verify_message or str(exc), None)
    except ssl.SSLError as exc:
        return TlsResult(False, "other", str(exc), None)
    except OSError as exc:
        return TlsResult(False, "network", exc.strerror or str(exc), None)


def clock_skew_from_headers(headers: Dict[str, str], now: Optional[float] = None) -> Optional[float]:
    """Seconds the local clock is AHEAD of the server's Date header (negative = behind)."""
    raw = headers.get("date")
    if not raw:
        return None
    try:
        server = email.utils.parsedate_to_datetime(raw).timestamp()
    except (TypeError, ValueError):
        return None
    return (now if now is not None else time.time()) - server


# ============================================================================
# SYSTEM INSPECTION (interfaces, addresses, routes, resolver, services, stack)
# ============================================================================

CONTAINER_PREFIXES = ("docker", "veth", "br-", "virbr", "cni", "flannel", "cali", "lxc", "lxd",
                      "podman", "vmnet", "vboxnet", "kube", "weave", "tunl", "nodelocaldns")
VIRTUAL_PREFIXES = ("ifb", "dummy", "sit", "ip6tnl", "gre", "erspan", "ip_vti", "bond0.")
VPN_PREFIXES = ("tun", "tap", "wg", "tailscale", "zt", "ppp", "vpn", "nordlynx", "proton", "ipsec", "utun")
UPLINK_KINDS = ("ethernet", "wifi", "bond", "bridge", "vlan")

IFF_UP = 0x1


def _int_or_none(text: Optional[str]) -> Optional[int]:
    try:
        return int(text) if text is not None else None
    except ValueError:
        return None


def classify_interface(name: str, itype: Optional[int], wireless: bool, bonding: bool,
                       bridge: bool, has_device: bool) -> str:
    if name == "lo" or itype == 772:
        return "loopback"
    if wireless:
        return "wifi"
    if name.startswith(VPN_PREFIXES) or itype in (65534, 512):
        return "vpn"
    if name.startswith(CONTAINER_PREFIXES):
        return "container"
    if name.startswith(VIRTUAL_PREFIXES):
        return "virtual"
    if bonding:
        return "bond"
    if bridge:
        return "bridge"
    if "." in name and not has_device:
        return "vlan"
    if has_device or name.startswith(("eth", "en", "em", "ww")):
        return "ethernet"
    return "virtual"


def collect_interfaces() -> Dict[str, Dict]:
    """Interface inventory straight from /sys (no dependency on iproute2)."""
    base = P("/sys/class/net")
    result: Dict[str, Dict] = {}
    if not base.is_dir():
        return result
    for d in sorted(base.iterdir()):
        name = d.name
        flags = _int_or_none(None)
        raw_flags = read_text(d / "flags")
        try:
            flags = int(raw_flags, 16) if raw_flags else 0
        except ValueError:
            flags = 0
        admin_up = bool(flags & IFF_UP)
        operstate = (read_text(d / "operstate") or "unknown").lower()
        carrier_raw = read_text(d / "carrier")
        carrier = None if carrier_raw is None else carrier_raw == "1"
        itype = _int_or_none(read_text(d / "type"))
        wireless = (d / "wireless").exists() or (d / "phy80211").exists()
        has_device = (d / "device").exists()
        kind = classify_interface(name, itype, wireless, (d / "bonding").exists(),
                                  (d / "bridge").exists(), has_device)
        driver = None
        with contextlib.suppress(OSError):
            drv = d / "device" / "driver"
            if drv.exists():
                driver = os.path.basename(os.readlink(drv)) if drv.is_symlink() else drv.name
        master = None
        with contextlib.suppress(OSError):
            if (d / "master").is_symlink():
                master = os.path.basename(os.readlink(d / "master"))
        speed = _int_or_none(read_text(d / "speed"))
        stats = {}
        for key in ("rx_packets", "tx_packets", "rx_errors", "tx_errors", "rx_dropped", "tx_dropped"):
            stats[key] = _int_or_none(read_text(d / "statistics" / key)) or 0

        if operstate in ("up", "unknown") and admin_up:
            state, detail = "UP", "up"
        elif not admin_up:
            state, detail = "DOWN", "admin-down"
        elif operstate == "dormant":
            state, detail = "DOWN", "dormant"
        else:
            state, detail = "DOWN", "no-carrier"
        if kind == "loopback":
            state, detail = ("UP", "up") if admin_up else ("DOWN", "admin-down")

        result[name] = {
            "name": name, "state": state, "state_detail": detail,
            "type": "wifi" if kind == "wifi" else "ethernet" if kind == "ethernet" else kind,
            "kind": kind, "uplink": kind in UPLINK_KINDS,
            "physical": kind in ("ethernet", "wifi") and has_device,
            "admin_up": admin_up, "operstate": operstate, "carrier": carrier,
            "mtu": _int_or_none(read_text(d / "mtu")), "mac": read_text(d / "address"),
            "speed": speed if speed and speed > 0 else None,
            "duplex": read_text(d / "duplex"), "driver": driver, "master": master,
            "flags": raw_flags, "stats": stats,
        }
    return result


def parse_ip_o_addr(text: str) -> List[Dict]:
    """Parse `ip -o addr show` output."""
    out: List[Dict] = []
    for line in text.splitlines():
        line = line.split("\\")[0]
        tok = line.split()
        if len(tok) < 4 or tok[2] not in ("inet", "inet6"):
            continue
        iface = tok[1].split("@")[0].rstrip(":")
        scope = tok[tok.index("scope") + 1] if "scope" in tok and tok.index("scope") + 1 < len(tok) else ""
        flags = set(tok[4:])
        out.append({
            "interface": iface, "address": tok[3],
            "family": "ipv4" if tok[2] == "inet" else "ipv6", "scope": scope,
            "dynamic": "dynamic" in flags, "tentative": "tentative" in flags,
            "dadfailed": "dadfailed" in flags, "deprecated": "deprecated" in flags,
        })
    return out


def _ioctl_ipv4_addresses(names: Iterable[str]) -> List[Dict]:
    """Fallback when `ip` is missing: IPv4 via SIOCGIFADDR / SIOCGIFNETMASK."""
    out: List[Dict] = []
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        for name in names:
            try:
                req = struct.pack("256s", name[:15].encode())
                addr = socket.inet_ntoa(fcntl.ioctl(sock.fileno(), 0x8915, req)[20:24])
                mask = socket.inet_ntoa(fcntl.ioctl(sock.fileno(), 0x891b, req)[20:24])
                prefix = ipaddress.IPv4Network(f"0.0.0.0/{mask}").prefixlen
                out.append({"interface": name, "address": f"{addr}/{prefix}", "family": "ipv4",
                            "scope": "host" if addr.startswith("127.") else "global",
                            "dynamic": False, "tentative": False, "dadfailed": False, "deprecated": False})
            except OSError:
                continue
    finally:
        sock.close()
    return out


def get_addresses(runner: Runner, interfaces: Optional[Dict[str, Dict]] = None) -> Tuple[List[Dict], str]:
    res = runner.run(["ip", "-o", "addr", "show"])
    if res.ok and res.out.strip():
        return parse_ip_o_addr(res.out), "ip"
    names = list((interfaces or collect_interfaces()).keys())
    return _ioctl_ipv4_addresses(names), "ioctl"


def parse_ip_route(text: str) -> List[Dict]:
    routes: List[Dict] = []
    kinds = ("blackhole", "unreachable", "prohibit", "throw", "local", "broadcast", "multicast", "anycast")
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        tok = line.split()
        rtype = "unicast"
        if tok[0] in kinds and len(tok) > 1:
            rtype, tok = tok[0], tok[1:]
        r: Dict[str, Any] = {"route": line, "dst": tok[0], "type": rtype}
        i = 1
        while i < len(tok):
            key = tok[i]
            if key == "via" and i + 1 < len(tok):
                if tok[i + 1] == "inet6" and i + 2 < len(tok):
                    r["gateway"], i = tok[i + 2], i + 3
                else:
                    r["gateway"], i = tok[i + 1], i + 2
            elif key in ("dev", "proto", "src", "scope", "table", "mtu", "pref") and i + 1 < len(tok):
                r[key], i = tok[i + 1], i + 2
            elif key == "metric" and i + 1 < len(tok):
                r["metric"] = _int_or_none(tok[i + 1]) or 0
                i += 2
            elif key in ("onlink", "linkdown", "dead"):
                r[key], i = True, i + 1
            else:
                i += 1
        r["default"] = tok[0] in ("default", "0.0.0.0/0", "::/0")
        r["family"] = "ipv6" if ":" in tok[0] or (r["default"] and ":" in str(r.get("gateway", ""))) else "ipv4"
        routes.append(r)
    return routes


def _proc_net_route_fallback() -> List[Dict]:
    routes: List[Dict] = []
    text = read_text(P("/proc/net/route"))
    if not text:
        return routes
    for line in text.splitlines()[1:]:
        f = line.split()
        if len(f) < 8:
            continue
        iface, dest, gw, flags, metric, mask = f[0], f[1], f[2], int(f[3], 16), f[6], f[7]
        gw_ip = socket.inet_ntoa(struct.pack("<L", int(gw, 16)))
        if dest == "00000000" and mask == "00000000" and flags & 0x2:
            routes.append({"route": f"default via {gw_ip} dev {iface} metric {metric}", "dst": "default",
                           "type": "unicast", "gateway": gw_ip, "dev": iface, "metric": int(metric),
                           "default": True, "family": "ipv4"})
        else:
            dst = socket.inet_ntoa(struct.pack("<L", int(dest, 16)))
            plen = bin(int(mask, 16)).count("1")
            routes.append({"route": f"{dst}/{plen} dev {iface}", "dst": f"{dst}/{plen}", "type": "unicast",
                           "dev": iface, "metric": int(metric), "default": False, "family": "ipv4"})
    return routes


def get_routes(runner: Runner) -> List[Dict]:
    res4 = runner.run(["ip", "-4", "route", "show"])
    if res4.missing or (not res4.ok and not res4.out.strip()):
        return _proc_net_route_fallback()
    routes = parse_ip_route(res4.out)
    res6 = runner.run(["ip", "-6", "route", "show"])
    if res6.ok:
        routes += [r for r in parse_ip_route(res6.out) if r.get("type") != "local"]
    return routes


def default_routes(routes: List[Dict], family: Optional[str] = None) -> List[Dict]:
    out = [r for r in routes if r.get("default") and r.get("type") == "unicast"]
    if family:
        out = [r for r in out if r.get("family") == family]
    return sorted(out, key=lambda r: r.get("metric", 0))


# ---- resolver --------------------------------------------------------------

def parse_resolv_conf(text: str) -> Dict[str, Any]:
    ns: List[str] = []
    search: List[str] = []
    options: List[str] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(("#", ";")):
            continue
        parts = line.split()
        if parts[0] == "nameserver" and len(parts) > 1:
            ns.append(parts[1].split("%")[0])
        elif parts[0] in ("search", "domain"):
            search = parts[1:]
        elif parts[0] == "options":
            options = parts[1:]
    return {"nameservers": ns, "search": search, "options": options}


def analyze_resolv_conf() -> Dict[str, Any]:
    path = P("/etc/resolv.conf")
    info: Dict[str, Any] = {"exists": path.exists() or path.is_symlink(), "is_symlink": path.is_symlink(),
                            "target": None, "dangling": False, "nameservers": [], "search": [],
                            "options": [], "managed_by": None, "stub": False, "local_resolver": False}
    if info["is_symlink"]:
        with contextlib.suppress(OSError):
            info["target"] = os.readlink(path)
        info["dangling"] = not path.exists()
    text = read_text(path) if not info["dangling"] else None
    if text:
        info.update(parse_resolv_conf(text))
        low = text.lower()
        target = str(info["target"] or "")
        if "generated by networkmanager" in low:
            info["managed_by"] = "NetworkManager"
        elif "systemd-resolved" in low or "systemd/resolve" in target:
            info["managed_by"] = "systemd-resolved"
        elif "resolvconf" in low or "resolvconf" in target:
            info["managed_by"] = "resolvconf"
        elif "netrescue" in low:
            info["managed_by"] = "netrescue"
        elif "dhcpcd" in low:
            info["managed_by"] = "dhcpcd"
        elif "dhclient" in low:
            info["managed_by"] = "dhclient"
    elif info["is_symlink"] and "systemd/resolve" in str(info["target"] or ""):
        info["managed_by"] = "systemd-resolved"
    info["stub"] = "127.0.0.53" in info["nameservers"]
    info["local_resolver"] = any(n.startswith("127.") or n == "::1" for n in info["nameservers"])
    return info


def read_nsswitch_hosts() -> Optional[str]:
    text = read_text(P("/etc/nsswitch.conf"))
    if not text:
        return None
    for line in text.splitlines():
        if line.strip().startswith("hosts:"):
            return line.split(":", 1)[1].split("#")[0].strip()
    return None


# ---- services --------------------------------------------------------------

NET_SERVICES = ["NetworkManager", "systemd-networkd", "systemd-resolved", "networking", "network",
                "wpa_supplicant", "iwd", "dhcpcd", "connman", "wicked"]
MANAGER_SERVICES = ["NetworkManager", "systemd-networkd", "networking", "network", "dhcpcd", "connman", "wicked"]


class ServiceManager:
    """Thin abstraction over systemd / OpenRC / SysV service control."""

    def __init__(self, runner: Runner):
        self.runner = runner
        self.systemd = P("/run/systemd/system").is_dir() and runner.have("systemctl")
        self._cache: Dict[str, Dict[str, Any]] = {}

    def info(self, name: str, fresh: bool = False) -> Dict[str, Any]:
        if name in self._cache and not fresh:
            return self._cache[name]
        info = {"name": name, "load": "unknown", "active": "unknown", "sub": "", "enabled": "unknown"}
        if self.systemd:
            res = self.runner.run(["systemctl", "show", f"{name}.service", "-p", "LoadState",
                                   "-p", "ActiveState", "-p", "SubState", "-p", "UnitFileState"])
            for line in res.out.splitlines():
                key, _, val = line.partition("=")
                if key == "LoadState":
                    info["load"] = val
                elif key == "ActiveState":
                    info["active"] = val
                elif key == "SubState":
                    info["sub"] = val
                elif key == "UnitFileState":
                    info["enabled"] = val or "unknown"
        else:
            if self.runner.have("rc-service"):
                res = self.runner.run(["rc-service", name, "status"])
            elif self.runner.have("service"):
                res = self.runner.run(["service", name, "status"])
            else:
                res = Res(127, "", "")
            exists = not res.missing and "unrecognized service" not in (res.err + res.out).lower() \
                and "does not exist" not in (res.err + res.out).lower() and "not found" not in res.err.lower()
            info["load"] = "loaded" if exists else "not-found"
            info["active"] = "active" if res.ok else "inactive"
        self._cache[name] = info
        return info

    def installed(self, name: str) -> bool:
        return self.info(name)["load"] not in ("not-found", "masked", "unknown")

    def is_active(self, name: str, fresh: bool = False) -> bool:
        return self.info(name, fresh)["active"] == "active"

    def is_enabled(self, name: str) -> bool:
        return str(self.info(name)["enabled"]).startswith("enabled")

    def _act(self, action: str, name: str, timeout: float = 45) -> Res:
        self._cache.pop(name, None)
        if self.systemd:
            return self.runner.run(["systemctl", action, name], mutate=True, timeout=timeout)
        if action in ("enable", "disable") and self.runner.have("rc-update"):
            return self.runner.run(["rc-update", "add" if action == "enable" else "del", name, "default"], mutate=True)
        if self.runner.have("rc-service"):
            return self.runner.run(["rc-service", name, action], mutate=True, timeout=timeout)
        return self.runner.run(["service", name, action], mutate=True, timeout=timeout)

    def start(self, name: str) -> Res: return self._act("start", name)
    def stop(self, name: str) -> Res: return self._act("stop", name)
    def restart(self, name: str) -> Res: return self._act("restart", name)
    def enable(self, name: str) -> Res: return self._act("enable", name)
    def disable(self, name: str) -> Res: return self._act("disable", name)


def netplan_info() -> Dict[str, Any]:
    files = glob_paths("/etc/netplan/*.yaml") + glob_paths("/etc/netplan/*.yml")
    renderers = set()
    for f in files:
        text = read_text(f) or ""
        for m in re.finditer(r"^\s*renderer:\s*(\S+)", text, re.M):
            renderers.add(m.group(1).strip("'\""))
    return {"files": [str(f) for f in files], "renderers": sorted(renderers)}


def ifupdown_has_interfaces() -> bool:
    """True if /etc/network/interfaces defines something besides loopback."""
    texts = [read_text(P("/etc/network/interfaces")) or ""]
    texts += [read_text(f) or "" for f in glob_paths("/etc/network/interfaces.d/*")]
    for text in texts:
        for m in re.finditer(r"^\s*(?:iface|auto|allow-hotplug)\s+(\S+)", text, re.M):
            if m.group(1) != "lo":
                return True
    return False


def detect_stack(svc: ServiceManager) -> Dict[str, Any]:
    states = {n: svc.info(n) for n in NET_SERVICES}
    active = [n for n in MANAGER_SERVICES if states[n]["active"] == "active"]
    netplan = netplan_info()
    preferred, reason = None, ""
    if netplan["files"]:
        if "NetworkManager" in netplan["renderers"] and svc.installed("NetworkManager"):
            preferred, reason = "NetworkManager", "netplan renderer: NetworkManager"
        elif "networkd" in netplan["renderers"] or not netplan["renderers"]:
            if svc.installed("systemd-networkd"):
                preferred = "systemd-networkd"
                reason = "netplan renderer: networkd" if netplan["renderers"] else "netplan (default renderer: networkd)"
    if not preferred:
        if "NetworkManager" in active:
            preferred, reason = "NetworkManager", "NetworkManager is running"
        elif "systemd-networkd" in active:
            preferred, reason = "systemd-networkd", "systemd-networkd is running"
        elif ifupdown_has_interfaces() and svc.installed("networking"):
            preferred, reason = "networking", "interfaces defined in /etc/network/interfaces"
        else:
            for name in ("dhcpcd", "connman", "wicked", "network"):
                if name in active:
                    preferred, reason = name, f"{name} is running"
                    break
    if not preferred:
        for name in ("NetworkManager", "systemd-networkd", "networking", "network"):
            if svc.installed(name):
                preferred, reason = name, f"{name} is installed (nothing running)"
                break
    return {"preferred": preferred, "reason": reason, "active": active, "netplan": netplan,
            "services": states, "systemd": svc.systemd,
            "resolver": "systemd-resolved" if states["systemd-resolved"]["active"] == "active" else None}


def split_nmcli(line: str) -> List[str]:
    return [p.replace("\\:", ":") for p in re.split(r"(?<!\\):", line)]


def interface_managers(runner: Runner, svc: ServiceManager) -> Dict[str, Dict[str, str]]:
    """Which manager actually owns each interface (NM state / networkd setup)."""
    out: Dict[str, Dict[str, str]] = {}
    if svc.is_active("NetworkManager") and runner.have("nmcli"):
        res = runner.run(["nmcli", "-t", "-f", "DEVICE,TYPE,STATE,CONNECTION", "device", "status"])
        for line in res.out.splitlines():
            f = split_nmcli(line)
            if len(f) >= 3:
                out.setdefault(f[0], {})["NetworkManager"] = f[2]
                if len(f) > 3 and f[3] not in ("", "--"):
                    out[f[0]]["connection"] = f[3]
    if svc.is_active("systemd-networkd") and runner.have("networkctl"):
        res = runner.run(["networkctl", "list", "--no-legend", "--no-pager"])
        for line in res.out.splitlines():
            f = line.split()
            if len(f) >= 5:
                out.setdefault(f[1], {})["systemd-networkd"] = f[4]
    for name, d in out.items():
        nm, nd = d.get("NetworkManager"), d.get("systemd-networkd")
        if nm and not nm.startswith(("unmanaged", "unavailable")):
            d["manager"] = "NetworkManager"
        elif nd and nd != "unmanaged":
            d["manager"] = "systemd-networkd"
    return out


# ---- wifi / virtualization / ssh -----------------------------------------------

def wifi_link_info(runner: Runner, iface: str) -> Dict[str, Any]:
    info: Dict[str, Any] = {"connected": None, "ssid": None, "signal_dbm": None, "bitrate": None, "freq": None}
    if runner.have("iw"):
        res = runner.run(["iw", "dev", iface, "link"])
        if res.ok:
            if "Not connected" in res.out:
                info["connected"] = False
            else:
                info["connected"] = True
                for key, rx in (("ssid", r"SSID:\s*(.+)"), ("freq", r"freq:\s*([\d.]+)"),
                                ("signal_dbm", r"signal:\s*(-?\d+)"), ("bitrate", r"tx bitrate:\s*(.+)")):
                    m = re.search(rx, res.out)
                    if m:
                        info[key] = int(m.group(1)) if key == "signal_dbm" else m.group(1).strip()
            return info
    if runner.have("nmcli"):
        res = runner.run(["nmcli", "-t", "-f", "IN-USE,SSID,SIGNAL", "device", "wifi", "list", "ifname", iface])
        if res.ok:
            info["connected"] = False
            for line in res.out.splitlines():
                f = split_nmcli(line)
                if f and f[0].strip() == "*":
                    info["connected"] = True
                    info["ssid"] = f[1] if len(f) > 1 else None
                    pct = _int_or_none(f[2]) if len(f) > 2 else None
                    if pct is not None:   # rough conversion percent -> dBm
                        info["signal_dbm"] = int(pct / 2 - 100)
    return info


def detect_virt(runner: Runner) -> str:
    res = runner.run(["systemd-detect-virt"])
    if res.out.strip() and res.out.strip() != "none":
        return res.out.strip()
    if P("/.dockerenv").exists():
        return "docker"
    cg = read_text(P("/proc/1/cgroup")) or ""
    if any(k in cg for k in ("docker", "lxc", "kubepods", "containerd")):
        return "container"
    return "none"


def is_container(virt: str) -> bool:
    return virt in ("docker", "lxc", "lxc-libvirt", "podman", "systemd-nspawn", "container", "wsl", "openvz", "rkt")


def ssh_session(addresses: List[Dict]) -> Dict[str, Any]:
    """Details of the SSH session NetRescue itself is running in (if any)."""
    conn = os.environ.get("SSH_CONNECTION", "")
    parts = conn.split()
    info: Dict[str, Any] = {"active": bool(conn), "client": None, "server_ip": None, "interface": None}
    if len(parts) >= 3:
        info["client"], info["server_ip"] = parts[0], parts[2]
        for a in addresses:
            if a["address"].split("/")[0] == parts[2]:
                info["interface"] = a["interface"]
                break
    return info


def local_ipv4_nets(addresses: List[Dict], iface: str) -> List[ipaddress.IPv4Network]:
    nets = []
    for a in addresses:
        if a["interface"] == iface and a["family"] == "ipv4":
            with contextlib.suppress(ValueError):
                nets.append(ipaddress.ip_interface(a["address"]).network)
    return nets


def is_link_local_v4(addr: str) -> bool:
    try:
        return ipaddress.ip_interface(addr).ip.is_link_local
    except ValueError:
        return False


def usable_ipv4(addresses: List[Dict], iface: Optional[str] = None) -> List[Dict]:
    return [a for a in addresses if a["family"] == "ipv4" and not a["address"].startswith("127.")
            and not is_link_local_v4(a["address"]) and (iface is None or a["interface"] == iface)]


# ============================================================================
# DIAGNOSTICS - individual checks
# ============================================================================

def F(fid: str, sev: int, title: str, detail: str = "", layer: str = "general",
      fixes: Optional[List[str]] = None, data: Optional[Dict[str, Any]] = None) -> Finding:
    return Finding(fid, sev, title, detail, layer, list(fixes or []), data or {})


KERNEL_PATTERNS = [
    ("nic_tx_hang", WARN, r"NETDEV WATCHDOG|transmit queue \d+ timed out|Detected Hardware Unit Hang", 1,
     "NIC transmit hang detected in kernel log",
     "The network driver stalled (driver/firmware bug or power-management issue). Reloading the driver usually clears it.",
     ["reload_driver"]),
    ("nic_firmware_missing", WARN,
     r"(?:Direct firmware load for|firmware: failed to load|failed to load firmware).{0,80}(?:iwlwifi|rtl|rtw|ath\d|brcm|mt7|bnx|e1000|igc|i40e|ice)",
     1, "Network firmware file is missing",
     "Install your distribution's linux-firmware package (non-free firmware on Debian) and reboot.", []),
    ("link_flapping", WARN, r"NIC Link is Down|Link is Down|link is not ready", 4,
     "Network link is flapping (repeatedly going up/down)",
     "Usually a bad cable, a failing switch/router port, or aggressive power saving (EEE/ASPM).", []),
    ("conntrack_full", CRIT, r"nf_conntrack: table full", 1,
     "Connection-tracking table is full - packets are being dropped",
     "Raise net.netfilter.nf_conntrack_max or find what is opening so many connections.", []),
    ("wifi_fw_crash", WARN,
     r"iwlwifi.*(?:Microcode SW error|Fatal error|Firmware error)|ath\d+k.*firmware crashed|brcmf_.*(?:timeout|error)",
     1, "Wi-Fi firmware crashed",
     "The Wi-Fi adapter firmware reset itself. Reloading the driver normally recovers it.", ["reload_driver"]),
]


# Neutral values used when an individual check crashes, so analysis can still run.
CHECK_DEFAULTS: Dict[str, Any] = {
    "interfaces": {},
    "services": {"services": {}, "stack": {"preferred": None, "reason": "", "active": [], "netplan": {},
                                            "services": {}, "systemd": False, "resolver": None, "managers": {}}},
    "kernel_params": {},
    "firewall": {"iptables_active": False, "nftables_active": False, "ufw_status": None, "firewalld_status": None,
                 "policies": {}, "output_blocks": [], "limited": False},
    "system": {"hostname": "?", "virt": "none", "container": False, "proxy": {}, "ntp_synchronized": None,
               "privileged": False, "kernel": "?", "python": "?"},
    "addresses": {"addresses": [], "source": "none"},
    "hardware": {"rfkill": [], "pci_without_driver": [], "kernel_events": {}},
    "dns_config": {"mode": "standard", "nameservers": [], "upstream": [], "search_domains": [], "resolv_conf": {},
                   "resolved_active": False, "nsswitch_hosts": None},
    "routing": {"routes": [], "default": None, "vpn_default": None},
    "gateway": {"present": False},
    "internet": {"wan_ping": False, "reachable": False, "icmp_ok": False, "tcp_ok": False, "icmp": [], "tcp": [],
                 "ping_available": False, "best_ms": None, "loss": None, "jitter": None,
                 "ipv6": {"configured": False, "works": None}},
    "dns_probe": {"servers": [], "public": [], "system_ok": False, "system_ms": None, "system_error": "check failed",
                  "public_ok": False, "tcp53_ok": None},
    "mtu": {"path_mtu": None, "interface_mtu": None, "target": None},
    "web": {"captive": None, "tls": None, "clock_skew": None, "public_ip": None, "skipped": "check failed"},
}


class NetworkDiagnostic:
    """Comprehensive layered network diagnostics."""

    def __init__(self, logger: logging.Logger, runner: Optional[Runner] = None,
                 cfg: Optional[Config] = None, svc: Optional[ServiceManager] = None):
        self.logger = logger
        self.runner = runner or Runner(logger)
        self.cfg = cfg or Config()
        self.svc = svc or ServiceManager(self.runner)
        self.data: Dict[str, Any] = {}
        self.findings: List[Finding] = []
        self.fast = False
        self.lookup_public_ip = self.cfg.public_ip_lookup

    # ---- orchestration ---------------------------------------------------------

    def _timed(self, name: str, fn: Callable[[], Tuple[Any, List[Finding]]]) -> CheckResult:
        start = time.time()
        try:
            data, findings = fn()
        except Exception as exc:    # a broken check must never kill the whole diagnosis
            self.logger.exception("check %s failed", name)
            data, findings = {"error": str(exc)}, [F(f"{name}_error", INFO, f"Check '{name}' could not complete",
                                                     f"{exc.__class__.__name__}: {exc}", "internal")]
        return CheckResult(name, data, findings, time.time() - start)

    def _run_wave(self, tasks: List[Tuple[str, str, Callable]], show: bool) -> None:
        if not tasks:
            return
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(tasks)) as pool:
            futures = [(name, desc, pool.submit(self._timed, name, fn)) for name, desc, fn in tasks]
            spinner = Spinner(f"{tasks[0][1]}..." if len(tasks) == 1 else f"Running {len(tasks)} checks in parallel...")
            if show:
                spinner.start()
            results = [(name, desc, fut.result()) for name, desc, fut in futures]
            if show:
                spinner.stop()
        for name, desc, res in results:
            data = res.data
            if isinstance(data, dict) and "error" in data and name in CHECK_DEFAULTS:
                data = {**copy.deepcopy(CHECK_DEFAULTS[name]), "error": data["error"]}
            self.data[name] = data
            self.findings.extend(res.findings)
            if show and not UI.quiet:
                worst = max([f.severity for f in res.findings] + [OK])
                icon = (f"{Colors.RED}{Symbols.CROSS}" if worst >= CRIT else
                        f"{Colors.YELLOW}{Symbols.WARN}" if worst >= WARN else f"{Colors.GREEN}{Symbols.CHECK}")
                print(f"{icon}{Colors.RESET} {desc} {Colors.DIM}({res.seconds:.1f}s){Colors.RESET}")

    def run_full_diagnostic(self, show_progress: bool = True, fast: bool = False) -> NetworkDiagnostics:
        self.data, self.findings, self.fast = {}, [], fast
        show = show_progress and not UI.quiet
        if show:
            UI.heading(f"{Symbols.SEARCH}  Running Comprehensive Network Diagnostics")
        self._run_wave([
            ("interfaces", "Scanning network interfaces", self._check_interfaces),
            ("services", "Checking network services", self._check_services),
            ("kernel_params", "Reading kernel parameters", self._check_kernel_params),
            ("firewall", "Inspecting firewall", self._check_firewall),
            ("system", "Checking system settings", self._check_system),
        ], show)
        self._run_wave([
            ("addresses", "Checking IP addresses", self._check_addresses),
            ("hardware", "Checking radios & drivers", self._check_hardware),
            ("dns_config", "Verifying DNS configuration", self._check_dns_config),
        ], show)
        self._run_wave([("routing", "Analyzing routing table", self._check_routing)], show)
        self._run_wave([
            ("gateway", "Testing default gateway", self._check_gateway),
            ("internet", "Testing internet reachability", self._check_internet),
        ], show)
        wave = [("dns_probe", "Testing DNS servers", self._check_dns_probe)]
        if not fast:
            wave.append(("mtu", "Probing path MTU", self._check_mtu))
        self._run_wave(wave, show)
        self._run_wave([("web", "Testing web access (captive portal / TLS / clock)", self._check_web)], show)
        self._analyze()
        return self._build_result()

    # ---- phase 1: local checks --------------------------------------------------

    def _check_interfaces(self) -> Tuple[Dict, List[Finding]]:
        ifaces = collect_interfaces()
        f: List[Finding] = []
        uplinks = [i for i in ifaces.values() if i["kind"] in ("ethernet", "wifi", "bond", "bridge", "vlan")]
        for i in uplinks:
            if i["kind"] == "wifi" and i["admin_up"]:
                i["wifi"] = wifi_link_info(self.runner, i["name"])
        if not uplinks:
            f.append(F("no_interfaces", CRIT, "No network interface found",
                       "Only loopback/virtual interfaces exist. The NIC driver may be missing or the adapter is "
                       "disabled in BIOS/hypervisor settings.", "hardware"))
            return ifaces, f
        active = [i for i in uplinks if i["state"] == "UP"]
        if not active:
            down = [i for i in uplinks if not i["admin_up"]]
            nocarrier = [i for i in uplinks if i["admin_up"]]
            parts, fixes = [], []
            for i in down:
                parts.append(f"{i['name']}: administratively down")
            for i in nocarrier:
                if i["kind"] == "wifi":
                    parts.append(f"{i['name']}: not connected to an access point")
                else:
                    parts.append(f"{i['name']}: no carrier (cable unplugged, switch/router port off, or NIC fault)")
            if down:
                fixes.append("bring_up_iface")
            if any(i["kind"] == "wifi" for i in nocarrier):
                fixes.append("reconnect_wifi")
            f.append(F("no_active_iface", CRIT, "No active network interface", "; ".join(parts), "link", fixes))
        else:
            for i in uplinks:
                if i["state"] != "UP" and i["admin_up"] is False and i["physical"]:
                    f.append(F(f"iface_down_{i['name']}", INFO, f"{i['name']} is administratively down",
                               "Not a problem if you do not use it.", "link", ["bring_up_iface"]))
        for i in active:
            st = i["stats"]
            rx, tx = st["rx_packets"], st["tx_packets"]
            err = st["rx_errors"] + st["tx_errors"]
            drop = st["rx_dropped"] + st["tx_dropped"]
            if rx + tx > 1000 and err / (rx + tx) > 0.005:
                f.append(F(f"iface_errors_{i['name']}", WARN, f"{i['name']} reports many errors",
                           f"{err} errors in {rx + tx} packets - typically a bad cable, duplex mismatch or driver issue.",
                           "link", []))
            elif rx + tx > 1000 and drop / (rx + tx) > 0.05:
                f.append(F(f"iface_drops_{i['name']}", INFO, f"{i['name']} is dropping packets",
                           f"{drop} dropped of {rx + tx} packets (congestion or queue overflow).", "link"))
            if i["kind"] == "ethernet":
                if i["speed"] and i["speed"] <= 10:
                    f.append(F(f"iface_slow_{i['name']}", WARN, f"{i['name']} negotiated only {i['speed']} Mb/s",
                               "Bad cable/connector or a faulty switch port.", "link"))
                elif i["speed"] and i["speed"] == 100:
                    f.append(F(f"iface_100_{i['name']}", INFO, f"{i['name']} negotiated 100 Mb/s",
                               "Gigabit hardware falling back to 100 Mb/s often means a damaged cable pair.", "link"))
                if (i["duplex"] or "").lower() == "half":
                    f.append(F(f"iface_half_{i['name']}", WARN, f"{i['name']} is in half-duplex mode",
                               "Duplex mismatch causes errors and very poor throughput.", "link"))
            if i["mtu"] and i["mtu"] < 1280:
                f.append(F(f"iface_mtu_{i['name']}", WARN, f"{i['name']} MTU is only {i['mtu']}",
                           "MTU below 1280 breaks IPv6 and hurts performance.", "link"))
            w = i.get("wifi") or {}
            if i["kind"] == "wifi" and w.get("connected") and w.get("signal_dbm") is not None \
                    and w["signal_dbm"] <= -80:
                f.append(F(f"wifi_weak_{i['name']}", WARN, f"Weak Wi-Fi signal on {i['name']} ({w['signal_dbm']} dBm)",
                           "Move closer to the access point or use 5 GHz/wired.", "link"))
        return ifaces, f

    def _check_services(self) -> Tuple[Dict, List[Finding]]:
        stack = detect_stack(self.svc)
        f: List[Finding] = []
        services = {}
        for name, st in stack["services"].items():
            if st["load"] not in ("not-found", "unknown") or st["active"] == "active":
                services[name] = st["active"]
        for name in MANAGER_SERVICES + ["systemd-resolved", "wpa_supplicant"]:
            st = stack["services"].get(name, {})
            if st.get("active") == "failed":
                fix = "fix_resolver_stack" if name == "systemd-resolved" else "restart_manager"
                f.append(F(f"service_failed_{name}", CRIT, f"{name} has failed",
                           f"Check: journalctl -u {name} -n 50", "services", [fix]))
        pref = stack["preferred"]
        if pref is not None and not stack["services"][pref]["active"] == "active" \
                and pref not in ("networking", "network"):
            f.append(F("manager_inactive", CRIT, f"{pref} is not running",
                       f"Your network configuration uses it ({stack['reason']}), but the service is stopped.",
                       "services", ["restart_manager"]))
        stack["managers"] = interface_managers(self.runner, self.svc)
        return {"services": services, "stack": stack}, f

    def _check_kernel_params(self) -> Tuple[Dict, List[Finding]]:
        params: Dict[str, Any] = {}
        f: List[Finding] = []
        for key in ("net.ipv4.ip_forward", "net.ipv4.conf.all.rp_filter", "net.ipv6.conf.all.disable_ipv6",
                    "net.ipv4.icmp_echo_ignore_all"):
            val = read_text(P("/proc/sys/" + key.replace(".", "/")))
            if val is not None:
                params[key] = val
        count = _int_or_none(read_text(P("/proc/sys/net/netfilter/nf_conntrack_count")))
        limit = _int_or_none(read_text(P("/proc/sys/net/netfilter/nf_conntrack_max")))
        if count is not None and limit:
            params["conntrack"] = {"count": count, "max": limit}
            if count / limit > 0.9:
                f.append(F("conntrack_nearly_full", WARN, "Connection-tracking table is almost full",
                           f"{count}/{limit} entries used. New connections will be dropped when it fills.", "kernel"))
        if params.get("net.ipv4.icmp_echo_ignore_all") == "1":
            f.append(F("icmp_ignored", INFO, "This host ignores ICMP echo (ping)",
                       "net.ipv4.icmp_echo_ignore_all=1: others cannot ping you; your own pings are unaffected.",
                       "kernel"))
        return params, f

    def _check_firewall(self) -> Tuple[Dict, List[Finding]]:
        """Reads the KERNEL's rules (iptables / nftables / ufw defaults) and records exactly what it found.
        Whether a rule really blocks traffic is confirmed later with a live test packet."""
        fw: Dict[str, Any] = {"iptables_active": False, "nftables_active": False, "ufw_status": None,
                              "firewalld_status": None, "policies": {}, "output_blocks": [], "limited": False,
                              "evidence": [], "output_accept_rules": 0}
        f: List[Finding] = []
        res = self.runner.run(["iptables", "-S"])
        if res.ok:
            rules = [ln for ln in res.out.splitlines() if ln.startswith("-A")]
            for ln in res.out.splitlines():
                m = re.match(r"-P (\w+) (\w+)", ln)
                if m:
                    fw["policies"][m.group(1)] = m.group(2)
            fw["iptables_rules"] = len(rules)
            fw["iptables_active"] = bool(rules) or any(p != "ACCEPT" for p in fw["policies"].values())
            if fw["policies"].get("OUTPUT") in ("DROP", "REJECT"):
                fw["evidence"].append(f"iptables: default policy of the OUTPUT chain is {fw['policies']['OUTPUT']} "
                                      "(see: sudo iptables -S)")
            fw["output_accept_rules"] += sum(1 for ln in rules if ln.startswith("-A OUTPUT") and "-j ACCEPT" in ln)
            for ln in rules:
                if ln.startswith("-A OUTPUT") and re.search(r"-j (DROP|REJECT)", ln) \
                        and re.search(r"--dports? (53|80|443|[\d,:]*(53|80|443)[\d,:]*)\b", ln):
                    fw["output_blocks"].append(ln)
        elif "ermission" in res.err or "root" in res.err.lower():
            fw["limited"] = True
        res = self.runner.run(["nft", "list", "ruleset"])
        if res.ok and res.out.strip():
            fw["nftables_active"] = "chain" in res.out
            table, chain, chains = None, None, {}
            for ln in res.out.splitlines():
                s_ = ln.strip()
                if s_.startswith("table "):
                    table = s_[6:].rstrip(" {").strip()
                elif s_.startswith("chain ") and s_.endswith("{"):
                    chain = s_[6:-1].strip()
                    chains[(table, chain)] = []
                elif chain and s_ == "}":
                    chain = None
                elif chain:
                    chains[(table, chain)].append(s_)
            for (tbl, ch), body in chains.items():
                header = " ".join(body)
                if re.search(r"hook output\b[^;]*;\s*policy drop", header):
                    fw["evidence"].append(f"nftables: chain '{ch}' in table '{tbl}' drops outgoing packets by default "
                                          "(see: sudo nft list ruleset)")
                    fw["output_accept_rules"] += sum(1 for ln in body if re.search(r"\baccept\b", ln))
        elif "ermission" in res.err:
            fw["limited"] = True
        res = self.runner.run(["ufw", "status", "verbose"])
        if res.ok:
            fw["ufw_status"] = res.out.strip().splitlines()[0] if res.out.strip() else ""
            m = re.search(r"Default:\s*(\w+) \(incoming\),\s*(\w+) \(outgoing\)", res.out)
            if m and m.group(2) in ("deny", "reject") and "inactive" not in (fw["ufw_status"] or ""):
                fw["evidence"].append(f"ufw: default for outgoing traffic is '{m.group(2)}' (see: sudo ufw status verbose)")
        res = self.runner.run(["firewall-cmd", "--state"])
        if res.ok:
            fw["firewalld_status"] = res.out.strip()
            if self.runner.run(["firewall-cmd", "--query-panic"]).ok:
                fw["panic"] = True
                f.append(F("firewalld_panic", CRIT, "firewalld PANIC mode is on - all traffic is dropped",
                           "Run: firewall-cmd --panic-off", "firewall"))
        if fw["evidence"]:
            allow = (f"{fw['output_accept_rules']} rule(s) do allow some outgoing traffic." if fw["output_accept_rules"]
                     else "No rule allows outgoing traffic.")
            f.append(F("fw_output_policy", WARN, "A firewall rule drops outgoing traffic by default",
                       "Found: " + "; ".join(fw["evidence"]) + ". " + allow, "firewall", ["reset_firewall"],
                       {"evidence": fw["evidence"]}))
        if fw["output_blocks"]:
            f.append(F("fw_output_rules", WARN, "Firewall rules block outbound DNS/web ports",
                       "Found: " + fw["output_blocks"][0][:100], "firewall", ["reset_firewall"]))
        if fw["limited"]:
            f.append(F("fw_limited", INFO, "Firewall inspection skipped (root required)", "", "firewall"))
        return fw, f

    def _check_system(self) -> Tuple[Dict, List[Finding]]:
        f: List[Finding] = []
        host = socket.gethostname()
        virt = detect_virt(self.runner)
        proxies = {k: os.environ[k] for k in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY",
                                              "all_proxy", "ALL_PROXY") if os.environ.get(k)}
        env_file = read_text(P("/etc/environment")) or ""
        for m in re.finditer(r"^(?:export\s+)?((?:http|https|all)_proxy)=['\"]?([^'\"\s]+)", env_file, re.I | re.M):
            proxies.setdefault(m.group(1), m.group(2))
        if proxies:
            f.append(F("proxy_configured", INFO, "A proxy is configured",
                       ", ".join(f"{k}={v}" for k, v in list(proxies.items())[:2]), "system"))
        hosts_txt = read_text(P("/etc/hosts")) or ""
        tokens = {t for ln in hosts_txt.splitlines() if not ln.strip().startswith("#") for t in ln.split()[1:]}
        if "localhost" not in tokens:
            f.append(F("hosts_no_localhost", WARN, "/etc/hosts has no 'localhost' entry",
                       "Many programs (and local resolvers) rely on it.", "system", ["fix_hosts"]))
        elif host not in tokens and host != "localhost":
            f.append(F("hosts_no_hostname", INFO, f"Hostname '{host}' is not in /etc/hosts",
                       "Usually harmless; can make 'sudo' slow when DNS is down.", "system", ["fix_hosts"]))
        ntp = None
        res = self.runner.run(["timedatectl", "show", "-p", "NTPSynchronized", "--value"])
        if res.ok:
            ntp = res.out.strip() == "yes"
        data = {"hostname": host, "virt": virt, "container": is_container(virt), "proxy": proxies,
                "ntp_synchronized": ntp, "privileged": check_root(), "kernel": platform.release(),
                "python": platform.python_version()}
        return data, f

    # ---- phase 1b ---------------------------------------------------------------

    def _check_addresses(self) -> Tuple[Dict, List[Finding]]:
        ifaces = self.data["interfaces"]
        addrs, source = get_addresses(self.runner, ifaces)
        f: List[Finding] = []
        if not any(a["address"].startswith("127.0.0.1") and a["interface"] == "lo" for a in addrs) \
                and source == "ip" and "lo" in ifaces:
            f.append(F("no_loopback_ip", CRIT, "Loopback address 127.0.0.1 is missing",
                       "Local services (and most resolvers) will break.", "ip", ["fix_loopback"]))
        for i in ifaces.values():
            if i["kind"] not in ("ethernet", "wifi", "bond", "bridge", "vlan") or i["state"] != "UP":
                continue
            mine = [a for a in addrs if a["interface"] == i["name"]]
            v4 = [a for a in mine if a["family"] == "ipv4"]
            v6g = [a for a in mine if a["family"] == "ipv6" and a["scope"] == "global"]
            if source != "ip" and not v4:
                continue
            real_v4 = [a for a in v4 if not is_link_local_v4(a["address"])]
            if not real_v4 and not v6g:
                if v4:
                    f.append(F(f"dhcp_failed_{i['name']}", CRIT, f"{i['name']} fell back to a link-local address",
                               f"{v4[0]['address']} (169.254.x.x) means DHCP did not answer - the router/DHCP server "
                               "is unreachable, or the lease request failed.", "ip",
                               ["renew_dhcp", "restart_manager"]))
                else:
                    f.append(F(f"no_ip_{i['name']}", CRIT, f"{i['name']} is up but has no IP address",
                               "No DHCP lease and no static address configured.", "ip",
                               ["renew_dhcp", "restart_manager"]))
            for a in mine:
                if a["dadfailed"]:
                    f.append(F(f"dup_ip_{i['name']}", CRIT, f"Duplicate IP address detected on {i['name']}",
                               f"{a['address']} is already used by another device on the network.", "ip",
                               ["renew_dhcp"]))
        nets: List[Tuple[str, ipaddress.IPv4Network]] = []
        for a in addrs:
            if a["family"] == "ipv4" and not a["address"].startswith("127.") and not is_link_local_v4(a["address"]):
                with contextlib.suppress(ValueError):
                    nets.append((a["interface"], ipaddress.ip_interface(a["address"]).network))
        seen = set()
        for n, (ia, na) in enumerate(nets):
            for ib, nb in nets[n + 1:]:
                if ia != ib and na.overlaps(nb) and (ia, ib) not in seen:
                    seen.add((ia, ib))
                    f.append(F(f"subnet_overlap_{ia}_{ib}", WARN, f"Subnets overlap: {ia} ({na}) and {ib} ({nb})",
                               "Overlapping networks (often Docker/VPN vs. LAN) cause traffic to take the wrong path.",
                               "ip"))
        return {"addresses": addrs, "source": source}, f

    def _check_hardware(self) -> Tuple[Dict, List[Finding]]:
        f: List[Finding] = []
        data: Dict[str, Any] = {"rfkill": [], "pci_without_driver": [], "kernel_events": {}}
        for d in sorted(glob_paths("/sys/class/rfkill/rfkill*")):
            entry = {"name": read_text(d / "name"), "type": read_text(d / "type"),
                     "soft": read_text(d / "soft") == "1", "hard": read_text(d / "hard") == "1"}
            data["rfkill"].append(entry)
            if entry["type"] == "wlan":
                if entry["hard"]:
                    f.append(F("rfkill_hard", CRIT, "Wi-Fi is switched off by a hardware switch",
                               "Use the physical wireless switch or the Fn+airplane-mode key; software cannot override it.",
                               "hardware"))
                elif entry["soft"]:
                    f.append(F("rfkill_soft", CRIT, "Wi-Fi radio is soft-blocked (airplane mode)",
                               "rfkill reports the radio as blocked by software.", "hardware", ["unblock_rfkill"]))
        stack = self.data["services"]["stack"]
        if "NetworkManager" in stack["active"] and self.runner.have("nmcli"):
            net = self.runner.run(["nmcli", "-t", "networking"]).out.strip()
            wifi = self.runner.run(["nmcli", "-t", "radio", "wifi"]).out.strip()
            data["nm"] = {"networking": net, "wifi": wifi}
            if net == "disabled":
                f.append(F("nm_networking_off", CRIT, "NetworkManager networking is disabled",
                           "All connections are switched off (nmcli networking off).", "hardware", ["enable_networking"]))
            elif wifi == "disabled" and any(i["kind"] == "wifi" for i in self.data["interfaces"].values()):
                f.append(F("nm_wifi_off", WARN, "Wi-Fi is disabled in NetworkManager",
                           "nmcli radio wifi is off.", "hardware", ["enable_networking"]))
        if self.runner.have("lspci"):
            res = self.runner.run(["lspci", "-k"])
            block: List[str] = []
            blocks: List[List[str]] = []
            for ln in res.out.splitlines():
                if ln and not ln[0].isspace():
                    if block:
                        blocks.append(block)
                    block = [ln]
                elif ln.strip():
                    block.append(ln)
            if block:
                blocks.append(block)
            for b in blocks:
                if re.search(r"Ethernet controller|Network controller", b[0]) \
                        and not any("Kernel driver in use" in ln for ln in b):
                    data["pci_without_driver"].append(b[0].strip())
            for dev in data["pci_without_driver"]:
                f.append(F("pci_no_driver", WARN, "A network adapter has no driver loaded", dev[:110], "hardware"))
        if not self.fast and not self.data["system"].get("container"):
            res = self.runner.run(["journalctl", "-k", "-b", "--no-pager", "-n", "800", "-o", "cat"])
            text = res.out if res.ok and res.out.strip() else self.runner.run(["dmesg"]).out
            for fid, sev, rx, minimum, title, detail, fixes in KERNEL_PATTERNS:
                hits = [ln for ln in text.splitlines() if re.search(rx, ln)]
                if len(hits) >= minimum:
                    data["kernel_events"][fid] = len(hits)
                    f.append(F(fid, sev, title, f"{detail} (seen {len(hits)}x, last: {hits[-1].strip()[:70]})",
                               "hardware", fixes))
        return data, f

    def _check_dns_config(self) -> Tuple[Dict, List[Finding]]:
        info = analyze_resolv_conf()
        f: List[Finding] = []
        resolved = self.svc.is_active("systemd-resolved")
        upstream: List[str] = []
        if resolved:
            txt = read_text(P("/run/systemd/resolve/resolv.conf")) or ""
            upstream = parse_resolv_conf(txt)["nameservers"]
            if not upstream and self.runner.have("resolvectl"):
                for line in self.runner.run(["resolvectl", "dns"]).out.splitlines():
                    upstream += re.findall(r"(?<![\w:.])((?:\d{1,3}\.){3}\d{1,3})(?![\w.])", line.split(":", 1)[-1])
        seen: List[str] = []
        for ns in upstream + info["nameservers"]:
            if ns not in seen:
                seen.append(ns)
        mode = "systemd-resolved" if resolved else (info["managed_by"] or "standard")
        cfg = {"mode": mode, "nameservers": seen, "upstream": list(dict.fromkeys(upstream)),
               "search_domains": info["search"], "resolv_conf": info, "resolved_active": resolved,
               "nsswitch_hosts": read_nsswitch_hosts()}
        fix = ["fix_resolver_stack", "set_dns"]
        if not info["exists"]:
            f.append(F("resolv_missing", CRIT, "/etc/resolv.conf does not exist", "", "dns", fix))
        elif info["dangling"]:
            f.append(F("resolv_dangling", CRIT, "/etc/resolv.conf is a broken symlink",
                       f"It points to {info['target']} which does not exist.", "dns", fix))
        elif not info["nameservers"]:
            f.append(F("no_nameservers", CRIT, "No DNS nameservers configured",
                       "/etc/resolv.conf has no 'nameserver' lines.", "dns", fix))
        if info["stub"] and not resolved:
            f.append(F("stub_without_resolved", CRIT, "resolv.conf points to systemd-resolved but it is not running",
                       "Nameserver 127.0.0.53 is the resolved stub; with the service stopped every lookup fails.",
                       "dns", ["fix_resolver_stack"]))
        if info["local_resolver"] and not info["stub"]:
            f.append(F("local_resolver", INFO, "A local DNS resolver is configured (127.x)",
                       "Fine for dnsmasq/unbound/Pi-hole - it must be running; the probe below verifies it.", "dns"))
        if len(info["nameservers"]) > 3:
            f.append(F("too_many_ns", INFO, "More than 3 nameservers in resolv.conf",
                       "glibc only uses the first three.", "dns"))
        hosts_line = cfg["nsswitch_hosts"]
        if hosts_line is not None and not re.search(r"\b(dns|resolve|mdns\w*)\b", hosts_line):
            f.append(F("nsswitch_no_dns", CRIT, "nsswitch.conf has no DNS source for hostnames",
                       f"'hosts: {hosts_line}' - programs will never query DNS.", "dns", ["fix_nsswitch"]))
        return cfg, f

    def _check_routing(self) -> Tuple[Dict, List[Finding]]:
        routes = get_routes(self.runner)
        ifaces = self.data["interfaces"]
        addrs = self.data["addresses"]["addresses"]
        f: List[Finding] = []
        defaults = default_routes(routes)
        v4_defaults = default_routes(routes, "ipv4")
        up_uplink = [i for i in ifaces.values() if i["kind"] in UPLINK_KINDS and i["state"] == "UP"]
        have_ip = bool(usable_ipv4(addrs)) or any(a["family"] == "ipv6" and a["scope"] == "global" for a in addrs)
        if not defaults and up_uplink and have_ip:
            f.append(F("no_default_route", WARN, "No default route configured",
                       "The host knows its own subnet but has no path to other networks.", "gateway",
                       ["renew_dhcp", "restart_manager"]))
        for r in defaults:
            dev = r.get("dev")
            if dev in ifaces and ifaces[dev]["state"] == "DOWN":
                f.append(F(f"dead_default_{dev}", WARN, f"Default route uses {dev}, which is down",
                           r["route"], "gateway", ["remove_dead_default_route"],
                           {"gateway": r.get("gateway"), "dev": dev, "metric": r.get("metric")}))
            gw = r.get("gateway")
            if gw and r["family"] == "ipv4" and not r.get("onlink") and dev:
                nets = local_ipv4_nets(addrs, dev)
                with contextlib.suppress(ValueError):
                    if nets and not any(ipaddress.ip_address(gw) in n for n in nets):
                        f.append(F(f"gw_outside_subnet_{dev}", CRIT, f"Gateway {gw} is outside the subnet of {dev}",
                                   f"{dev} has {', '.join(str(n) for n in nets)} - wrong netmask or gateway "
                                   "(check static configuration).", "gateway", ["renew_dhcp", "restart_manager"]))
        up_defaults = [r for r in v4_defaults if ifaces.get(r.get("dev"), {}).get("state") == "UP"]
        if len(up_defaults) > 1 and len({r.get("metric", 0) for r in up_defaults}) == 1:
            f.append(F("multiple_defaults", WARN, "Several default routes share the same metric",
                       "; ".join(r["route"] for r in up_defaults[:3]) + " - traffic may flip between uplinks.",
                       "gateway"))
        special = [r for r in routes if r.get("type") in ("blackhole", "unreachable", "prohibit")]
        if special:
            f.append(F("special_routes", WARN, f"{len(special)} blackhole/unreachable/prohibit route(s) present",
                       special[0]["route"], "gateway"))
        vpn_default = next((r["dev"] for r in defaults if ifaces.get(r.get("dev"), {}).get("kind") == "vpn"), None)
        return {"routes": routes, "default": defaults[0] if defaults else None, "vpn_default": vpn_default}, f

    # ---- phase 2: active probes -----------------------------------------------------

    def _primary_default(self) -> Optional[Dict]:
        routes = self.data["routing"]["routes"]
        ifaces = self.data["interfaces"]
        for fam in ("ipv4", "ipv6"):
            cands = [r for r in default_routes(routes, fam) if r.get("gateway") or r.get("dev")]
            up = [r for r in cands if ifaces.get(r.get("dev"), {}).get("state") == "UP"]
            if up or cands:
                return (up or cands)[0]
        return None

    def _neighbor(self, gw: str, dev: str) -> Tuple[Optional[str], Optional[str]]:
        res = self.runner.run(["ip", "neigh", "show", "to", gw, "dev", dev])
        tok = res.out.split()
        if not tok:
            return None, None
        mac = tok[tok.index("lladdr") + 1] if "lladdr" in tok else None
        return tok[-1].upper(), mac

    def _check_gateway(self) -> Tuple[Dict, List[Finding]]:
        route = self._primary_default()
        if not route or not route.get("gateway"):
            return {"present": False}, []
        gw, dev = route["gateway"], route.get("dev")
        ifaces = self.data["interfaces"]
        if dev in ifaces and ifaces[dev]["state"] != "UP":
            return {"present": True, "address": gw, "interface": dev, "reachable": None,
                    "skipped": "interface down"}, []
        f: List[Finding] = []
        ping = icmp_ping(self.runner, gw, count=5, timeout=1, interval=0.2, iface=dev)
        state, mac = self._neighbor(gw, dev) if dev else (None, None)
        l2_alive = bool(mac) and state in ("REACHABLE", "STALE", "DELAY", "PROBE", "PERMANENT")
        if ping.ok:
            reachable = True
        elif ping.available and (state is not None or ping.sent):
            reachable = True if l2_alive else False
        else:
            reachable = True if l2_alive else None
        data = {"present": True, "address": gw, "interface": dev, "neighbor": state, "mac": mac,
                "ping": ping.to_dict(), "reachable": reachable, "icmp_blocked": bool(l2_alive and not ping.ok)}
        if reachable is False:
            f.append(F("gateway_unreachable", CRIT, f"Default gateway {gw} is not responding",
                       f"ARP/neighbour state: {state or 'unknown'}. The router is off, on another VLAN/SSID, or the "
                       "link to it is broken.", "gateway", ["flush_neighbors", "renew_dhcp", "restart_manager"]))
        elif data["icmp_blocked"]:
            f.append(F("gateway_icmp_blocked", INFO, "Gateway does not answer ping (but is alive at layer 2)",
                       f"Neighbour {mac} is {state}.", "gateway"))
        if ping.ok and ping.loss >= 20:
            f.append(F("gateway_loss", WARN, f"Packet loss to the gateway: {ping.loss:.0f}%",
                       "A lossy first hop points to Wi-Fi interference/distance, a bad cable, or an overloaded router.",
                       "gateway"))
        if ping.ok and ping.rtt_avg and ping.rtt_avg > 100:
            f.append(F("gateway_slow", WARN, f"High latency to the gateway ({ping.rtt_avg:.0f} ms)",
                       "A LAN hop should answer in a few milliseconds - suspect Wi-Fi congestion or a busy router.",
                       "gateway"))
        return data, f

    def _name_based_reachability(self) -> Optional[Dict[str, Any]]:
        """Fallback when the fixed test IPs are unreachable: resolve ordinary sites and connect to them."""
        for name in self.cfg.dns_test_names[:2]:
            for ip in resolve_ips(name, 3.0)[:2]:
                r = tcp_probe(ip, 443, self.cfg.probe_timeout)
                if r.ok:
                    return {"name": name, "host": ip, "port": 443, "ms": r.ms}
        return None

    def _check_internet(self) -> Tuple[Dict, List[Finding]]:
        targets = self.cfg.ping_targets
        f: List[Finding] = []

        def probe(ip: str) -> Tuple[PingResult, Optional[Dict]]:
            ping = icmp_ping(self.runner, ip, count=3, timeout=2, interval=0.2)
            tcp = None
            for port in self.cfg.tcp_ports:
                r = tcp_probe(ip, port, self.cfg.probe_timeout)
                if r.ok:
                    tcp = {"host": ip, "port": port, "ms": r.ms}
                    break
            return ping, tcp

        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, len(targets))) as pool:
            results = list(pool.map(probe, targets))
        pings = [r[0] for r in results]
        tcps = [r[1] for r in results if r[1]]
        icmp_ok = any(p.ok for p in pings)
        tcp_ok = bool(tcps)
        reachable = icmp_ok or tcp_ok
        via_names = None
        if not reachable:
            via_names = self._name_based_reachability()
            if via_names:
                tcps.append({"host": via_names["host"], "port": 443, "ms": via_names["ms"]})
                tcp_ok = reachable = True
        # Does THIS computer's kernel refuse to send? (EPERM = a local firewall drop - the decisive test)
        local_drop = True if any(p.blocked_locally for p in pings) else (
            udp_send_blocked(targets[0]) if not reachable else False)
        ok_pings = [p for p in pings if p.ok]
        best = min(ok_pings, key=lambda p: p.rtt_avg or 9e9) if ok_pings else None
        data: Dict[str, Any] = {
            "wan_ping": reachable, "reachable": reachable, "icmp_ok": icmp_ok, "tcp_ok": tcp_ok,
            "icmp": [p.to_dict() for p in pings], "tcp": tcps, "ping_available": all(p.available for p in pings),
            "best_ms": best.rtt_avg if best else (min((t["ms"] for t in tcps if t.get("ms")), default=None)),
            "loss": best.loss if best else None, "jitter": best.jitter if best else None,
            "local_drop": local_drop, "via_names": via_names["name"] if via_names else None,
        }
        addrs = self.data["addresses"]["addresses"]
        has_v6 = any(a["family"] == "ipv6" and a["scope"] == "global" for a in addrs)
        v6_default = bool(default_routes(self.data["routing"]["routes"], "ipv6"))
        if has_v6 and v6_default and not self.fast:
            r6 = tcp_probe("2606:4700:4700::1111", 443, self.cfg.probe_timeout)
            data["ipv6"] = {"configured": True, "works": r6.ok, "ms": r6.ms, "detail": r6.detail}
            if reachable and not r6.ok:
                f.append(F("ipv6_broken", WARN, "IPv6 is configured but does not work",
                           "Apps that prefer IPv6 stall for seconds before falling back to IPv4. Fix the IPv6 route "
                           "on the router or prefer IPv4 locally.", "internet", ["prefer_ipv4"]))
        else:
            data["ipv6"] = {"configured": has_v6, "works": None}
        if not reachable:
            failed = ", ".join(targets)
            note = "" if data["ping_available"] else " (ping is not installed; TCP checks were used)"
            f.append(F("no_internet", CRIT, "No internet connectivity",
                       f"Neither ICMP nor TCP reached any of: {failed} - and ordinary websites could not be reached "
                       f"either.{note}", "internet"))
        else:
            if via_names:
                f.append(F("anchors_blocked", INFO, "The standard test addresses are unreachable, but websites work",
                           f"{', '.join(targets)} are probably blocked on your network, so this tool reached "
                           f"{via_names['name']} instead. Your internet works. To silence this, set ping_targets in "
                           "/etc/netrescue.conf to addresses that work for you.", "internet"))
            elif not icmp_ok and data["ping_available"]:
                f.append(F("icmp_filtered", INFO, "ICMP is filtered, but TCP works",
                           "Ping fails on this network while normal traffic works - not a fault.", "internet"))
            if best and best.loss >= 5:
                f.append(F("internet_loss", WARN, f"Packet loss to the internet: {best.loss:.0f}%",
                           "Check Wi-Fi quality, the router, or contact your ISP if wired.", "internet"))
            if data["best_ms"] and data["best_ms"] > 250:
                f.append(F("internet_slow", WARN, f"High internet latency ({data['best_ms']:.0f} ms)",
                           "Round trips to major anycast DNS hosts should take well under 100 ms.", "internet"))
            if best and best.jitter and best.jitter > 50:
                f.append(F("internet_jitter", INFO, f"High jitter ({best.jitter:.0f} ms)",
                           "Unstable latency hurts calls and gaming.", "internet"))
        return data, f

    def _check_dns_probe(self) -> Tuple[Dict, List[Finding]]:
        names = self.cfg.dns_test_names
        configured = self.data["dns_config"]["nameservers"]
        f: List[Finding] = []

        def test_server(server: str) -> Dict[str, Any]:
            last = DnsResult(False, False, None, [], None, "not tested")
            for name in names[:2]:
                last = dns_query(server, name, timeout=self.cfg.probe_timeout)
                if last.ok:
                    break
            return {"server": server, "ok": last.ok, "responded": last.responded, "ms": last.ms,
                    "error": last.error, "stub": server == "127.0.0.53"}

        public = [s for s in self.cfg.fallback_dns[:2] if s not in configured]
        jobs = list(dict.fromkeys(configured + public))
        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, len(jobs))) as pool:
            sys_future = pool.submit(lambda: next((r for r in (system_resolve(n) for n in names[:2]) if r[0]),
                                                  system_resolve(names[0], 1.0)))
            probed = list(pool.map(test_server, jobs))
            sys_ok, sys_ms, sys_err = sys_future.result()
        servers = [p for p in probed if p["server"] in configured]
        public_res = [p for p in probed if p["server"] not in configured]
        public_ok = any(p["ok"] for p in public_res) or any(p["ok"] and p["server"] in self.cfg.fallback_dns
                                                            for p in servers)
        data: Dict[str, Any] = {"servers": servers, "public": public_res, "system_ok": sys_ok,
                                "system_ms": sys_ms, "system_error": sys_err, "public_ok": public_ok,
                                "tcp53_ok": None}
        net_ok = self.data["internet"]["reachable"]
        dead = [s for s in servers if not s["responded"]]        # silence: no reply at all
        pub = [p for p in probed if p["server"] in self.cfg.fallback_dns]
        public_responded = any(p["responded"] for p in pub)
        if not sys_ok:
            if not net_ok:
                f.append(F("dns_inconclusive", WARN, "DNS lookups fail (internet is unreachable)",
                           "DNS cannot work without connectivity; fix the connection first.", "dns"))
            elif servers and len(dead) == len(servers) and public_ok:
                f.append(F("dns_servers_dead", CRIT, "Configured DNS servers do not respond (public DNS works)",
                           "Unreachable: " + ", ".join(s["server"] for s in dead[:3]) +
                           ". Switching to working resolvers will restore name resolution.", "dns",
                           ["fix_resolver_stack", "set_dns", "flush_dns_cache"]))
            elif servers and any(s["ok"] for s in servers):
                f.append(F("resolver_stack_broken", CRIT, "DNS servers answer but the OS resolver fails",
                           "The resolver chain (nsswitch / stub / cache) is broken or stale.", "dns",
                           ["fix_resolver_stack", "flush_dns_cache"]))
            elif servers and any(s["responded"] for s in servers):
                errs = ", ".join(sorted({s["error"] for s in servers if s["responded"] and s["error"]})) or "errors"
                if public_ok:
                    f.append(F("dns_servers_error", CRIT, "Configured DNS servers return errors for valid names",
                               f"They answer, but with {errs}. Typical of a broken/filtering resolver; public DNS "
                               "resolves the same names fine.", "dns", ["fix_resolver_stack", "set_dns"]))
                else:
                    f.append(F("dns_filtered", CRIT, "DNS answers are errors even from public resolvers",
                               f"Servers respond with {errs} for names that exist. The network may be filtering or "
                               "hijacking DNS, or you are behind a restricted/sandboxed network.", "dns"))
            elif public_ok:
                f.append(F("dns_servers_dead", CRIT, "No working DNS server is configured (public DNS works)",
                           "resolv.conf lists no usable server.", "dns", ["fix_resolver_stack", "set_dns"]))
            elif public_responded:
                f.append(F("dns_filtered", CRIT, "DNS answers are errors even from public resolvers",
                           "The network may be filtering or hijacking DNS.", "dns"))
            else:
                t = dns_query(self.cfg.fallback_dns[0], names[0], tcp=True, timeout=self.cfg.probe_timeout)
                data["tcp53_ok"] = t.ok
                if t.ok:
                    f.append(F("dns_udp_blocked", CRIT, "DNS over UDP is blocked, TCP works",
                               "A firewall or ISP drops UDP/53. Workaround: add 'options use-vc' to /etc/resolv.conf "
                               "(forces TCP), or use DNS-over-TLS.", "dns"))
                else:
                    f.append(F("dns_blocked", CRIT, "All DNS traffic is blocked (UDP and TCP port 53)",
                               "No DNS server answered at all. Check firewall rules and whether the network forces "
                               "a captive portal or proxy.", "dns"))
        else:
            if dead and servers:
                f.append(F("dns_some_dead", WARN, f"{len(dead)} configured DNS server(s) not responding",
                           ", ".join(s["server"] for s in dead[:3]) + " - lookups may be slow while the resolver "
                           "times out and retries.", "dns", ["set_dns"] if len(dead) == len(servers) else []))
            slow = [s for s in servers if s["ok"] and s["ms"] and s["ms"] > 300 and not s["stub"]]
            if slow:
                f.append(F("dns_slow", INFO, f"Slow DNS server ({slow[0]['server']}: {slow[0]['ms']:.0f} ms)",
                           "Run the DNS benchmark tool to find a faster resolver.", "dns"))
        return data, f

    def _check_web(self) -> Tuple[Dict, List[Finding]]:
        f: List[Finding] = []
        data: Dict[str, Any] = {"captive": None, "tls": None, "clock_skew": None, "public_ip": None}
        if not self.data["internet"]["reachable"]:
            data["skipped"] = "no internet"
            return data, f
        tls = tls_probe(self.cfg.tls_probe_ip, self.cfg.tls_probe_sni, timeout=self.cfg.probe_timeout + 1)
        data["tls"] = {"ok": tls.ok, "kind": tls.error_kind, "detail": tls.detail, "ms": tls.ms}
        skew = None
        dns_ok = self.data["dns_probe"]["system_ok"]
        if dns_ok:
            http = http_probe(self.cfg.captive_url, timeout=self.cfg.probe_timeout + 1)
            data["http"] = {"ok": http.ok, "status": http.status, "error": http.error, "ms": http.ms}
            skew = clock_skew_from_headers(http.headers)
            if http.ok:
                if http.status == 204 and not http.body:
                    data["captive"] = False
                else:
                    alt = http_probe(self.cfg.captive_url_alt, timeout=self.cfg.probe_timeout + 1)
                    if alt.ok and alt.status == 200 and alt.body.strip().lower().startswith("success"):
                        data["captive"] = False
                    else:
                        data["captive"] = True
                        loc = http.headers.get("location") or alt.headers.get("location") or ""
                        data["portal_url"] = loc
                        sev = CRIT if http.status in (301, 302, 303, 307, 511) else WARN
                        f.append(F("captive_portal", sev, "Captive portal / intercepted HTTP traffic detected",
                                   (f"Redirected to {loc[:80]}. " if loc else "") +
                                   "Open a browser and sign in to the network (hotel/airport/corporate Wi-Fi).", "web"))
            else:
                proxy = self.data["system"].get("proxy")
                f.append(F("http_blocked", WARN, "Plain HTTP (port 80) test failed although DNS works",
                           (f"A proxy is configured ({next(iter(proxy.values()))}). " if proxy else "") +
                           f"Error: {http.error[:70]}", "web"))
        else:
            data["skipped_http"] = "dns not working"
        if skew is None and tls.ok:
            skew = None
        data["clock_skew"] = None if skew is None else round(skew, 1)
        if not tls.ok and tls.error_kind == "clock":
            f.append(F("tls_clock", CRIT, "TLS certificate rejected - the system clock is wrong",
                       f"{tls.detail}. HTTPS fails everywhere while the date/time is off.", "web", ["sync_time"]))
        elif skew is not None and abs(skew) > self.cfg.clock_skew_warn:
            f.append(F("clock_skew", WARN, f"System clock is off by {human_duration(abs(skew))}",
                       "A skewed clock breaks HTTPS, Kerberos and package signatures.", "web", ["sync_time"]))
        if not tls.ok and tls.error_kind == "untrusted":
            f.append(F("tls_untrusted", WARN, "TLS certificate not trusted",
                       f"{tls.detail}. Either a proxy/captive device is intercepting HTTPS, or the CA bundle is "
                       "missing (install ca-certificates).", "web"))
        if self.lookup_public_ip and tls.ok and dns_ok:
            try:
                with urllib.request.urlopen(self.cfg.public_ip_url, timeout=3) as resp:
                    ip = resp.read(64).decode().strip()
                ipaddress.ip_address(ip)
                data["public_ip"] = ip
            except (OSError, ValueError, http.client.HTTPException):
                data["public_ip"] = "Unknown"
        return data, f

    def _check_mtu(self) -> Tuple[Dict, List[Finding]]:
        internet = self.data["internet"]
        f: List[Finding] = []
        gw_iface = (self.data["gateway"] or {}).get("interface")
        data: Dict[str, Any] = {"path_mtu": None, "interface_mtu": None, "target": None}
        if not (internet["icmp_ok"] and internet["reachable"]):
            data["skipped"] = "no ICMP connectivity"
            return data, f
        target = next(p["host"] for p in internet["icmp"] if p["received"] > 0)
        data["target"] = target
        path = probe_path_mtu(self.runner, target)
        data["path_mtu"] = path
        if gw_iface and gw_iface in self.data["interfaces"]:
            data["interface_mtu"] = self.data["interfaces"][gw_iface]["mtu"]
        if path and data["interface_mtu"] and path < data["interface_mtu"]:
            f.append(F("mtu_mismatch", WARN, f"Path MTU is {path} but {gw_iface} is set to {data['interface_mtu']}",
                       "Packets larger than the path MTU are silently dropped (PPPoE/VPN/tunnel in the path). "
                       "Symptoms: some sites hang, SSH stalls after login, large downloads freeze.", "internet",
                       ["fix_mtu"], {"interface": gw_iface, "path_mtu": path}))
        return data, f


def probe_path_mtu(runner: Runner, host: str, upper: int = 1500, lower: int = 576) -> Optional[int]:
    """Largest packet that crosses the path unfragmented (binary search with DF set)."""
    def works(payload: int) -> bool:
        return icmp_ping(runner, host, count=1, timeout=1, size=payload, df=True).ok

    if works(upper - 28):
        return upper
    lo, hi = lower - 28, upper - 28
    if not works(lo):
        return None
    while hi - lo > 1:
        mid = (lo + hi) // 2
        if works(mid):
            lo = mid
        else:
            hi = mid
    return lo + 28


# ============================================================================
# DIAGNOSTICS - cross-layer analysis, verdict and reporting
# ============================================================================

LAYER_WEIGHTS = {"link": 15, "ip": 15, "gateway": 15, "internet": 25, "dns": 20, "web": 10}


def _describe_iface(i: Dict) -> str:
    bits = [i["name"]]
    if i["kind"] == "wifi":
        w = i.get("wifi") or {}
        if w.get("ssid"):
            bits.append(f"'{w['ssid']}'")
        if w.get("signal_dbm") is not None:
            bits.append(f"{w['signal_dbm']} dBm")
    elif i.get("speed"):
        bits.append(f"{i['speed']} Mb/s")
    return " ".join(bits)


class DiagnosticAnalysisMixin:
    """Turns raw check data into layers, extra findings, a verdict and a score."""

    def _analyze(self) -> None:
        d = self.data
        ifaces, addrs = d["interfaces"], d["addresses"]["addresses"]
        gw, inet, dnsp, web = d["gateway"], d["internet"], d["dns_probe"], d["web"]
        stack, routing = d["services"]["stack"], d["routing"]
        inet_ok = inet["reachable"]
        by_id = {f.id: f for f in self.findings}

        # -- extra, cross-cutting findings -------------------------------------
        if "no_default_route" in by_id and inet_ok:
            by_id["no_default_route"].severity = INFO
            by_id["no_default_route"].detail += " (Internet still works, probably via another path.)"
        elif "no_default_route" in by_id:
            by_id["no_default_route"].severity = CRIT
        local_drop = inet.get("local_drop")
        fw_findings = [by_id[k] for k in ("fw_output_policy", "fw_output_rules") if k in by_id]
        for fwf in fw_findings:
            if inet_ok:
                fwf.severity = INFO
                fwf.detail += " Traffic is flowing, so this is not causing a problem."
                fwf.fixes = []
            elif local_drop:
                fwf.severity = CRIT
                fwf.detail += " CONFIRMED: the kernel refused to send a test packet (Operation not permitted)."
            else:
                fwf.severity = WARN
                fwf.detail += (" NOTE: a test packet was NOT blocked by this computer, so this rule is probably not "
                               "why the internet is down.")
                fwf.fixes = []
        if local_drop and not inet_ok and not fw_findings:
            self.findings.append(F("local_firewall_drop", CRIT, "Something on this computer is dropping outgoing traffic",
                                   "The kernel refused to send a test packet (Operation not permitted), but no "
                                   "firewall rule was visible - run with sudo to read the rules, or check a VPN "
                                   "kill-switch / security tool.", "firewall"))
        vpn = routing.get("vpn_default")
        if vpn and not inet_ok:
            self.findings.append(F("vpn_default_route", CRIT, f"All traffic is routed through VPN interface {vpn}",
                                   "If the tunnel is dead the whole internet appears down. Disconnect/restart the VPN "
                                   "(e.g. 'nmcli connection down <vpn>' or 'wg-quick down <if>').", "gateway"))
        if stack.get("preferred") is None and not d["system"].get("container"):
            self.findings.append(F("no_manager", WARN, "No network manager detected",
                                   "Neither NetworkManager, systemd-networkd nor ifupdown seems configured.",
                                   "services"))
        managers = stack.get("managers", {})
        contested = [n for n, m in managers.items()
                     if m.get("NetworkManager") not in (None, "unmanaged", "unavailable")
                     and m.get("systemd-networkd") not in (None, "unmanaged")
                     and ifaces.get(n, {}).get("kind") in UPLINK_KINDS]
        both_active = {"NetworkManager", "systemd-networkd"} <= set(stack["active"])
        if (contested or (both_active and not managers)) and not inet_ok:
            names = ", ".join(contested) if contested else "NetworkManager and systemd-networkd"
            self.findings.append(F("manager_conflict", WARN, "Two network managers are fighting over the same interface",
                                   f"Contested: {names}. They overwrite each other's IP/DNS settings.", "services",
                                   ["resolve_manager_conflict"]))
        for name, m in managers.items():
            i = ifaces.get(name)
            if not i or not i["physical"] or i["state"] == "UP" and usable_ipv4(addrs, name):
                continue
            if m.get("NetworkManager") == "unmanaged" and "systemd-networkd" not in m and not m.get("manager"):
                self.findings.append(F(f"unmanaged_{name}", WARN, f"{name} is 'unmanaged' by NetworkManager",
                                       "Nobody configures this interface (check [ifupdown] managed=false in "
                                       "NetworkManager.conf or a config in /etc/network/interfaces).", "services",
                                       ["manage_iface"], {"interface": name}))

        # -- layer ladder ----------------------------------------------------------
        up = [i for i in ifaces.values() if i["kind"] in UPLINK_KINDS and i["state"] == "UP"]
        ip_up = [a for a in usable_ipv4(addrs) if ifaces.get(a["interface"], {}).get("state") == "UP"]
        ip_up += [a for a in addrs if a["family"] == "ipv6" and a["scope"] == "global"
                  and ifaces.get(a["interface"], {}).get("state") == "UP"]
        link_ok, ip_ok = bool(up), bool(ip_up)
        layers: List[Layer] = []
        if link_ok or inet_ok:
            layers.append(Layer("link", "Link / carrier", "ok", ", ".join(_describe_iface(i) for i in up) or "up"))
        else:
            layers.append(Layer("link", "Link / carrier", "fail", "no active interface"))
        if ip_ok or inet_ok:
            first = ip_up[0]["address"] if ip_up else "address present"
            how = " (DHCP)" if ip_up and ip_up[0].get("dynamic") else ""
            layers.append(Layer("ip", "IP address", "ok", first + how))
        elif link_ok:
            ll = [a for a in addrs if a["family"] == "ipv4" and is_link_local_v4(a["address"])]
            layers.append(Layer("ip", "IP address", "fail", "link-local only (DHCP failed)" if ll else "no address"))
        else:
            layers.append(Layer("ip", "IP address", "skip", "needs link"))
        if inet_ok and not gw.get("reachable"):
            layers.append(Layer("gateway", "Default gateway", "ok", "not testable, but internet works"))
        elif gw.get("reachable"):
            p = gw.get("ping") or {}
            ms = f" - {p['rtt_avg']:.1f} ms" if p.get("rtt_avg") else " - layer 2 only"
            layers.append(Layer("gateway", "Default gateway", "ok", f"{gw['address']}{ms}"))
        elif gw.get("reachable") is False:
            layers.append(Layer("gateway", "Default gateway", "fail", f"{gw['address']} not answering"))
        elif gw.get("present"):
            layers.append(Layer("gateway", "Default gateway", "warn", gw.get("skipped") or "could not verify"))
        elif ip_ok:
            layers.append(Layer("gateway", "Default gateway", "fail", "no default route"))
        else:
            layers.append(Layer("gateway", "Default gateway", "skip", "needs IP"))
        if inet_ok:
            how = "ICMP+TCP" if inet["icmp_ok"] and inet["tcp_ok"] else "TCP only (ICMP filtered)" if inet["tcp_ok"] else "ICMP only"
            ms = f", {inet['best_ms']:.0f} ms" if inet.get("best_ms") else ""
            layers.append(Layer("internet", "Internet (by IP)", "warn" if (inet.get("loss") or 0) >= 5 else "ok",
                                f"{how}{ms}"))
        elif layers[-1].status in ("ok", "warn") or gw.get("reachable"):
            layers.append(Layer("internet", "Internet (by IP)", "fail", "1.1.1.1 / 8.8.8.8 / 9.9.9.9 unreachable"))
        else:
            layers.append(Layer("internet", "Internet (by IP)", "skip", "needs gateway"))
        if dnsp["system_ok"]:
            ms = f" - {dnsp['system_ms']:.0f} ms" if dnsp.get("system_ms") else ""
            layers.append(Layer("dns", "DNS resolution", "ok", "OS resolver works" + ms))
        elif inet_ok:
            layers.append(Layer("dns", "DNS resolution", "fail", "name lookups fail"))
        else:
            layers.append(Layer("dns", "DNS resolution", "fail", "name lookups fail (no internet)"))
        if web.get("skipped") or web.get("skipped_http"):
            layers.append(Layer("web", "Web / HTTPS", "skip", "needs internet and DNS"))
        elif (web.get("tls") or {}).get("ok") and web.get("captive") is not True:
            layers.append(Layer("web", "Web / HTTPS", "ok", "TLS handshake and HTTP check passed"))
        elif web.get("captive"):
            layers.append(Layer("web", "Web / HTTPS", "fail", "captive portal"))
        else:
            layers.append(Layer("web", "Web / HTTPS", "fail", (web.get("tls") or {}).get("detail", "TLS failed")[:60]))

        # -- verdict ---------------------------------------------------------------
        first_bad = next((l for l in layers if l.status == "fail"), None)
        verdict = self._make_verdict(first_bad, gw, inet_ok)
        if verdict.code == "upstream":
            self.findings.append(F("upstream_problem", INFO, "The problem is probably outside this computer",
                                   "Your router answers but nothing beyond it does. Local repairs are unlikely to help.",
                                   "internet"))
        self.layers, self.verdict = layers, verdict
        score, broken = 0.0, False
        for l in layers:
            w = LAYER_WEIGHTS[l.id]
            if l.status == "fail":
                broken = True
            if broken:
                continue
            score += w * (0.5 if l.status == "warn" else 1.0)
        self.score = int(round(score))
        self.findings.sort(key=lambda f: -f.severity)

    def _make_verdict(self, bad: Optional[Layer], gw: Dict, inet_ok: bool) -> Verdict:
        worst = max([f.severity for f in self.findings] + [OK])
        if bad is None:
            if worst >= WARN:
                return Verdict("healthy", "Network works, but some things deserve attention",
                               "Connectivity tests all passed; see the warnings below.", True,
                               ["Review the warnings below - they may explain slowness or intermittent drops."])
            return Verdict("healthy", "Network is healthy", "Every layer from link to HTTPS passed.", False, [])
        code = bad.id
        if code == "link":
            hw = any(f.layer == "hardware" and f.severity >= WARN for f in self.findings)
            return Verdict("link", "No usable network link",
                           "The interface has no carrier / is not associated, so nothing can be sent.", hw or True,
                           ["Check the cable and the switch/router port (or the Wi-Fi switch / airplane mode).",
                            "Run --repair to bring interfaces up and unblock radios.",
                            "If the NIC is missing entirely, check BIOS/hypervisor settings and drivers."])
        if code == "ip":
            return Verdict("ip", "The interface is up but did not get an IP address",
                           "DHCP failed (or no static address is configured). Without an address nothing routes.", True,
                           ["Run --repair to renew the DHCP lease.",
                            "Make sure the router's DHCP server is on and not out of addresses."])
        if code == "gateway":
            return Verdict("gateway", "Cannot reach the router/default gateway",
                           "You have an address but the first hop is not answering (or there is no default route).",
                           True, ["Check the router is on and that you are on the right network/SSID/VLAN.",
                                  "Run --repair to flush stale neighbour entries and renew the lease.",
                                  "For static setups verify address, netmask and gateway."])
        if code == "internet":
            local = [f for f in self.findings if f.severity >= CRIT and f.id in (
                "fw_output_policy", "fw_output_rules", "local_firewall_drop", "vpn_default_route", "firewalld_panic")]
            if local:
                return Verdict("local", "Local configuration is blocking internet access",
                               "The router is reachable but traffic cannot leave: " + "; ".join(f.title for f in local[:2]),
                               True, [f.detail or f.title for f in local[:3]])
            return Verdict("upstream", "Router is reachable, but the internet is not",
                           "Everything on this machine looks fine up to the router; the failure is upstream "
                           "(modem, ISP line or outage).", False,
                           ["Power-cycle the modem and router (wait 30 s between off and on).",
                            "Test another device: if it has no internet either, it is not this computer.",
                            "Check your ISP's status page or call them; NetRescue will not 'repair' an upstream fault."])
        if code == "dns":
            fixable = any(f.layer == "dns" and f.fixes and f.severity >= WARN for f in self.findings)
            if fixable:
                return Verdict("dns", "Internet works, but names do not resolve",
                               "IP connectivity is fine; DNS resolution is failing.", True,
                               ["Run --repair: it validates working DNS servers before applying them.",
                                "Try the DNS benchmark tool to pick a fast, reachable resolver."])
            return Verdict("dns", "Internet works, but names do not resolve",
                           "IP connectivity is fine; DNS is being blocked or filtered by the network.", False,
                           ["No automatic fix applies: this network blocks or filters DNS.",
                            "Try another network/VPN, DNS-over-TLS/HTTPS, or ask the network administrator."])
        if code == "web":
            tls = self.data["web"].get("tls") or {}
            if self.data["web"].get("captive"):
                return Verdict("web", "A captive portal is blocking web access",
                               "The network intercepts HTTP until you authenticate.", False,
                               ["Open http://neverssl.com in a browser and complete the sign-in page."])
            if tls.get("kind") == "clock":
                return Verdict("web", "HTTPS fails because the system clock is wrong", tls.get("detail", ""), True,
                               ["Run --repair to resynchronise the clock (timedatectl set-ntp true)."])
            return Verdict("web", "Basic connectivity works, but HTTPS/HTTP checks failed",
                           tls.get("detail", ""), False,
                           ["Check proxy settings, HTTPS interception, or ca-certificates."])
        return Verdict("unknown", "Unable to determine the cause", "", True, [])

    def _build_result(self) -> NetworkDiagnostics:
        d = self.data
        inet = dict(d["internet"])
        inet.update({"dns_resolv": d["dns_probe"]["system_ok"], "public_ip": d["web"].get("public_ip"),
                     "captive_portal": d["web"].get("captive"), "tls": d["web"].get("tls"),
                     "clock_skew": d["web"].get("clock_skew"), "path_mtu": (d.get("mtu") or {}).get("path_mtu")})
        dns_cfg = dict(d["dns_config"])
        dns_cfg["probe"] = d["dns_probe"]
        system = dict(d["system"])
        system.update({"distro": distro_pretty(), "distro_family": detect_distro(),
                       "hardware": d["hardware"], "mtu": d.get("mtu"),
                       "ssh": ssh_session(d["addresses"]["addresses"])})
        return NetworkDiagnostics(
            interfaces=d["interfaces"], ip_addresses=d["addresses"]["addresses"],
            routes=d["routing"]["routes"], dns_config=dns_cfg, firewall_status=d["firewall"],
            kernel_params=d["kernel_params"], services=d["services"]["services"], internet_status=inet,
            issues=[f.title for f in self.findings if f.severity >= CRIT],
            warnings=[f.title for f in self.findings if f.severity == WARN],
            timestamp=now_iso(), findings=list(self.findings), layers=self.layers, verdict=self.verdict,
            health_score=self.score, system=system, stack=d["services"]["stack"], gateway=d["gateway"])


# Mix the analysis methods into the diagnostic class
for _name, _fn in list(vars(DiagnosticAnalysisMixin).items()):
    if callable(_fn) and not _name.startswith("__"):
        setattr(NetworkDiagnostic, _name, _fn)


def wrap_text(text: str, width: int) -> List[str]:
    return textwrap.wrap(text, width=max(20, width), break_long_words=True) or [""]


SEV_STYLE = {
    CRIT: (lambda: Colors.RED, lambda: Symbols.CROSS, "CRITICAL"),
    WARN: (lambda: Colors.YELLOW, lambda: Symbols.WARN, "WARNING"),
    INFO: (lambda: Colors.CYAN, lambda: Symbols.INFO, "INFO"),
    OK: (lambda: Colors.GREEN, lambda: Symbols.CHECK, "OK"),
}
LAYER_ICON = {"ok": lambda: f"{Colors.GREEN}{Symbols.CHECK}", "warn": lambda: f"{Colors.YELLOW}{Symbols.WARN}",
              "fail": lambda: f"{Colors.RED}{Symbols.CROSS}", "skip": lambda: f"{Colors.DIM}{Symbols.NEUTRAL}"}


def print_report(diag: NetworkDiagnostics, verbose: bool = False) -> None:
    w = UI.width()
    inner = w - 4
    print(f"\n{Colors.CYAN}{'=' * w}{Colors.RESET}")
    print(f"{Colors.BOLD}{Colors.WHITE}  NETWORK DIAGNOSTIC REPORT{Colors.RESET}   {Colors.DIM}{diag.timestamp}{Colors.RESET}")
    print(f"{Colors.CYAN}{'=' * w}{Colors.RESET}")
    v = diag.verdict
    sev_color = Colors.GREEN if v.code == "healthy" and diag.worst() < WARN else Colors.YELLOW if v.code == "healthy" else Colors.RED
    print(f"\n  Health  {UI.score_bar(diag.health_score)} {Colors.BOLD}{diag.health_score}/100{Colors.RESET}")
    print(f"  Verdict {sev_color}{Colors.BOLD}{v.summary}{Colors.RESET}")

    ladder = []
    for l in diag.layers:
        ladder.append(f"{LAYER_ICON[l.status]()}{Colors.RESET} {Colors.WHITE}{l.name:<18}{Colors.RESET} "
                      f"{Colors.DIM}{l.detail}{Colors.RESET}")
    UI.print_box("Connectivity Ladder", ladder, Colors.CYAN)

    s = diag.system
    info = [f"{Colors.CYAN}Host:{Colors.RESET} {s.get('hostname')}   {Colors.CYAN}Distro:{Colors.RESET} {s.get('distro')}",
            f"{Colors.CYAN}Kernel:{Colors.RESET} {s.get('kernel')}   {Colors.CYAN}Virt:{Colors.RESET} {s.get('virt')}",
            f"{Colors.CYAN}Network manager:{Colors.RESET} {diag.stack.get('preferred') or 'none detected'}"
            f" {Colors.DIM}({diag.stack.get('reason') or '-'}){Colors.RESET}"]
    if not s.get("privileged"):
        info.append(f"{Colors.YELLOW}Running without root: firewall/log checks are limited{Colors.RESET}")
    UI.print_box("System", info, Colors.BLUE)

    iface_lines = []
    for name, i in diag.interfaces.items():
        if i["kind"] == "loopback" and not verbose:
            continue
        if i["kind"] in ("virtual", "container") and i["state"] != "UP" and not verbose:
            continue
        ok = i["state"] == "UP"
        icon = f"{Colors.GREEN}{Symbols.CHECK}" if ok else f"{Colors.RED}{Symbols.CROSS}"
        type_icon = Symbols.WIFI if i["kind"] == "wifi" else Symbols.NETWORK
        extra = [i["kind"]]
        if i.get("speed"):
            extra.append(f"{i['speed']}Mb/s")
        if i.get("driver"):
            extra.append(i["driver"])
        if not ok:
            extra.append(i["state_detail"])
        w_ = i.get("wifi") or {}
        if w_.get("ssid"):
            extra.append(f"'{w_['ssid']}' {w_.get('signal_dbm', '?')}dBm")
        iface_lines.append(f"{icon}{Colors.RESET} {type_icon} {Colors.WHITE}{name}{Colors.RESET} "
                           f"{Colors.DIM}{' · '.join(extra)}{Colors.RESET}")
    UI.print_box("Network Interfaces", iface_lines or ["(none)"], Colors.BLUE)

    addr_lines = []
    shown = [a for a in diag.ip_addresses if a["interface"] != "lo" or verbose]
    for a in shown[:10]:
        icon = "🌐" if a["family"] == "ipv4" else "🌍"
        tag = f" {Colors.DIM}dhcp{Colors.RESET}" if a.get("dynamic") else ""
        addr_lines.append(f"{icon} {Colors.CYAN}{a['interface']}{Colors.RESET}: {Colors.WHITE}{a['address']}{Colors.RESET}{tag}")
    if len(shown) > 10:
        addr_lines.append(f"{Colors.DIM}... and {len(shown) - 10} more{Colors.RESET}")
    UI.print_box("IP Addresses", addr_lines or ["(none)"], Colors.MAGENTA)

    g = diag.gateway
    route_lines = []
    if g.get("present"):
        state = (f"{Colors.GREEN}reachable{Colors.RESET}" if g.get("reachable") else
                 f"{Colors.RED}NOT reachable{Colors.RESET}" if g.get("reachable") is False else "unknown")
        route_lines.append(f"Gateway {Colors.WHITE}{g['address']}{Colors.RESET} via {g['interface']}: {state}")
        p = g.get("ping") or {}
        if p.get("rtt_avg"):
            route_lines.append(f"  latency {p['rtt_avg']:.1f} ms, loss {p['loss']:.0f}%")
    else:
        route_lines.append(f"{Colors.YELLOW}No default route{Colors.RESET}")
    for r in [r for r in diag.routes if not r.get("default")][:4 if not verbose else 12]:
        route_lines.append(f"{Colors.DIM}{r['route'][:UI.width() - 8]}{Colors.RESET}")
    UI.print_box("Routing", route_lines, Colors.BLUE)

    dns_lines = []
    probe = diag.dns_config.get("probe", {})
    for sv in probe.get("servers", []):
        ok = sv["ok"]
        ms = f" {sv['ms']:.0f}ms" if sv.get("ms") else ""
        note = " (systemd-resolved stub)" if sv.get("stub") else ""
        dns_lines.append(f"{Colors.GREEN + Symbols.CHECK if ok else Colors.RED + Symbols.CROSS}{Colors.RESET} "
                         f"{Colors.WHITE}{sv['server']}{Colors.RESET}{ms}{Colors.DIM}{note}{Colors.RESET}"
                         + ("" if ok else f" {Colors.RED}{sv['error']}{Colors.RESET}"))
    if not probe.get("servers"):
        dns_lines.append(f"{Colors.RED}{Symbols.CROSS}{Colors.RESET} {Colors.RED}No nameservers configured{Colors.RESET}")
    dns_lines.append(f"{Colors.DIM}mode: {diag.dns_config.get('mode')}  OS resolver: "
                     f"{'OK' if probe.get('system_ok') else 'FAIL'}{Colors.RESET}")
    UI.print_box("DNS", dns_lines, Colors.GREEN)

    it = diag.internet_status
    conn = []
    ok = lambda b: f"{Colors.GREEN}OK{Colors.RESET}" if b else f"{Colors.RED}FAIL{Colors.RESET}"
    conn.append(f"Reachability (IP):  {ok(it.get('reachable'))}"
                + (f"  {Colors.DIM}{it['best_ms']:.0f} ms{Colors.RESET}" if it.get("best_ms") else ""))
    conn.append(f"DNS resolution:     {ok(it.get('dns_resolv'))}")
    if it.get("captive_portal") is not None:
        conn.append(f"Captive portal:     {Colors.RED + 'YES' if it['captive_portal'] else Colors.GREEN + 'no'}{Colors.RESET}")
    if it.get("tls"):
        conn.append(f"HTTPS/TLS:          {ok(it['tls']['ok'])}")
    if it.get("path_mtu"):
        conn.append(f"Path MTU:           {it['path_mtu']}")
    v6 = it.get("ipv6") or {}
    if v6.get("configured"):
        conn.append(f"IPv6:               {ok(v6.get('works'))}")
    conn.append(f"Public IP:          {Colors.YELLOW}{it.get('public_ip') or 'N/A'}{Colors.RESET}")
    UI.print_box("Internet", conn, Colors.GREEN)

    svc_lines = []
    for name, status in diag.services.items():
        color, icon = ((Colors.GREEN, Symbols.CHECK) if status == "active" else
                       (Colors.RED, Symbols.CROSS) if status == "failed" else (Colors.DIM, Symbols.NEUTRAL))
        svc_lines.append(f"{color}{icon}{Colors.RESET} {Colors.WHITE}{name}{Colors.RESET}: {color}{status}{Colors.RESET}")
    UI.print_box("Network Services", svc_lines or ["(none found)"], Colors.CYAN)

    if verbose:
        fw = diag.firewall_status
        UI.print_box("Firewall", [f"iptables: {fw.get('iptables_active')}  nftables: {fw.get('nftables_active')}",
                                  f"ufw: {fw.get('ufw_status')}  firewalld: {fw.get('firewalld_status')}",
                                  f"policies: {fw.get('policies')}"], Colors.MAGENTA)

    findings = [f for f in diag.findings if f.severity >= INFO]
    if findings:
        lines: List[str] = []
        for f in findings:
            color, icon, label = SEV_STYLE[f.severity]
            lines.append(f"{color()}{icon()}{Colors.RESET} {color()}{Colors.BOLD}{f.title}{Colors.RESET}")
            if f.detail:
                lines += [f"   {Colors.DIM}{ln}{Colors.RESET}" for ln in wrap_text(f.detail, inner - 4)]
            auto = [x for x in f.fixes if x in FIXES and FIXES[x].tier == "standard"]
            manual = [x for x in f.fixes if x not in auto]
            if auto:
                lines.append(f"   {Colors.CYAN}{Symbols.ARROW} auto-fix: {', '.join(auto)}{Colors.RESET}")
            if manual:
                lines.append(f"   {Colors.CYAN}{Symbols.ARROW} optional, never automatic: {', '.join(manual)}{Colors.RESET}")
        UI.print_box("Findings", lines, Colors.RED if diag.worst() >= CRIT else Colors.YELLOW)
    else:
        UI.print_box("Findings", [f"{Colors.GREEN}{Symbols.SUCCESS} No issues detected!{Colors.RESET}"], Colors.GREEN)

    if v.next_steps:
        lines = []
        for n, step in enumerate(v.next_steps, 1):
            wrapped = wrap_text(step, inner - 5)
            lines.append(f"{Colors.YELLOW}{n}.{Colors.RESET} {wrapped[0]}")
            lines += [f"   {ln}" for ln in wrapped[1:]]
        UI.print_box("What to do next", lines, Colors.YELLOW)
    print(f"\n{Colors.CYAN}{'=' * w}{Colors.RESET}\n")


# ---- machine-readable and shareable formats ------------------------------------

def render_json(diag: NetworkDiagnostics) -> str:
    return json.dumps(diag.to_dict(), indent=2, default=str)


def render_markdown(diag: NetworkDiagnostics) -> str:
    v = diag.verdict
    out = ["# NetRescue report", "", f"- **Time:** {diag.timestamp}", f"- **Host:** {diag.system.get('hostname')} "
           f"({diag.system.get('distro')}, kernel {diag.system.get('kernel')})",
           f"- **Health score:** {diag.health_score}/100", f"- **Verdict:** {v.summary}", ""]
    if v.explanation:
        out += [f"> {v.explanation}", ""]
    out += ["## Connectivity ladder", "", "| Layer | Status | Detail |", "|---|---|---|"]
    mark = {"ok": "OK", "warn": "WARN", "fail": "FAIL", "skip": "-"}
    out += [f"| {l.name} | {mark[l.status]} | {l.detail} |" for l in diag.layers]
    out += ["", "## Findings", ""]
    if not diag.findings:
        out.append("No issues detected.")
    for f in diag.findings:
        out.append(f"- **[{SEV_NAMES[f.severity].upper()}] {f.title}**" + (f" - {f.detail}" if f.detail else "")
                   + (f" _(fix: {', '.join(f.fixes)})_" if f.fixes else ""))
    out += ["", "## Interfaces", "", "| Name | Kind | State | MTU | Driver |", "|---|---|---|---|---|"]
    out += [f"| {i['name']} | {i['kind']} | {i['state']} ({i['state_detail']}) | {i['mtu']} | {i['driver'] or '-'} |"
            for i in diag.interfaces.values()]
    out += ["", "## Addresses", ""] + [f"- `{a['interface']}` {a['address']}" for a in diag.ip_addresses
                                       if a["interface"] != "lo"]
    probe = diag.dns_config.get("probe", {})
    out += ["", "## DNS", ""] + [f"- {s['server']}: {'OK' if s['ok'] else 'FAIL'}"
                                 + (f" ({s['ms']:.0f} ms)" if s.get("ms") else "") for s in probe.get("servers", [])]
    if v.next_steps:
        out += ["", "## Next steps", ""] + [f"{n}. {s}" for n, s in enumerate(v.next_steps, 1)]
    return "\n".join(out) + "\n"


def render_html(diag: NetworkDiagnostics) -> str:
    e = html_lib.escape
    v = diag.verdict
    cls = {CRIT: "crit", WARN: "warn", INFO: "info", OK: "ok"}
    layer_rows = "".join(f"<tr class='{l.status}'><td>{e(l.name)}</td><td>{l.status.upper()}</td><td>{e(l.detail)}</td></tr>"
                         for l in diag.layers)
    finds = "".join(f"<li class='{cls[f.severity]}'><b>{e(f.title)}</b><br><span>{e(f.detail)}</span>"
                    + (f"<br><code>fix: {e(', '.join(f.fixes))}</code>" if f.fixes else "") + "</li>"
                    for f in diag.findings) or "<li class='ok'>No issues detected.</li>"
    ifaces = "".join(f"<tr><td>{e(i['name'])}</td><td>{e(i['kind'])}</td><td>{e(i['state'])}</td><td>{i['mtu']}</td>"
                     f"<td>{e(i['driver'] or '-')}</td></tr>" for i in diag.interfaces.values())
    steps = "".join(f"<li>{e(s)}</li>" for s in v.next_steps)
    return f"""<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>NetRescue report - {e(str(diag.system.get('hostname')))}</title>
<style>
:root{{--bg:#fff;--fg:#1c2128;--mut:#667085;--card:#f6f8fa;--ok:#1a7f37;--warn:#9a6700;--crit:#cf222e;--info:#0969da}}
@media(prefers-color-scheme:dark){{:root{{--bg:#0d1117;--fg:#e6edf3;--mut:#8b949e;--card:#161b22;--ok:#3fb950;--warn:#d29922;--crit:#f85149;--info:#58a6ff}}}}
body{{font:15px/1.5 system-ui,sans-serif;background:var(--bg);color:var(--fg);max-width:900px;margin:2rem auto;padding:0 1rem}}
h1{{margin-bottom:.2rem}} .meta{{color:var(--mut)}} .card{{background:var(--card);border-radius:10px;padding:1rem 1.2rem;margin:1rem 0}}
.score{{font-size:2.4rem;font-weight:700}} table{{border-collapse:collapse;width:100%}} td,th{{padding:.35rem .6rem;border-bottom:1px solid rgba(128,128,128,.25);text-align:left}}
tr.ok td:nth-child(2){{color:var(--ok)}} tr.warn td:nth-child(2){{color:var(--warn)}} tr.fail td:nth-child(2){{color:var(--crit)}}
li{{margin:.5rem 0}} li.crit{{border-left:4px solid var(--crit);padding-left:.6rem}} li.warn{{border-left:4px solid var(--warn);padding-left:.6rem}}
li.info{{border-left:4px solid var(--info);padding-left:.6rem}} li.ok{{border-left:4px solid var(--ok);padding-left:.6rem}} li span{{color:var(--mut)}}
</style><body>
<h1>NetRescue report</h1><div class="meta">{e(diag.timestamp)} &middot; {e(str(diag.system.get('hostname')))} &middot; {e(str(diag.system.get('distro')))}</div>
<div class="card"><div class="score">{diag.health_score}/100</div><div><b>{e(v.summary)}</b></div><div class="meta">{e(v.explanation)}</div></div>
<div class="card"><h2>Connectivity ladder</h2><table><tr><th>Layer</th><th>Status</th><th>Detail</th></tr>{layer_rows}</table></div>
<div class="card"><h2>Findings</h2><ul>{finds}</ul></div>
{('<div class="card"><h2>Next steps</h2><ol>' + steps + '</ol></div>') if steps else ''}
<div class="card"><h2>Interfaces</h2><table><tr><th>Name</th><th>Kind</th><th>State</th><th>MTU</th><th>Driver</th></tr>{ifaces}</table></div>
<p class="meta">Generated by NetRescue v{VERSION}</p></body></html>"""


MAC_RE = re.compile(r"\b([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}\b")


def redact_text(text: str, diag: NetworkDiagnostics) -> str:
    """Mask data you may not want to share: public IP, MAC addresses, hostname, SSIDs."""
    secrets: List[Tuple[str, str]] = []
    pub = diag.internet_status.get("public_ip")
    if pub and pub != "Unknown":
        secrets.append((pub, "[public-ip]"))
    host = diag.system.get("hostname")
    if host and host not in ("localhost",):
        secrets.append((host, "[hostname]"))
    for i in diag.interfaces.values():
        ssid = (i.get("wifi") or {}).get("ssid")
        if ssid:
            secrets.append((ssid, "[ssid]"))
    for old, new in sorted(secrets, key=lambda x: -len(x[0])):
        text = text.replace(old, new)
    return MAC_RE.sub("xx:xx:xx:xx:xx:xx", text)


def render_report(diag: NetworkDiagnostics, fmt: str, redact: bool = False) -> str:
    text = {"json": render_json, "md": render_markdown, "html": render_html}[fmt](diag)
    return redact_text(text, diag) if redact else text


def format_from_filename(path: str, default: str = "json") -> str:
    ext = Path(path).suffix.lower()
    return {".json": "json", ".md": "md", ".markdown": "md", ".html": "html", ".htm": "html"}.get(ext, default)


# ============================================================================
# BACKUP, RESTORE AND WATCHDOG
# ============================================================================

def unP(path: Path) -> str:
    """Inverse of P(): map a path under FS_ROOT back to the system path."""
    if FS_ROOT in ("", "/"):
        return str(path)
    return "/" + str(Path(path).relative_to(FS_ROOT))


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class BackupManager:
    """Checksummed, symlink-aware configuration backups with a real restore."""

    def __init__(self, logger: logging.Logger, runner: Optional[Runner] = None,
                 svc: Optional[ServiceManager] = None, backup_root: Optional[Path] = None,
                 keep: int = 20):
        self.logger = logger
        self.runner = runner or Runner(logger)
        self.svc = svc or ServiceManager(self.runner)
        self.backup_root = Path(backup_root) if backup_root else BACKUP_DIR
        self.keep = keep
        self.current_backup: Optional[Path] = None

    # ---- create ------------------------------------------------------------------

    def create_backup(self, label: str = "", quiet: bool = False) -> Path:
        timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        name = f"backup_{timestamp}" + (f"_{label}" if label else "")
        backup_dir = self.backup_root / name
        n = 1
        while backup_dir.exists():
            n += 1
            backup_dir = self.backup_root / f"{name}-{n}"
        self.backup_root.mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(OSError):
            os.chmod(self.backup_root, 0o700)
        free = shutil.disk_usage(self.backup_root).free
        if free < 20 * 1024 * 1024:
            raise OSError(f"Not enough free space for a backup ({free // 1024} KiB free)")
        backup_dir.mkdir(parents=True)
        os.chmod(backup_dir, 0o700)
        spinner = Spinner(f"Creating backup: {backup_dir.name}")
        if not quiet:
            spinner.start()
        try:
            files: List[Dict[str, Any]] = []
            seen = set()
            for pattern in CONFIG_FILES:
                for fp in glob_paths(pattern):
                    sys_path = unP(fp)
                    if sys_path in seen:
                        continue
                    seen.add(sys_path)
                    if fp.is_symlink():
                        files.append({"path": sys_path, "type": "symlink", "target": os.readlink(fp)})
                    elif fp.is_file():
                        try:
                            if fp.stat().st_size > 5 * 1024 * 1024:
                                continue
                            dest = backup_dir / "configs" / sys_path.lstrip("/")
                            dest.parent.mkdir(parents=True, exist_ok=True)
                            shutil.copy2(fp, dest)
                            st = fp.stat()
                            files.append({"path": sys_path, "type": "file", "sha256": sha256_file(dest),
                                          "mode": st.st_mode & 0o7777, "uid": st.st_uid, "gid": st.st_gid,
                                          "stored": str(dest.relative_to(backup_dir))})
                        except (PermissionError, OSError) as exc:
                            self.logger.warning("backup skipped %s: %s", sys_path, exc)
            snapshots = {}
            for fname, cmd in (("routes.txt", ["ip", "route", "show"]), ("addresses.txt", ["ip", "addr", "show"]),
                               ("iptables.rules", ["iptables-save"]), ("ip6tables.rules", ["ip6tables-save"]),
                               ("nftables.rules", ["nft", "list", "ruleset"])):
                res = self.runner.run(cmd)
                if res.ok and res.out.strip():
                    (backup_dir / fname).write_text(res.out)
                    snapshots[fname] = True
            sysctl = {}
            for key in SYSCTL_KEYS:
                val = read_text(P("/proc/sys/" + key.replace(".", "/")))
                if val is not None:
                    sysctl[key] = val
            services = {}
            for svc_name in MANAGER_SERVICES + ["systemd-resolved", "wpa_supplicant"]:
                info = self.svc.info(svc_name, fresh=True)
                if info["load"] not in ("not-found", "unknown"):
                    services[svc_name] = {"active": info["active"], "enabled": info["enabled"]}
            stack = detect_stack(self.svc)
            manifest = {
                "version": 3, "tool_version": VERSION, "timestamp": timestamp, "created": now_iso(),
                "hostname": socket.gethostname(), "distro": detect_distro(), "files": files,
                "snapshots": snapshots, "sysctl": sysctl, "services": services,
                "preferred_manager": stack["preferred"],
            }
            (backup_dir / "manifest.json").write_text(json.dumps(manifest, indent=2))
            (backup_dir / "metadata.json").write_text(json.dumps(
                {"timestamp": timestamp, "hostname": manifest["hostname"], "distro": manifest["distro"],
                 "files": len(files)}, indent=2))
            script = backup_dir / "restore.sh"
            script.write_text(self._generate_restore_script(backup_dir, manifest))
            script.chmod(0o700)
            self.current_backup = backup_dir
            self.prune()
            if not quiet:
                spinner.stop(f"Backup created: {Colors.GREEN}{backup_dir}{Colors.RESET} "
                             f"{Colors.DIM}({len(files)} files){Colors.RESET}", True)
            return backup_dir
        except Exception as exc:
            if not quiet:
                spinner.stop(f"Backup failed: {exc}", False)
            raise

    def _generate_restore_script(self, backup_dir: Path, manifest: Dict[str, Any]) -> str:
        q = shlex.quote
        lines = ["#!/bin/sh", "# Auto-generated by NetRescue - standalone restore (needs no Python).",
                 f"# Backup: {backup_dir}   Created: {manifest['created']}", "B=" + q(str(backup_dir)),
                 'echo "NetRescue: restoring network configuration from $B"']
        for e in manifest["files"]:
            dest = q(e["path"])
            lines.append(f'mkdir -p "$(dirname {dest})"')
            if e["type"] == "symlink":
                lines.append(f"rm -f {dest}; ln -s {q(e['target'])} {dest}")
            else:
                lines.append(f'cp -p "$B/{e["stored"]}" {dest}')
        for fname, cmd in (("iptables.rules", "iptables-restore"), ("ip6tables.rules", "ip6tables-restore")):
            if manifest["snapshots"].get(fname):
                lines.append(f'[ -x "$(command -v {cmd})" ] && {cmd} < "$B/{fname}"')
        if manifest["snapshots"].get("nftables.rules"):
            lines.append('command -v nft >/dev/null 2>&1 && nft -f "$B/nftables.rules"')
        restart = [n for n, s in manifest["services"].items() if s["active"] == "active" and n in MANAGER_SERVICES]
        if manifest.get("preferred_manager") and manifest["preferred_manager"] not in restart:
            restart.append(manifest["preferred_manager"])
        for name in restart:
            lines.append(f"systemctl restart {q(name)} 2>/dev/null || service {q(name)} restart 2>/dev/null "
                         f"|| rc-service {q(name)} restart 2>/dev/null || true")
        lines.append('echo "NetRescue: restore finished."')
        return "\n".join(lines) + "\n"

    # ---- query -------------------------------------------------------------------

    def list_backups(self) -> List[Path]:
        if not self.backup_root.exists():
            return []
        return sorted((p for p in self.backup_root.glob("backup_*") if p.is_dir()), reverse=True)

    def read_manifest(self, backup: Path) -> Optional[Dict[str, Any]]:
        try:
            return json.loads((backup / "manifest.json").read_text())
        except (OSError, ValueError):
            return None

    def resolve(self, ident: Optional[str]) -> Optional[Path]:
        backups = self.list_backups()
        if not backups:
            return None
        if ident in (None, "", "latest"):
            return backups[0]
        if ident.isdigit() and 1 <= int(ident) <= len(backups):
            return backups[int(ident) - 1]
        for b in backups:
            if b.name == ident or str(b) == ident:
                return b
        return None

    def verify(self, backup: Path) -> Tuple[bool, List[str]]:
        manifest = self.read_manifest(backup)
        if manifest is None:
            legacy = (backup / "configs").is_dir()
            return legacy, [] if legacy else ["manifest.json missing or unreadable"]
        problems = []
        for e in manifest["files"]:
            if e["type"] != "file":
                continue
            stored = backup / e["stored"]
            if not stored.is_file():
                problems.append(f"missing: {e['stored']}")
            elif sha256_file(stored) != e["sha256"]:
                problems.append(f"checksum mismatch: {e['stored']}")
        return not problems, problems

    # ---- restore -----------------------------------------------------------------

    def _restore_file(self, sys_path: str, src: Optional[Path], symlink_target: Optional[str],
                      meta: Dict[str, Any], dry_run: bool) -> None:
        dest = P(sys_path)
        if dry_run:
            UI.print_status(f"{Colors.YELLOW}[DRY-RUN]{Colors.RESET} would restore {sys_path}", "warning")
            return
        dest.parent.mkdir(parents=True, exist_ok=True)
        if symlink_target is not None:
            if dest.is_symlink() or dest.exists():
                dest.unlink()
            os.symlink(symlink_target, dest)
            return
        assert src is not None
        if dest.is_symlink():
            dest.unlink()
        tmp = dest.with_name(f".{dest.name}.nr-restore")
        shutil.copy2(src, tmp)
        if meta.get("mode") is not None:
            os.chmod(tmp, meta["mode"])
        with contextlib.suppress(OSError, PermissionError):
            if meta.get("uid") is not None:
                os.chown(tmp, meta["uid"], meta["gid"])
        os.replace(tmp, dest)

    def restore(self, backup: Path, dry_run: bool = False, force: bool = False,
                pre_backup: bool = True) -> bool:
        ok, problems = self.verify(backup)
        if not ok and not force:
            UI.print_status("Backup failed its integrity check: " + "; ".join(problems[:3]), "error")
            UI.print_status("Use --force to restore anyway.", "info")
            return False
        manifest = self.read_manifest(backup)
        if pre_backup and not dry_run:
            self.create_backup(label="pre-restore", quiet=True)
            UI.print_status("Saved the current state first (so this restore can itself be undone)", "info")
        count = 0
        if manifest:
            for e in manifest["files"]:
                try:
                    if e["type"] == "symlink":
                        self._restore_file(e["path"], None, e["target"], e, dry_run)
                    else:
                        self._restore_file(e["path"], backup / e["stored"], None, e, dry_run)
                    count += 1
                except OSError as exc:
                    UI.print_status(f"Could not restore {e['path']}: {exc}", "error")
        else:   # legacy v2.x backup: mirror tree under configs/
            root = backup / "configs"
            for fp in sorted(root.rglob("*")):
                if fp.is_file():
                    self._restore_file("/" + str(fp.relative_to(root)), fp, None, {}, dry_run)
                    count += 1
        UI.print_status(f"{'Would restore' if dry_run else 'Restored'} {count} configuration file(s)", "success")
        if manifest:
            for fname, cmd in (("iptables.rules", ["iptables-restore"]), ("ip6tables.rules", ["ip6tables-restore"])):
                if manifest["snapshots"].get(fname) and self.runner.have(cmd[0]):
                    self.runner.run(cmd, mutate=True, input_text=(backup / fname).read_text())
            if manifest["snapshots"].get("nftables.rules") and self.runner.have("nft"):
                self.runner.run(["nft", "-f", "-"], mutate=True, input_text=(backup / "nftables.rules").read_text())
            for key, val in manifest.get("sysctl", {}).items():
                self.runner.run(["sysctl", "-w", f"{key}={val}"], mutate=True)
            for name, st in manifest.get("services", {}).items():
                if name not in MANAGER_SERVICES + ["systemd-resolved"]:
                    continue
                if st["active"] == "active" and not self.svc.is_active(name, fresh=True):
                    self.svc.start(name)
                if st["enabled"].startswith("enabled") and not self.svc.is_enabled(name):
                    self.svc.enable(name)
            if self.svc.systemd and not dry_run:
                self.runner.run(["systemctl", "daemon-reload"], mutate=True)
            for name in [n for n, s in manifest.get("services", {}).items()
                         if s["active"] == "active" and n in MANAGER_SERVICES]:
                self.svc.restart(name)
        return True

    def prune(self, keep: Optional[int] = None) -> int:
        keep = self.keep if keep is None else keep
        backups = self.list_backups()
        removed = 0
        for old in backups[keep:]:
            shutil.rmtree(old, ignore_errors=True)
            removed += 1
        return removed


WATCHDOG_CODE = r'''
import os, sys, time, socket, subprocess
timeout, cancel, restore, log = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
targets = sys.argv[5:]
def say(m):
    try:
        with open(log, "a") as fh: fh.write(time.strftime("%F %T ") + m + "\n")
    except OSError: pass
end = time.time() + timeout
while time.time() < end:
    if os.path.exists(cancel):
        say("watchdog cancelled - change confirmed"); sys.exit(0)
    time.sleep(1)
if os.path.exists(cancel):
    sys.exit(0)
def alive():
    for t in targets:
        for port in (443, 53, 80):
            try:
                socket.create_connection((t, port), 2).close(); return True
            except ConnectionRefusedError:
                return True
            except OSError:
                pass
    return False
if alive():
    say("network is reachable - nothing to restore"); sys.exit(0)
say("NETWORK UNREACHABLE after change - restoring backup via " + restore)
rc = subprocess.call(["/bin/sh", restore], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
say("restore finished rc=%s" % rc)
'''


class Watchdog:
    """Dead-man's switch: a detached process that restores the backup unless cancelled.

    It survives the loss of your SSH session (start_new_session), so a bad change
    cannot lock you out permanently - similar to `netplan try` or Junos commit-confirm."""

    def __init__(self, backup_dir: Path, timeout: int, targets: List[str], logger: logging.Logger):
        self.backup_dir = Path(backup_dir)
        self.timeout = timeout
        self.targets = targets
        self.logger = logger
        self.proc: Optional[subprocess.Popen] = None
        self.cancel_file = self.backup_dir / ".watchdog_cancel"
        self.log_file = self.backup_dir / "watchdog.log"

    def arm(self) -> bool:
        restore = self.backup_dir / "restore.sh"
        if not restore.exists():
            return False
        with contextlib.suppress(OSError):
            self.cancel_file.unlink()
        try:
            self.proc = subprocess.Popen(
                [sys.executable, "-c", WATCHDOG_CODE, str(self.timeout), str(self.cancel_file), str(restore),
                 str(self.log_file)] + self.targets,
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                start_new_session=True)
            self.logger.info("watchdog armed pid=%s timeout=%ss", self.proc.pid, self.timeout)
            return True
        except OSError as exc:
            self.logger.warning("could not arm watchdog: %s", exc)
            return False

    def disarm(self) -> None:
        with contextlib.suppress(OSError):
            self.cancel_file.write_text("cancel")
        if self.proc is not None:
            with contextlib.suppress(Exception):
                self.proc.terminate()
                self.proc.wait(timeout=3)
            self.proc = None
        self.logger.info("watchdog disarmed")

    @property
    def armed(self) -> bool:
        return self.proc is not None and self.proc.poll() is None


# ============================================================================
# REPAIR ENGINE
# ============================================================================

LEVEL_KEYS = ["link", "ip", "gateway", "internet", "dns"]
LEVEL_NAMES = ["nothing works", "link up", "has IP", "router reachable", "internet reachable", "fully working"]


class Health(NamedTuple):
    level: int                 # 0..5, see LEVEL_NAMES
    detail: Dict[str, bool]

    @property
    def name(self) -> str:
        return LEVEL_NAMES[self.level]


@dataclass(frozen=True)
class FixSpec:
    id: str
    title: str
    tier: str            # standard | deep | optional
    risk: str            # low | medium | high
    order: int
    description: str = ""


FIXES: Dict[str, FixSpec] = {s.id: s for s in [
    FixSpec("unblock_rfkill", "Unblock the Wi-Fi radio (rfkill)", "standard", "low", 10,
            "Clears the software 'airplane mode' block."),
    FixSpec("enable_networking", "Re-enable networking/Wi-Fi in NetworkManager", "standard", "low", 12),
    FixSpec("fix_loopback", "Restore the loopback interface (127.0.0.1)", "standard", "low", 14),
    FixSpec("bring_up_iface", "Bring administratively-down interfaces up", "standard", "low", 20),
    FixSpec("manage_iface", "Let NetworkManager manage 'unmanaged' interfaces", "standard", "low", 28),
    FixSpec("reconnect_wifi", "Reconnect Wi-Fi", "standard", "low", 30),
    FixSpec("resolve_manager_conflict", "Resolve network-manager conflict (keep one)", "standard", "medium", 35,
            "Stops and disables the manager that you do NOT use."),
    FixSpec("restart_manager", "Restart the network manager", "standard", "medium", 40),
    FixSpec("reset_manager_state", "Reset the network manager and re-apply all interfaces", "deep", "high", 42),
    FixSpec("reload_driver", "Reload the network driver module", "deep", "high", 44,
            "Unloads and reloads the kernel module of the affected adapter."),
    FixSpec("renew_dhcp", "Renew the DHCP lease", "standard", "low", 45),
    FixSpec("flush_neighbors", "Flush stale ARP/neighbour entries", "standard", "low", 50),
    FixSpec("remove_dead_default_route", "Remove default route via a dead interface", "standard", "medium", 55),
    FixSpec("fix_mtu", "Lower the interface MTU to the path MTU", "standard", "medium", 60),
    FixSpec("fix_nsswitch", "Add 'dns' to the hosts line of nsswitch.conf", "standard", "low", 62),
    FixSpec("fix_resolver_stack", "Repair the DNS resolver stack", "standard", "medium", 65),
    FixSpec("set_dns", "Switch to DNS servers that actually answer", "standard", "medium", 70,
            "Candidates are tested first; only responding servers are applied."),
    FixSpec("flush_dns_cache", "Flush DNS caches", "standard", "low", 75),
    FixSpec("sync_time", "Synchronise the system clock", "standard", "low", 80),
    FixSpec("fix_hosts", "Repair /etc/hosts (localhost + hostname)", "optional", "low", 85),
    FixSpec("prefer_ipv4", "Disable IPv6 on the default interface (workaround)", "optional", "medium", 90,
            "Runtime-only; undone at reboot."),
    FixSpec("reset_firewall", "Reset the firewall to allow-all (INSECURE)", "optional", "high", 95,
            "Flushes iptables/nftables rules. A snapshot is kept so it can be undone."),
]}

UPSTREAM_SAFE = {"renew_dhcp", "flush_neighbors", "flush_dns_cache"}
PLAIN_FIX = {
    "unblock_rfkill": "Turn Wi-Fi back on (airplane mode was blocking it)",
    "enable_networking": "Switch networking back on",
    "fix_loopback": "Repair the computer's internal network",
    "bring_up_iface": "Turn on the network adapter",
    "manage_iface": "Let the system manage your network adapter",
    "reconnect_wifi": "Reconnect to your Wi-Fi",
    "resolve_manager_conflict": "Stop two network programs from fighting each other",
    "restart_manager": "Restart the network service",
    "reset_manager_state": "Fully reset the network service",
    "reload_driver": "Restart the network adapter's driver",
    "renew_dhcp": "Ask your router for a fresh address",
    "flush_neighbors": "Clear out outdated network information",
    "remove_dead_default_route": "Remove a broken network route",
    "fix_mtu": "Adjust the data packet size to suit your connection",
    "fix_nsswitch": "Repair the website-name lookup settings",
    "fix_resolver_stack": "Repair the website-name (DNS) service",
    "set_dns": "Switch to website-name servers that actually respond",
    "flush_dns_cache": "Clear the website-name memory",
    "sync_time": "Correct the computer's clock",
    "fix_hosts": "Repair the computer's address book file",
    "prefer_ipv4": "Switch off the newer IPv6 network type (workaround)",
    "reset_firewall": "Turn off the firewall (less secure!)",
}
PLAIN_STATUS = {"ok": "done", "skipped": "not needed", "failed": "didn't work",
                "rolled_back": "undone - it made things worse", "dry-run": "test run, nothing changed",
                "rolled-back": "undone"}
RISK_COLOR = {"low": lambda: Colors.GREEN, "medium": lambda: Colors.YELLOW, "high": lambda: Colors.RED}


@dataclass
class FixResult:
    status: str                      # ok | skipped | failed | rolled_back | dry-run
    message: str = ""


@dataclass
class PlanItem:
    fix: FixSpec
    commands: List[str] = field(default_factory=list)
    reasons: List[str] = field(default_factory=list)


@dataclass
class StepReport:
    fix_id: str
    title: str
    status: str
    message: str
    level_before: int
    level_after: int
    seconds: float


@dataclass
class RepairReport:
    steps: List[StepReport] = field(default_factory=list)
    level_before: int = 0
    level_after: int = 0
    backup: Optional[str] = None
    watchdog: bool = False
    restored_backup: bool = False

    @property
    def success(self) -> bool:
        return self.level_after >= 5 or (self.level_after >= self.level_before and
                                         not any(s.status == "failed" for s in self.steps))


@dataclass
class RepairOptions:
    yes: bool = False
    force: bool = False
    no_watchdog: bool = False
    no_backup: bool = False
    watchdog_timeout: int = 90
    interface: Optional[str] = None
    dns: List[str] = field(default_factory=list)
    reset_firewall: bool = False
    explicit_fixes: List[str] = field(default_factory=list)


class NetworkRepair:
    """Plan -> preview -> apply -> verify -> (auto)rollback."""

    def __init__(self, logger: logging.Logger, runner: Optional[Runner] = None, cfg: Optional[Config] = None,
                 svc: Optional[ServiceManager] = None, dry_run: bool = False,
                 backups: Optional[BackupManager] = None, opts: Optional[RepairOptions] = None):
        self.logger = logger
        self.runner = runner or Runner(logger, dry_run)
        self.runner.dry_run = dry_run or self.runner.dry_run
        self.cfg = cfg or Config()
        self.svc = svc or ServiceManager(self.runner)
        self.backups = backups or BackupManager(logger, self.runner, self.svc, keep=self.cfg.backup_keep)
        self.opts = opts or RepairOptions()
        self.dry_run = self.runner.dry_run
        self.distro = detect_distro()
        self.diag: Optional[NetworkDiagnostics] = None
        self._undo: List[Tuple[str, Callable[[], None]]] = []
        self._previewing = False
        self.executed: List[str] = []
        self.watchdog: Optional[Watchdog] = None
        self.current_backup: Optional[Path] = None
        self.plain_labels = False        # True in the simple menu: friendly wording, no technical detail

    # ---- small utilities ---------------------------------------------------------

    @property
    def simulated(self) -> bool:
        return self._previewing or self.runner.dry_run

    def sh(self, cmd: List[str], timeout: float = 30, input_text: Optional[str] = None) -> Res:
        return self.runner.run(cmd, mutate=True, timeout=timeout, input_text=input_text)

    def rd(self, cmd: List[str], timeout: float = 30) -> Res:
        return self.runner.run(cmd, mutate=False, timeout=timeout)

    def pause(self, seconds: float) -> None:
        if not self.simulated:
            time.sleep(seconds)

    def wait_for(self, predicate: Callable[[], bool], timeout: float, interval: float = 1.0) -> bool:
        if self.simulated:
            return True
        end = time.time() + timeout
        while True:
            try:
                if predicate():
                    return True
            except Exception:
                pass
            if time.time() >= end:
                return False
            time.sleep(interval)

    def add_undo(self, description: str, fn: Callable[[], None]) -> None:
        if not self.simulated:
            self._undo.append((description, fn))

    def run_undo(self) -> List[str]:
        done = []
        while self._undo:
            desc, fn = self._undo.pop()
            try:
                fn()
                done.append(desc)
            except Exception as exc:
                self.logger.error("undo '%s' failed: %s", desc, exc)
        return done

    def manager(self) -> Optional[str]:
        if self.diag and self.diag.stack.get("preferred"):
            return self.diag.stack["preferred"]
        return detect_stack(self.svc)["preferred"]

    def iface_manager(self, iface: str) -> Optional[str]:
        if self.diag:
            m = self.diag.stack.get("managers", {}).get(iface, {}).get("manager")
            if m:
                return m
        return self.manager()

    def target_ifaces(self, need_ip: bool = False) -> List[str]:
        ifaces = self.diag.interfaces if self.diag else collect_interfaces()
        if self.opts.interface:
            return [self.opts.interface] if self.opts.interface in ifaces else []
        up = [n for n, i in ifaces.items() if i["kind"] in UPLINK_KINDS and i["state"] == "UP" and not i.get("master")]
        if need_ip:
            addrs = self.diag.ip_addresses if self.diag else get_addresses(self.runner, ifaces)[0]
            lacking = [n for n in up if not usable_ipv4(addrs, n)]
            if lacking:
                return lacking
        gwif = (self.diag.gateway or {}).get("interface") if self.diag else None
        return [gwif] if gwif in up else up

    def primary_iface(self) -> Optional[str]:
        gwif = (self.diag.gateway or {}).get("interface") if self.diag else None
        if gwif:
            return gwif
        ifaces = self.diag.interfaces if self.diag else collect_interfaces()
        return next((n for n, i in ifaces.items() if i["kind"] in UPLINK_KINDS and i["state"] == "UP"), None)

    def carrier_up(self, iface: str) -> bool:
        return read_text(P(f"/sys/class/net/{iface}/carrier")) == "1"

    def has_ipv4(self, iface: str) -> bool:
        addrs, _ = get_addresses(self.runner)
        return bool(usable_ipv4(addrs, iface))

    # ---- file helpers (dry-run aware, undo-aware) ----------------------------------

    def _snapshot(self, path: str) -> Dict[str, Any]:
        p = P(path)
        if p.is_symlink():
            return {"kind": "symlink", "target": os.readlink(p)}
        if p.exists():
            return {"kind": "file", "text": p.read_text(errors="replace"), "mode": p.stat().st_mode & 0o7777}
        return {"kind": "missing"}

    def _restore_snapshot(self, path: str, snap: Dict[str, Any]) -> None:
        p = P(path)
        if p.is_symlink() or p.exists():
            p.unlink()
        if snap["kind"] == "symlink":
            os.symlink(snap["target"], p)
        elif snap["kind"] == "file":
            atomic_write(p, snap["text"], snap["mode"])

    def _edit_file(self, path: str, new_text: str, description: str) -> bool:
        if self.runner.skip_mutation(description):
            return False
        snap = self._snapshot(path)
        p = P(path)
        if p.is_symlink():
            p.unlink()
        atomic_write(p, new_text, snap.get("mode"))
        self.add_undo(f"restore {path}", lambda: self._restore_snapshot(path, snap))
        return True

    def _symlink(self, path: str, target: str) -> bool:
        if self.runner.skip_mutation(f"ln -sf {target} {path}"):
            return False
        snap = self._snapshot(path)
        p = P(path)
        if p.is_symlink() or p.exists():
            p.unlink()
        os.symlink(target, p)
        self.add_undo(f"restore {path}", lambda: self._restore_snapshot(path, snap))
        return True

    # ---- health measurement ----------------------------------------------------------

    def quick_health(self) -> Health:
        ifaces = collect_interfaces()
        addrs, _ = get_addresses(self.runner, ifaces)
        up = {n for n, i in ifaces.items() if i["kind"] in UPLINK_KINDS and i["state"] == "UP"}
        detail = {k: False for k in LEVEL_KEYS}
        detail["link"] = bool(up)
        detail["ip"] = any(a["interface"] in up for a in usable_ipv4(addrs)) or \
            any(a["family"] == "ipv6" and a["scope"] == "global" and a["interface"] in up for a in addrs)
        defaults = [r for r in default_routes(get_routes(self.runner)) if r.get("gateway")
                    and r.get("dev") in up]

        def gw() -> bool:
            if not defaults:
                return False
            d = defaults[0]
            if icmp_ping(self.runner, d["gateway"], count=2, timeout=1, iface=d.get("dev")).ok:
                return True
            tok = self.rd(["ip", "neigh", "show", "to", d["gateway"], "dev", d.get("dev", "")]).out.split()
            return "lladdr" in tok and tok[-1].upper() in ("REACHABLE", "STALE", "DELAY", "PROBE", "PERMANENT")

        def net() -> bool:
            with concurrent.futures.ThreadPoolExecutor(max_workers=len(self.cfg.ping_targets)) as pool:
                if any(pool.map(lambda t: tcp_probe(t, 443, 1.5).ok, self.cfg.ping_targets)):
                    return True
            return icmp_ping(self.runner, self.cfg.ping_targets[0], count=1, timeout=2).ok

        def dns() -> bool:
            return any(system_resolve(n, 3.0)[0] for n in self.cfg.dns_test_names[:2])

        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
            f_gw, f_net, f_dns = pool.submit(gw), pool.submit(net), pool.submit(dns)
            detail["gateway"], detail["internet"], detail["dns"] = f_gw.result(), f_net.result(), f_dns.result()
        if detail["internet"]:
            detail["link"] = detail["ip"] = detail["gateway"] = True
            return Health(5 if detail["dns"] else 4, detail)
        level = 0
        for key in LEVEL_KEYS[:3]:
            if not detail[key]:
                break
            level += 1
        return Health(level, detail)

    def wait_health(self, at_least: int, timeout: float) -> Health:
        end = time.time() + timeout
        h = self.quick_health()
        while h.level < at_least and time.time() < end:
            time.sleep(2)
            h = self.quick_health()
        return h

    # ---- planning -----------------------------------------------------------------------

    def _preview(self, fix_id: str) -> List[str]:
        handler = getattr(self, f"_fx_{fix_id}", None)
        if handler is None:
            return []
        self._previewing = True
        try:
            with self.runner.preview() as captured:
                handler()
            return list(captured)
        except Exception as exc:
            self.logger.debug("preview of %s failed: %s", fix_id, exc)
            return []
        finally:
            self._previewing = False
            self._undo = []

    def build_plan(self, diag: NetworkDiagnostics, mode: str = "standard"
                   ) -> Tuple[List[PlanItem], List[FixSpec], List[str]]:
        self.diag = diag
        notes: List[str] = []
        reasons: Dict[str, List[str]] = {}
        if self.opts.explicit_fixes:
            for fid in self.opts.explicit_fixes:
                if fid in FIXES:
                    reasons.setdefault(fid, []).append("requested with --fix")
                else:
                    notes.append(f"Unknown fix '{fid}' ignored (see --list-fixes)")
        else:
            for f in diag.findings:
                if f.severity >= WARN:
                    for fid in f.fixes:
                        if fid in FIXES:
                            reasons.setdefault(fid, []).append(f.title)
        if self.opts.reset_firewall:
            reasons.setdefault("reset_firewall", []).append("requested with --reset-firewall")
        chosen: List[str] = []
        optional: List[FixSpec] = []
        for fid, why in reasons.items():
            spec = FIXES[fid]
            if self.opts.explicit_fixes or (fid == "reset_firewall" and self.opts.reset_firewall):
                chosen.append(fid)
            elif spec.tier == "standard":
                chosen.append(fid)
            else:
                optional.append(spec)
        if diag.verdict and diag.verdict.code == "upstream" and not self.opts.force and not self.opts.explicit_fixes:
            dropped = [f for f in chosen if f not in UPSTREAM_SAFE]
            if dropped:
                notes.append("Diagnosis says the fault is upstream of this machine (router/modem/ISP), so only "
                             "harmless fixes are planned. Use --force to override.")
            chosen = [f for f in chosen if f in UPSTREAM_SAFE]
        chosen.sort(key=lambda f: FIXES[f].order)
        plan = [PlanItem(FIXES[f], self._preview(f), reasons[f]) for f in chosen]
        return plan, sorted(optional, key=lambda s: s.order), notes

    def print_plan(self, plan: List[PlanItem], optional: List[FixSpec], notes: List[str]) -> None:
        lines: List[str] = []
        for n, item in enumerate(plan, 1):
            risk = item.fix.risk
            lines.append(f"{Colors.BOLD}{n}. {item.fix.title}{Colors.RESET} "
                         f"{RISK_COLOR[risk]()}[{risk} risk]{Colors.RESET}")
            if item.reasons:
                lines.append(f"   {Colors.DIM}because: {'; '.join(dict.fromkeys(item.reasons))[:200]}{Colors.RESET}")
            for cmd in item.commands[:3]:
                lines.append(f"   {Colors.CYAN}${Colors.RESET} {Colors.DIM}{cmd}{Colors.RESET}")
            if len(item.commands) > 3:
                lines.append(f"   {Colors.DIM}... +{len(item.commands) - 3} more command(s){Colors.RESET}")
        UI.print_box("Repair Plan", lines or ["(nothing to do)"], Colors.YELLOW)
        for note in notes:
            UI.print_status(note, "warning")
        if optional:
            UI.print_status("Optional/deeper fixes available (not applied automatically): " +
                            ", ".join(s.id for s in optional) + "  - apply one with --fix <id>", "info")

    # ---- applying -------------------------------------------------------------------------

    def _prepare_safety(self, baseline: Health, report: RepairReport) -> None:
        if self.simulated:
            return
        if not self.opts.no_backup and self.current_backup is None:
            self.current_backup = self.backups.create_backup()
        report.backup = str(self.current_backup) if self.current_backup else None
        if self.opts.no_watchdog or self.current_backup is None or baseline.level < 3:
            return
        targets = list(self.cfg.ping_targets)
        gw = (self.diag.gateway or {}).get("address") if self.diag else None
        if gw:
            targets.insert(0, gw)
        self.watchdog = Watchdog(self.current_backup, self.opts.watchdog_timeout or self.cfg.watchdog_timeout,
                                 targets, self.logger)
        if self.watchdog.arm():
            report.watchdog = True
            UI.print_status(f"Safety watchdog armed: if connectivity is lost, the backup is restored automatically "
                            f"after {self.watchdog.timeout}s (even if this session drops).", "info")

    def execute_fix(self, item: PlanItem, prev_level: int) -> Tuple[FixResult, int]:
        handler = getattr(self, f"_fx_{item.fix.id}")
        self._undo = []
        try:
            result = handler()
        except KeyboardInterrupt:
            self.run_undo()
            raise
        except Exception as exc:
            self.logger.exception("fix %s crashed", item.fix.id)
            result = FixResult("failed", f"{exc.__class__.__name__}: {exc}")
        level = prev_level
        if self.simulated:
            return FixResult("dry-run", result.message), prev_level
        if result.status == "ok":
            health = self.wait_health(prev_level, self.cfg.settle_timeout)
            level = health.level
            if level < prev_level:
                self.run_undo()
                self.pause(2)
                level = self.quick_health().level
                result = FixResult("rolled_back", f"made connectivity worse ({LEVEL_NAMES[prev_level]} -> "
                                                  f"{LEVEL_NAMES[health.level]}); change undone")
        elif result.status == "failed":
            if self._undo:
                self.run_undo()
        self.executed.append(item.fix.id)
        return result, level

    def apply_plan(self, plan: List[PlanItem], report: Optional[RepairReport] = None,
                   prev_level: Optional[int] = None) -> RepairReport:
        report = report or RepairReport()
        if prev_level is None:
            prev_level = 0 if self.simulated else self.quick_health().level
            report.level_before = prev_level
            self._prepare_safety(Health(prev_level, {}), report)
        icons = {"ok": f"{Colors.GREEN}{Symbols.CHECK}", "skipped": f"{Colors.DIM}{Symbols.NEUTRAL}",
                 "failed": f"{Colors.RED}{Symbols.CROSS}", "rolled_back": f"{Colors.YELLOW}{Symbols.WARN}",
                 "dry-run": f"{Colors.YELLOW}{Symbols.GEAR}"}
        for n, item in enumerate(plan, 1):
            start = time.time()
            title = PLAIN_FIX.get(item.fix.id, item.fix.title) if self.plain_labels else item.fix.title
            label = f"[{n}/{len(plan)}] {title}"
            spinner = Spinner(label)
            if not self.simulated:
                spinner.start()
            else:
                print(f"{Colors.BOLD}{label}{Colors.RESET}")
            result, level = self.execute_fix(item, prev_level)
            spinner.stop()
            note = (PLAIN_STATUS.get(result.status, result.status) if self.plain_labels else
                    result.status + (": " + result.message if result.message else ""))
            print(f"{icons[result.status]}{Colors.RESET} {label} {Colors.DIM}- {note}{Colors.RESET}")
            report.steps.append(StepReport(item.fix.id, item.fix.title, result.status, result.message,
                                           prev_level, level, round(time.time() - start, 1)))
            prev_level = level
        report.level_after = prev_level
        return report

    def finalize(self, report: RepairReport) -> RepairReport:
        """Final verification; restore the backup if we ended up worse than we started."""
        if self.simulated:
            return report
        final = self.wait_health(5, self.cfg.settle_timeout + 8)
        report.level_after = final.level
        if final.level < report.level_before and self.current_backup:
            UI.print_status("Connectivity is worse than before the repair - restoring the pre-repair backup...", "warning")
            self.backups.restore(self.current_backup, pre_backup=False)
            report.restored_backup = True
            final = self.wait_health(report.level_before, self.cfg.settle_timeout + 8)
            report.level_after = final.level
        if self.watchdog and self.watchdog.armed:
            self.watchdog.disarm()
        return report

    def print_summary(self, report: RepairReport) -> None:
        lines = [f"Before: {Colors.WHITE}{LEVEL_NAMES[report.level_before]}{Colors.RESET}   "
                 f"After: {Colors.WHITE}{LEVEL_NAMES[report.level_after]}{Colors.RESET}"]
        counts: Dict[str, int] = {}
        for s in report.steps:
            counts[s.status] = counts.get(s.status, 0) + 1
        lines.append(", ".join(f"{v} {k}" for k, v in counts.items()) or "no steps run")
        if report.backup:
            lines.append(f"Backup: {report.backup}")
        if report.restored_backup:
            lines.append(f"{Colors.YELLOW}The backup was restored automatically.{Colors.RESET}")
        better = report.level_after > report.level_before
        color = Colors.GREEN if report.level_after >= 5 else Colors.YELLOW if better else Colors.RED
        UI.print_box("Repair Summary", lines, color)

    # ---- orchestration ---------------------------------------------------------------------

    def run(self, diag: NetworkDiagnostics, mode: str = "standard") -> int:
        """mode: standard | deep. Returns a process exit code."""
        UI.heading(f"{Symbols.WRENCH}  {'Deep' if mode == 'deep' else 'Standard'} Repair", Colors.YELLOW)
        plan, optional, notes = self.build_plan(diag, mode)
        if not plan and mode != "deep":
            self.print_plan(plan, optional, notes)
            if diag.worst() < WARN:
                UI.print_status("No repairs needed - the network looks healthy.", "success")
                return 0
            UI.print_status("No automatic fix applies to the problems found. See the report's "
                            "'What to do next' section.", "warning")
            return 1
        self.print_plan(plan, optional, notes)
        if plan and not self.runner.dry_run:
            if not UI.confirm(f"Apply {len(plan)} fix(es)?", default=sys.stdin.isatty()):
                UI.print_status("Cancelled - nothing was changed.", "info")
                return 130
        if self.opts.explicit_fixes is None or not self.opts.explicit_fixes:
            for spec in optional:
                if spec.tier == "optional" and sys.stdin.isatty() and not UI.assume_yes and not self.runner.dry_run:
                    if UI.confirm(f"Also apply optional fix '{spec.title}' ({spec.risk} risk)?", default=False,
                                  assume_yes_ok=False):
                        plan.append(PlanItem(spec, self._preview(spec.id), ["chosen interactively"]))
            plan.sort(key=lambda p: p.fix.order)
        report = self.apply_plan(plan)
        if mode == "deep" and not self.simulated:
            self._escalate(diag, report)
        elif mode == "deep":
            UI.print_status("[DRY-RUN] Deep repair would now escalate step by step (manager reset, driver reload) "
                            "until connectivity returns.", "warning")
        self.finalize(report)
        self.print_summary(report)
        return 0 if report.success and report.level_after >= min(5, max(report.level_before, 4)) else 1

    LADDER = [("restart_manager", lambda lv: lv < 4), ("fix_resolver_stack", lambda lv: lv == 4),
              ("set_dns", lambda lv: lv == 4), ("reset_manager_state", lambda lv: lv < 4),
              ("reload_driver", lambda lv: lv < 4)]

    def _escalate(self, diag: NetworkDiagnostics, report: RepairReport) -> None:
        level = self.quick_health().level
        if level >= 5:
            return
        if diag.verdict and diag.verdict.code == "upstream" and not self.opts.force:
            UI.print_status("Escalation skipped: the fault is upstream of this machine. Use --force to try anyway.",
                            "warning")
            return
        UI.heading("Escalating - trying progressively stronger fixes", Colors.RED)
        for fid, applies in self.LADDER:
            if level >= 5:
                break
            if fid in self.executed or not applies(level):
                continue
            item = PlanItem(FIXES[fid], [], ["deep repair escalation"])
            self.apply_plan([item], report, level)
            level = report.level_after

    # ======================================================================================
    # FIX HANDLERS - each returns FixResult. Mutations go through self.sh()/_edit_file().
    # ======================================================================================

    def _dns_ok(self) -> bool:
        return any(system_resolve(n, 3.0)[0] for n in self.cfg.dns_test_names[:2])

    def _fx_unblock_rfkill(self) -> FixResult:
        if self.runner.have("rfkill"):
            res = self.sh(["rfkill", "unblock", "wifi"])
        else:
            res = Res(0, "", "")
            for d in glob_paths("/sys/class/rfkill/rfkill*"):
                if read_text(d / "type") == "wlan":
                    res = self.sh(["sh", "-c", f"echo 0 > {shlex.quote(str(d / 'soft'))}"])
        self.pause(2)
        return FixResult("ok" if res.ok else "failed", res.err.strip()[:100])

    def _fx_enable_networking(self) -> FixResult:
        if not self.runner.have("nmcli"):
            return FixResult("skipped", "nmcli not available")
        a = self.sh(["nmcli", "networking", "on"])
        b = self.sh(["nmcli", "radio", "wifi", "on"])
        self.pause(3)
        return FixResult("ok" if a.ok and b.ok else "failed", (a.err + b.err).strip()[:100])

    def _fx_fix_loopback(self) -> FixResult:
        self.sh(["ip", "link", "set", "lo", "up"])
        res = self.sh(["ip", "addr", "add", "127.0.0.1/8", "dev", "lo"])
        return FixResult("ok" if res.ok or "exists" in res.err.lower() else "failed", res.err.strip()[:100])

    def _fx_bring_up_iface(self) -> FixResult:
        ifaces = self.diag.interfaces if self.diag else collect_interfaces()
        names = [n for n, i in ifaces.items() if i["kind"] in ("ethernet", "wifi") and not i["admin_up"]
                 and (not self.opts.interface or n == self.opts.interface)]
        if not names:
            return FixResult("skipped", "no administratively-down interfaces")
        for n in names:
            res = self.sh(["ip", "link", "set", n, "up"])
            if not res.ok:
                return FixResult("failed", res.err.strip()[:100])
            self.add_undo(f"set {n} down", lambda n=n: self.sh(["ip", "link", "set", n, "down"]))
        self.wait_for(lambda: any(self.carrier_up(n) for n in names), 8)
        return FixResult("ok", ", ".join(names))

    def _fx_manage_iface(self) -> FixResult:
        names = [f.data.get("interface") for f in (self.diag.findings if self.diag else [])
                 if f.id.startswith("unmanaged_") and f.data.get("interface")]
        if not names or not self.runner.have("nmcli"):
            return FixResult("skipped", "nothing to manage")
        for n in names:
            self.sh(["nmcli", "device", "set", n, "managed", "yes"])
            self.sh(["nmcli", "device", "connect", n])
        return FixResult("ok", ", ".join(names))

    def _fx_reconnect_wifi(self) -> FixResult:
        ifaces = self.diag.interfaces if self.diag else collect_interfaces()
        names = [n for n, i in ifaces.items() if i["kind"] == "wifi" and i["admin_up"]
                 and (not self.opts.interface or n == self.opts.interface)]
        if not names:
            return FixResult("skipped", "no Wi-Fi interface")
        ok = False
        for n in names:
            if self.iface_manager(n) == "NetworkManager" and self.runner.have("nmcli"):
                res = self.sh(["nmcli", "device", "connect", n], timeout=40)
                if not res.ok:
                    self.sh(["nmcli", "radio", "wifi", "off"])
                    self.pause(2)
                    res = self.sh(["nmcli", "radio", "wifi", "on"])
                ok |= res.ok
            elif self.runner.have("wpa_cli"):
                ok |= self.sh(["wpa_cli", "-i", n, "reconnect"]).ok
        self.wait_for(lambda: any(self.carrier_up(n) for n in names), 20)
        return FixResult("ok" if ok else "failed", "" if ok else "could not reconnect")

    def _fx_resolve_manager_conflict(self) -> FixResult:
        keep = self.manager()
        if not keep:
            return FixResult("failed", "cannot tell which manager you use")
        others = [s for s in ("NetworkManager", "systemd-networkd") if s != keep and self.svc.is_active(s, True)]
        if not others:
            return FixResult("skipped", "no conflicting manager is running")
        for name in others:
            was_enabled = self.svc.is_enabled(name)
            self.svc.stop(name)
            self.svc.disable(name)
            def undo(name=name, was_enabled=was_enabled) -> None:
                if was_enabled:
                    self.svc.enable(name)
                self.svc.start(name)
            self.add_undo(f"re-enable {name}", undo)
        res = self.svc.restart(keep)
        self.wait_for(lambda: bool(usable_ipv4(get_addresses(self.runner)[0])), self.cfg.settle_timeout)
        return FixResult("ok" if res.ok else "failed", f"kept {keep}, disabled {', '.join(others)}")

    def _fx_restart_manager(self) -> FixResult:
        mgr = self.manager()
        if mgr == "systemd-networkd" and netplan_info()["files"] and self.runner.have("netplan"):
            res = self.sh(["netplan", "apply"], timeout=60)
        elif mgr:
            res = self.svc.restart(mgr)
        else:
            res = Res(1, "", "no network manager detected")
            for name in ("NetworkManager", "systemd-networkd", "networking", "network"):
                if self.svc.installed(name):
                    res = self.svc.restart(name)
                    if res.ok:
                        mgr = name
                        break
        self.wait_for(lambda: bool(usable_ipv4(get_addresses(self.runner)[0])), self.cfg.settle_timeout)
        return FixResult("ok" if res.ok else "failed", (mgr or "") + (": " + res.err.strip()[:80] if not res.ok else ""))

    def _fx_reset_manager_state(self) -> FixResult:
        mgr = self.manager()
        if not mgr:
            return FixResult("failed", "no network manager detected")
        ifaces = self.target_ifaces()
        self.svc.stop(mgr)
        for n in ifaces:
            self.sh(["ip", "addr", "flush", "dev", n])
            self.sh(["ip", "route", "flush", "dev", n])
            self.sh(["ip", "neigh", "flush", "dev", n])
        res = self.svc.start(mgr)
        self.wait_for(lambda: bool(usable_ipv4(get_addresses(self.runner)[0])), 25)
        if not self.simulated and not usable_ipv4(get_addresses(self.runner)[0]):
            self._fx_renew_dhcp()
        return FixResult("ok" if res.ok else "failed", f"{mgr} reset on {', '.join(ifaces) or 'all'}")

    def _is_static(self, iface: str) -> bool:
        text = (read_text(P("/etc/network/interfaces")) or "") + "\n".join(
            read_text(f) or "" for f in glob_paths("/etc/network/interfaces.d/*"))
        return bool(re.search(rf"^\s*iface\s+{re.escape(iface)}\s+inet\s+static", text, re.M))

    def _fx_renew_dhcp(self) -> FixResult:
        names = self.target_ifaces(need_ip=True)
        if not names:
            return FixResult("skipped", "no active interface")
        got, tried = [], 0
        for n in names:
            if self._is_static(n):
                continue
            tried += 1
            mgr = self.iface_manager(n)
            if mgr == "NetworkManager" and self.runner.have("nmcli"):
                conn = (self.diag.stack.get("managers", {}).get(n, {}).get("connection") if self.diag else None)
                if conn:
                    res = self.sh(["nmcli", "connection", "up", "id", conn, "ifname", n], timeout=45)
                else:
                    res = self.sh(["nmcli", "device", "connect", n], timeout=45)
            elif mgr == "systemd-networkd" and self.runner.have("networkctl"):
                res = self.sh(["networkctl", "renew", n])
                if not res.ok:
                    res = self.sh(["networkctl", "reconfigure", n])
            elif self.runner.have("dhcpcd") and (mgr == "dhcpcd" or not self.runner.have("dhclient")):
                res = self.sh(["dhcpcd", "-n", n], timeout=30)
            elif self.runner.have("dhclient"):
                self.sh(["dhclient", "-r", n], timeout=10)
                res = self.sh(["dhclient", "-1", n], timeout=40)
            elif self.runner.have("udhcpc"):
                res = self.sh(["udhcpc", "-i", n, "-n", "-q", "-t", "5"], timeout=30)
            else:
                return FixResult("failed", "no DHCP client found (dhclient/dhcpcd/udhcpc/NetworkManager/networkd)")
            if self.wait_for(lambda n=n: self.has_ipv4(n), 15):
                got.append(n)
        if tried == 0:
            return FixResult("skipped", "interfaces use a static configuration")
        return FixResult("ok" if got else "failed",
                         f"lease obtained on {', '.join(got)}" if got else "no DHCP answer - is the router's DHCP server on?")

    def _fx_flush_neighbors(self) -> FixResult:
        names = self.target_ifaces()
        for n in names:
            self.sh(["ip", "neigh", "flush", "dev", n])
        return FixResult("ok" if names else "skipped", ", ".join(names))

    def _fx_remove_dead_default_route(self) -> FixResult:
        items = [f.data for f in (self.diag.findings if self.diag else []) if f.id.startswith("dead_default_")]
        if not items:
            return FixResult("skipped", "no dead default route")
        for d in items:
            cmd = ["ip", "route", "del", "default"]
            if d.get("gateway"):
                cmd += ["via", d["gateway"]]
            cmd += ["dev", d["dev"]]
            if d.get("metric"):
                cmd += ["metric", str(d["metric"])]
            res = self.sh(cmd)
            if not res.ok:
                return FixResult("failed", res.err.strip()[:100])
            self.add_undo("re-add route", lambda cmd=cmd: self.sh([c if c != "del" else "add" for c in cmd]))
        return FixResult("ok", ", ".join(d["dev"] for d in items))

    def _fx_fix_mtu(self) -> FixResult:
        items = [f.data for f in (self.diag.findings if self.diag else []) if f.id == "mtu_mismatch"]
        if not items:
            return FixResult("skipped", "no MTU problem recorded")
        d = items[0]
        iface, new = d["interface"], int(d["path_mtu"])
        if new < 1280:
            return FixResult("skipped", f"path MTU {new} is implausibly low; not changing")
        old = (self.diag.interfaces.get(iface) or {}).get("mtu") if self.diag else None
        res = self.sh(["ip", "link", "set", "dev", iface, "mtu", str(new)])
        if res.ok and old:
            self.add_undo(f"restore MTU {old}", lambda: self.sh(["ip", "link", "set", "dev", iface, "mtu", str(old)]))
        return FixResult("ok" if res.ok else "failed", f"{iface} MTU {old} -> {new} (runtime only; make it permanent "
                                                       f"in your network config)")

    def _fx_fix_nsswitch(self) -> FixResult:
        text = read_text(P("/etc/nsswitch.conf"))
        if text is None:
            return FixResult("failed", "/etc/nsswitch.conf is missing")
        new, n = re.subn(r"^(hosts:[^\n#]*?)\s*$", lambda m: m.group(1).rstrip() + " dns", text, count=1, flags=re.M)
        if n == 0:
            new = text.rstrip("\n") + "\nhosts: files dns\n"
        else:
            new += "" if new.endswith("\n") else "\n"
        self._edit_file("/etc/nsswitch.conf", new, "add 'dns' to hosts: in /etc/nsswitch.conf")
        return FixResult("ok", "hosts line now includes dns")

    def _fx_fix_resolver_stack(self) -> FixResult:
        if not self.simulated and self._dns_ok():
            return FixResult("skipped", "name resolution already works")
        info = analyze_resolv_conf()
        target_txt = str(info["target"] or "")
        resolved_known = self.svc.installed("systemd-resolved")
        wants_resolved = resolved_known and (info["stub"] or "systemd/resolve" in target_txt or not info["exists"])
        did = []
        if wants_resolved:
            was_active, was_enabled = self.svc.is_active("systemd-resolved", True), self.svc.is_enabled("systemd-resolved")
            if not was_active:
                self.svc.start("systemd-resolved")
                self.add_undo("stop systemd-resolved", lambda: self.svc.stop("systemd-resolved"))
                did.append("started systemd-resolved")
            if not was_enabled:
                self.svc.enable("systemd-resolved")
                self.add_undo("disable systemd-resolved", lambda: self.svc.disable("systemd-resolved"))
            stub = "/run/systemd/resolve/stub-resolv.conf"
            if info["dangling"] or not info["exists"] or not (info["is_symlink"] and "systemd/resolve" in target_txt):
                self.pause(1)
                if self.simulated or P(stub).exists():
                    self._symlink("/etc/resolv.conf", stub)
                    did.append("relinked /etc/resolv.conf")
        else:
            for name in ("dnsmasq", "unbound", "named", "bind9", "pihole-FTL"):
                if info["local_resolver"] and self.svc.installed(name) and not self.svc.is_active(name, True):
                    self.svc.start(name)
                    self.add_undo(f"stop {name}", lambda name=name: self.svc.stop(name))
                    did.append(f"started {name}")
                    break
        self._fx_flush_dns_cache()
        self.pause(1)
        if self.simulated:
            return FixResult("ok", "; ".join(did))
        if self._dns_ok():
            return FixResult("ok", "; ".join(did) or "resolver caches reset")
        if did:
            self.logger.info("stack repair did not restore DNS; falling through to set_dns")
        return FixResult("ok" if did else "skipped", ("; ".join(did) + " - " if did else "") +
                         "still failing; trying DNS server selection")

    def _fx_set_dns(self) -> FixResult:
        if not self.simulated and self._dns_ok():
            return FixResult("skipped", "name resolution already works")
        diag = self.diag
        candidates: List[str] = list(self.opts.dns)
        if diag:
            candidates += [s for s in diag.dns_config.get("upstream", []) if not s.startswith("127.")]
            candidates += [s for s in diag.dns_config.get("nameservers", []) if not s.startswith("127.")]
            gw = (diag.gateway or {}).get("address")
            if gw:
                candidates.append(gw)
        candidates += self.cfg.fallback_dns
        candidates = list(dict.fromkeys(candidates))

        def test(server: str) -> bool:
            return any(dns_query(server, n, timeout=2.0).ok for n in self.cfg.dns_test_names[:2])

        if self.simulated:
            working = candidates[:3]
        else:
            with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, len(candidates))) as pool:
                flags = list(pool.map(test, candidates))
            working = [c for c, ok in zip(candidates, flags) if ok][:3]
        if not working:
            return FixResult("failed", "none of the candidate DNS servers answered on UDP/53 - port 53 is probably "
                                       "blocked by a firewall or the network")
        iface = self.primary_iface()
        if self.svc.is_active("systemd-resolved") and iface and self.runner.have("resolvectl"):
            res = self.sh(["resolvectl", "dns", iface] + working)
            self.add_undo("revert link DNS", lambda: self.sh(["resolvectl", "revert", iface]))
            self.sh(["resolvectl", "flush-caches"])
            ok = res.ok
        else:
            old = parse_resolv_conf(read_text(P("/etc/resolv.conf")) or "")
            lines = ["# Generated by netrescue (temporary - your network manager may overwrite this)"]
            if old["search"]:
                lines.append("search " + " ".join(old["search"]))
            lines += [f"nameserver {s}" for s in working]
            if old["options"]:
                lines.append("options " + " ".join(old["options"]))
            self._edit_file("/etc/resolv.conf", "\n".join(lines) + "\n",
                            "write /etc/resolv.conf with " + ", ".join(working))
            ok = True
        return FixResult("ok" if ok else "failed", "using " + ", ".join(working))

    def _fx_flush_dns_cache(self) -> FixResult:
        for cmd in (["resolvectl", "flush-caches"], ["systemd-resolve", "--flush-caches"], ["nscd", "-i", "hosts"]):
            if self.runner.have(cmd[0]):
                if self.sh(cmd).ok:
                    return FixResult("ok", cmd[0])
        return FixResult("skipped", "no resolver cache to flush")

    def _fx_sync_time(self) -> FixResult:
        did = []
        if self.runner.have("timedatectl") and self.sh(["timedatectl", "set-ntp", "true"]).ok:
            did.append("NTP enabled")
        if self.svc.installed("systemd-timesyncd"):
            self.svc.restart("systemd-timesyncd")
            did.append("timesyncd restarted")
        elif self.runner.have("chronyc"):
            self.sh(["chronyc", "makestep"])
            did.append("chrony stepped the clock")
        self.pause(5)
        return FixResult("ok" if did else "failed", ", ".join(did) or "no time-sync service found")

    def _fx_fix_hosts(self) -> FixResult:
        text = read_text(P("/etc/hosts")) or ""
        tokens = {t for ln in text.splitlines() if not ln.strip().startswith("#") for t in ln.split()[1:]}
        host = socket.gethostname()
        add = []
        if "localhost" not in tokens:
            add.append("127.0.0.1\tlocalhost")
            add.append("::1\tlocalhost ip6-localhost ip6-loopback")
        if host not in tokens and host != "localhost":
            add.append(f"127.0.1.1\t{host}")
        if not add:
            return FixResult("skipped", "already fine")
        self._edit_file("/etc/hosts", text.rstrip("\n") + "\n" + "\n".join(add) + "\n", "append entries to /etc/hosts")
        return FixResult("ok", f"added {len(add)} line(s)")

    def _fx_prefer_ipv4(self) -> FixResult:
        iface = self.primary_iface()
        if not iface:
            return FixResult("failed", "no interface")
        key = f"net.ipv6.conf.{iface}.disable_ipv6"
        old = read_text(P(f"/proc/sys/net/ipv6/conf/{iface}/disable_ipv6")) or "0"
        res = self.sh(["sysctl", "-w", f"{key}=1"])
        self.add_undo("re-enable IPv6", lambda: self.sh(["sysctl", "-w", f"{key}={old}"]))
        return FixResult("ok" if res.ok else "failed", f"IPv6 disabled on {iface} until reboot")

    def _fx_reload_driver(self) -> FixResult:
        virt = (self.diag.system.get("virt") if self.diag else "none") or "none"
        if is_container(virt):
            return FixResult("skipped", "running inside a container")
        ifaces = self.diag.interfaces if self.diag else collect_interfaces()
        session_if = ssh_session(self.diag.ip_addresses if self.diag else [])["interface"]
        names = self.target_ifaces()
        if self.opts.interface is None:
            names = [n for n in names if ifaces[n]["kind"] in ("ethernet", "wifi")] or \
                [n for n, i in ifaces.items() if i["kind"] in ("ethernet", "wifi") and i["driver"]
                 and (i["state"] != "UP")]
        reloaded = []
        for n in names:
            drv = (ifaces.get(n) or {}).get("driver")
            if not drv:
                continue
            if n == session_if and not self.opts.force:
                return FixResult("skipped", f"{n} carries your SSH session; use --force to reload its driver")
            if not P(f"/sys/module/{drv}").exists():
                continue

            def holders(mod: str, depth: int = 0) -> List[str]:
                out: List[str] = []
                hp = P(f"/sys/module/{mod}/holders")
                if depth < 4 and hp.is_dir():
                    for h in sorted(hp.iterdir()):
                        out = holders(h.name, depth + 1) + [h.name] + out
                return list(dict.fromkeys(out))

            deps = holders(drv)
            for m in deps + [drv]:
                self.sh(["modprobe", "-r", m])
            self.pause(1)
            res = self.sh(["modprobe", drv])
            for m in reversed(deps):
                self.sh(["modprobe", m])
            if not res.ok:
                return FixResult("failed", f"could not reload {drv}: {res.err.strip()[:80]}")
            reloaded.append(f"{drv}({n})")
        if not reloaded:
            return FixResult("skipped", "no reloadable (modular) driver found")
        self.wait_for(lambda: any(self.carrier_up(n) for n in names), 15)
        return FixResult("ok", "reloaded " + ", ".join(reloaded))

    def _fx_reset_firewall(self) -> FixResult:
        snaps: Dict[str, str] = {}
        for key, cmd in (("ipt", ["iptables-save"]), ("ip6t", ["ip6tables-save"]), ("nft", ["nft", "list", "ruleset"])):
            r = self.rd(cmd)
            if r.ok and r.out.strip():
                snaps[key] = r.out
        for tool in ("iptables", "ip6tables"):
            if not self.runner.have(tool):
                continue
            for table in ("filter", "nat", "mangle", "raw"):
                self.sh([tool, "-t", table, "-F"])
                self.sh([tool, "-t", table, "-X"])
            for chain in ("INPUT", "FORWARD", "OUTPUT"):
                self.sh([tool, "-P", chain, "ACCEPT"])
        if self.runner.have("nft"):
            self.sh(["nft", "flush", "ruleset"])
        if "ipt" in snaps:
            self.add_undo("restore iptables", lambda: self.sh(["iptables-restore"], input_text=snaps["ipt"]))
        if "ip6t" in snaps:
            self.add_undo("restore ip6tables", lambda: self.sh(["ip6tables-restore"], input_text=snaps["ip6t"]))
        if "nft" in snaps:
            self.add_undo("restore nftables", lambda: self.sh(["nft", "-f", "-"], input_text=snaps["nft"]))
        return FixResult("ok", "firewall flushed - re-enable it afterwards (ufw enable / systemctl restart firewalld)")

    # ======================================================================================
    # COMPLETE NETWORK RESET
    # ======================================================================================

    def reset_network(self, diag: NetworkDiagnostics, with_firewall: bool = False) -> bool:
        self.diag = diag
        ssh = ssh_session(diag.ip_addresses)
        lines = [f"{Colors.RED}This tears down and rebuilds the network configuration.{Colors.RESET}",
                 f"{Colors.YELLOW}You may lose connectivity (and this session) for a while.{Colors.RESET}",
                 "A backup is taken and a watchdog restores it if the network does not come back."]
        if ssh["active"]:
            lines.append(f"{Colors.RED}You appear to be connected over SSH ({ssh['client']}).{Colors.RESET}")
        if with_firewall:
            lines.append(f"{Colors.RED}The firewall will be flushed (allow-all)!{Colors.RESET}")
        UI.print_box("COMPLETE NETWORK RESET", lines, Colors.RED)
        if diag.verdict and diag.verdict.code == "upstream" and not self.opts.force:
            UI.print_status("The diagnosis points to an upstream (router/ISP) fault - a local reset will not fix that. "
                            "Use --force to proceed anyway.", "warning")
            return False
        if not self.runner.dry_run and not self.opts.force:
            if not sys.stdin.isatty():
                UI.print_status("Refusing to reset without a terminal; pass --force to confirm non-interactively.",
                                "error")
                return False
            if UI.prompt_input(f"{Colors.RED}Type RESET to confirm{Colors.RESET}", "") != "RESET":
                UI.print_status("Reset cancelled - nothing was changed.", "info")
                return False
        report = RepairReport()
        baseline = Health(0, {}) if self.simulated else self.quick_health()
        report.level_before = baseline.level
        self._prepare_safety(baseline, report)
        mgr = self.manager()
        ifaces = [n for n, i in diag.interfaces.items() if i["kind"] in UPLINK_KINDS]
        if self.opts.interface:
            ifaces = [n for n in ifaces if n == self.opts.interface]
        stopped = [s for s in MANAGER_SERVICES if self.svc.is_active(s, True) and s not in ("dhcpcd",)] \
            if not self.simulated else ([mgr] if mgr else [])
        steps: List[Tuple[str, Callable[[], None]]] = [
            ("Stopping network managers", lambda: [self.svc.stop(s) for s in stopped]),
            ("Flushing addresses, routes and ARP", lambda: [
                (self.sh(["ip", "addr", "flush", "dev", n]), self.sh(["ip", "route", "flush", "dev", n]),
                 self.sh(["ip", "neigh", "flush", "dev", n])) for n in ifaces]),
        ]
        if with_firewall:
            steps.append(("Resetting firewall", lambda: self._fx_reset_firewall()))
        steps += [
            ("Ensuring loopback", lambda: self._fx_fix_loopback()),
            ("Starting network manager", lambda: [self.svc.start(s) for s in ([mgr] if mgr else stopped)]),
        ]
        for i, (desc, fn) in enumerate(steps, 1):
            UI.print_progress_bar(i / (len(steps) + 1), label=desc.ljust(34))
            try:
                fn()
            except Exception as exc:
                UI.print_status(f"Step failed: {exc}", "error")
                self.logger.exception("reset step failed")
                report.level_after = 0
                break
        if self.simulated:
            UI.print_progress_bar(1.0, label="Dry run complete".ljust(34))
            return True
        UI.print_progress_bar(0.95, label="Waiting for the network".ljust(34))
        if not self.wait_for(lambda: bool(usable_ipv4(get_addresses(self.runner)[0])), 30):
            self._fx_renew_dhcp()
        UI.print_progress_bar(1.0, label="Reset finished".ljust(34))
        self.finalize(report)
        self.print_summary(report)
        return report.level_after >= max(4, min(report.level_before, 5)) or report.level_after >= 5


# ============================================================================
# NETWORK TOOLS (quick check, DNS benchmark, MTU, traceroute, port check, monitor)
# ============================================================================

KNOWN_DNS = {"1.1.1.1": "Cloudflare", "1.0.0.1": "Cloudflare", "8.8.8.8": "Google", "8.8.4.4": "Google",
             "9.9.9.9": "Quad9", "149.112.112.112": "Quad9", "208.67.222.222": "OpenDNS",
             "94.140.14.14": "AdGuard", "76.76.2.0": "ControlD"}


class NetTools:
    def __init__(self, logger: logging.Logger, runner: Runner, cfg: Config, repair: NetworkRepair):
        self.logger, self.runner, self.cfg, self.repair = logger, runner, cfg, repair

    # ---- quick health check -----------------------------------------------------

    def quick_check(self, quiet: bool = False) -> int:
        with Spinner("Checking connectivity..."):
            h = self.repair.quick_health()
        if quiet:
            return 0 if h.level >= 5 else 1 if h.level == 4 else 2
        labels = {"link": "Link", "ip": "IP address", "gateway": "Router", "internet": "Internet", "dns": "DNS"}
        lines = []
        for key in LEVEL_KEYS:
            ok = h.detail.get(key)
            icon = f"{Colors.GREEN}{Symbols.CHECK}" if ok else f"{Colors.RED}{Symbols.CROSS}"
            lines.append(f"{icon}{Colors.RESET} {labels[key]}")
        color = Colors.GREEN if h.level >= 5 else Colors.YELLOW if h.level == 4 else Colors.RED
        lines.append(f"{color}{Colors.BOLD}Status: {h.name}{Colors.RESET}")
        UI.print_box("Quick Health Check", lines, color)
        if h.level < 5:
            UI.print_status("Run a full diagnosis with --diagnose, or fix automatically with --repair.", "info")
        return 0 if h.level >= 5 else 1 if h.level == 4 else 2

    # ---- DNS benchmark ----------------------------------------------------------

    def dns_benchmark(self) -> int:
        configured = [s for s in parse_resolv_conf(read_text(P("/etc/resolv.conf")) or "")["nameservers"]]
        upstream = parse_resolv_conf(read_text(P("/run/systemd/resolve/resolv.conf")) or "")["nameservers"]
        servers = list(dict.fromkeys(upstream + configured + self.cfg.fallback_dns + list(KNOWN_DNS)))
        names = self.cfg.dns_test_names + ["github.com", "debian.org"]
        rounds = 3

        def bench(server: str) -> Dict[str, Any]:
            times, ok, total = [], 0, 0
            for _ in range(rounds):
                for name in names:
                    total += 1
                    r = dns_query(server, name, timeout=2.0)
                    if r.ok and r.ms is not None:
                        ok += 1
                        times.append(r.ms)
            return {"server": server, "ok": ok, "total": total, "avg": sum(times) / len(times) if times else None,
                    "min": min(times) if times else None}

        with Spinner(f"Benchmarking {len(servers)} DNS servers ({len(names) * rounds} queries each)..."):
            with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(servers))) as pool:
                results = list(pool.map(bench, servers))
        results.sort(key=lambda r: (r["ok"] < r["total"] * 0.9, r["avg"] if r["avg"] is not None else 9e9))
        lines = [f"{Colors.DIM}{'server':<17}{'provider':<12}{'avg':>8}{'min':>8}{'success':>9}{Colors.RESET}"]
        for r in results:
            local = r["server"] in configured or r["server"] in upstream
            avg = f"{r['avg']:.0f}ms" if r["avg"] is not None else "-"
            mn = f"{r['min']:.0f}ms" if r["min"] is not None else "-"
            pct = 100 * r["ok"] // r["total"]
            color = Colors.GREEN if pct >= 90 else Colors.YELLOW if pct > 0 else Colors.RED
            tag = KNOWN_DNS.get(r["server"], "your network" if local else "")
            lines.append(f"{color}{r['server']:<17}{Colors.RESET}{tag:<12}{avg:>8}{mn:>8}{pct:>8}%")
        UI.print_box("DNS Benchmark", lines, Colors.GREEN)
        best = [r["server"] for r in results if r["ok"] >= r["total"] * 0.9][:2]
        if best:
            UI.print_status(f"Fastest reliable: {', '.join(best)}. Apply with: netrescue.py --repair --fix set_dns "
                            f"--dns {','.join(best)}", "success")
        else:
            UI.print_status("No DNS server answered reliably - UDP/53 may be blocked.", "error")
        return 0 if best else 1

    # ---- MTU --------------------------------------------------------------------

    def mtu_probe(self, host: Optional[str] = None) -> int:
        host = host or self.cfg.ping_targets[0]
        with Spinner(f"Probing path MTU to {host}..."):
            path = probe_path_mtu(self.runner, host)
        ifaces = collect_interfaces()
        mtus = {n: i["mtu"] for n, i in ifaces.items() if i["state"] == "UP" and i["kind"] in UPLINK_KINDS}
        if path is None:
            UI.print_status(f"Could not determine the path MTU to {host} (ICMP blocked or host unreachable).", "error")
            return 1
        UI.print_status(f"Path MTU to {host}: {Colors.BOLD}{path}{Colors.RESET}   interface MTU: {mtus or 'n/a'}", "info")
        bad = {n: m for n, m in mtus.items() if m and m > path}
        if bad:
            UI.print_status(f"{', '.join(bad)} exceed(s) the path MTU: large packets will be dropped. "
                            f"Fix with: netrescue.py --repair --fix fix_mtu  (or: ip link set dev <if> mtu {path})",
                            "warning")
            return 1
        UI.print_status("Interface MTU is compatible with the path.", "success")
        return 0

    # ---- traceroute -------------------------------------------------------------

    def traceroute(self, host: str) -> int:
        if self.runner.have("traceroute"):
            cmd = ["traceroute", "-n", "-w", "2", "-q", "1", "-m", "20", host]
        elif self.runner.have("tracepath"):
            cmd = ["tracepath", "-n", host]
        elif self.runner.have("mtr"):
            cmd = ["mtr", "-rn", "-c", "3", host]
        else:
            UI.print_status("Install traceroute, tracepath or mtr to use this tool.", "error")
            return 1
        with Spinner(f"Tracing route to {host}..."):
            res = self.runner.run(cmd, timeout=120)
        lines = [ln for ln in (res.out or res.err).splitlines() if ln.strip()]
        UI.print_box(f"Route to {host}", lines[:40] or ["(no output)"], Colors.BLUE)
        return 0 if res.ok else 1

    # ---- port check -------------------------------------------------------------

    def port_check(self, spec: str) -> int:
        host, _, port_s = spec.rpartition(":")
        if not host or not port_s.isdigit():
            UI.print_status("Usage: --port-check HOST:PORT   (e.g. example.com:443)", "error")
            return 2
        port = int(port_s)
        lines = []
        ok_all = True
        try:
            ipaddress.ip_address(host.strip("[]"))
            ip, host = host.strip("[]"), host.strip("[]")
            lines.append(f"{Colors.GREEN}{Symbols.CHECK}{Colors.RESET} Address: {ip}")
        except ValueError:
            ok, ms, err = system_resolve(host, 5.0)
            if not ok:
                UI.print_box(f"Port check {spec}", [f"{Colors.RED}{Symbols.CROSS}{Colors.RESET} DNS lookup failed: "
                                                    f"{err or 'timeout'}"], Colors.RED)
                return 1
            ip = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)[0][4][0]
            lines.append(f"{Colors.GREEN}{Symbols.CHECK}{Colors.RESET} DNS: {host} -> {ip} ({ms:.0f} ms)")
        r = tcp_probe(ip, port, 4.0)
        ok_all &= r.ok
        lines.append(f"{Colors.GREEN + Symbols.CHECK if r.ok else Colors.RED + Symbols.CROSS}{Colors.RESET} "
                     f"TCP connect {port}: {'open, ' + format(r.ms, '.0f') + ' ms' if r.ok else r.detail}")
        if r.ok and port in (443, 8443, 993, 995, 465):
            t = tls_probe(ip, host if not host.replace('.', '').isdigit() else host, port, 4.0)
            lines.append(f"{Colors.GREEN + Symbols.CHECK if t.ok else Colors.YELLOW + Symbols.WARN}{Colors.RESET} "
                         f"TLS: {'handshake and certificate OK' if t.ok else t.detail[:60]}")
        UI.print_box(f"Port check {spec}", lines, Colors.GREEN if ok_all else Colors.RED)
        return 0 if ok_all else 1

    # ---- wifi -------------------------------------------------------------------

    def wifi_scan(self) -> int:
        if not self.runner.have("nmcli"):
            UI.print_status("Wi-Fi scan needs NetworkManager's nmcli.", "error")
            return 1
        with Spinner("Scanning for Wi-Fi networks..."):
            res = self.runner.run(["nmcli", "-f", "IN-USE,SSID,CHAN,SIGNAL,SECURITY", "device", "wifi", "list",
                                   "--rescan", "yes"], timeout=40)
        lines = [ln for ln in res.out.splitlines() if ln.strip()]
        if not lines:
            UI.print_status(res.err.strip() or "No Wi-Fi networks found (no adapter, or radio is off).", "warning")
            return 1
        UI.print_box("Wi-Fi networks", lines[:20], Colors.MAGENTA)
        chans: Dict[str, int] = {}
        for ln in lines[1:]:
            m = re.search(r"\s(\d{1,3})\s+\d{1,3}\s", ln)
            if m:
                chans[m.group(1)] = chans.get(m.group(1), 0) + 1
        crowded = [c for c, n in chans.items() if n >= 4]
        if crowded:
            UI.print_status(f"Channel(s) {', '.join(crowded)} are crowded (4+ networks) - consider switching "
                            "your router to a quieter channel.", "info")
        return 0

    # ---- monitor ----------------------------------------------------------------

    def monitor(self, interval: float = 5.0, duration: Optional[float] = None, auto_heal: bool = False,
                log_path: Optional[str] = None, heal: Optional[Callable[[], None]] = None) -> int:
        UI.heading(f"{Symbols.SEARCH}  Connectivity monitor  (every {interval:g}s, Ctrl-C to stop)")
        start = time.time()
        checks = up_checks = bad_streak = 0
        outages: List[Dict[str, Any]] = []
        current: Optional[Dict[str, Any]] = None
        last_heal = 0.0
        log_fh = open(log_path, "a") if log_path else None
        try:
            while True:
                t0 = time.time()
                h = self.repair.quick_health()
                checks += 1
                up = h.level >= 4
                stamp = datetime.datetime.now().strftime("%H:%M:%S")
                marks = " ".join(f"{k}{Colors.GREEN + Symbols.CHECK if h.detail.get(k) else Colors.RED + Symbols.CROSS}"
                                 f"{Colors.RESET}" for k in LEVEL_KEYS)
                state = (f"{Colors.GREEN}OK{Colors.RESET}" if h.level >= 5 else
                         f"{Colors.YELLOW}DNS DEGRADED{Colors.RESET}" if h.level == 4 else
                         f"{Colors.RED}DOWN ({h.name}){Colors.RESET}")
                print(f"{Colors.DIM}{stamp}{Colors.RESET}  {marks}  {state}")
                if up:
                    up_checks += 1
                    bad_streak = 0
                    if current:
                        current["end"] = time.time()
                        current["seconds"] = round(current["end"] - current["start"], 1)
                        outages.append(current)
                        print(f"{Colors.GREEN}{Symbols.CHECK} Recovered after {human_duration(current['seconds'])}{Colors.RESET}")
                        current = None
                else:
                    bad_streak += 1
                    if current is None:
                        current = {"start": time.time(), "level": h.name}
                if log_fh:
                    log_fh.write(json.dumps({"time": now_iso(), "level": h.level, "detail": h.detail}) + "\n")
                    log_fh.flush()
                if auto_heal and heal and bad_streak >= 3 and time.time() - last_heal > 300 and check_root():
                    UI.print_status("Outage persists - running automatic repair...", "warning")
                    last_heal = time.time()
                    try:
                        heal()
                    except Exception as exc:
                        self.logger.exception("auto-heal failed")
                        UI.print_status(f"Auto-heal failed: {exc}", "error")
                    bad_streak = 0
                if duration is not None and time.time() - start >= duration:
                    break
                time.sleep(max(0.0, interval - (time.time() - t0)))
        except KeyboardInterrupt:
            print()
        finally:
            if log_fh:
                log_fh.close()
        if current:
            current["seconds"] = round(time.time() - current["start"], 1)
            current["ongoing"] = True
            outages.append(current)
        total = time.time() - start
        pct = 100.0 * up_checks / checks if checks else 0.0
        lines = [f"Duration: {human_duration(total)}   Checks: {checks}   Availability: {pct:.1f}%",
                 f"Outages: {len(outages)}"]
        for o in outages[:8]:
            when = datetime.datetime.fromtimestamp(o["start"]).strftime("%H:%M:%S")
            lines.append(f"  {when}  {human_duration(o['seconds'])}  ({o['level']})"
                         + ("  [still down]" if o.get("ongoing") else ""))
        UI.print_box("Monitor Summary", lines, Colors.GREEN if not outages else Colors.YELLOW)
        return 0 if not outages else 1


# ============================================================================
# APPLICATION CONTROLLER
# ============================================================================

LAYER_EXPLAIN = {
    "link": "Your computer is not physically (or wirelessly) connected to a network.",
    "ip": "You are connected, but nobody gave this computer an address (DHCP did not answer).",
    "gateway": "You have an address, but your router does not answer.",
    "internet": "Your router answers, but nothing beyond it does - the break is upstream of this computer.",
    "dns": "The internet works, but names like example.com cannot be turned into addresses.",
    "web": "Raw connectivity works, but secure web connections fail (portal, proxy or wrong clock).",
}


class NetRescue:
    """Application controller shared by the CLI, the menu and the wizard."""

    def __init__(self, args: argparse.Namespace):
        self.args = args
        self.cfg = Config.load(Path(args.config) if getattr(args, "config", None) else None)
        if getattr(args, "no_public_ip", False):
            self.cfg.public_ip_lookup = False
        self.logger = setup_logging(getattr(args, "log", None), getattr(args, "verbose", False), self.cfg.log_keep)
        self.dry_run = bool(getattr(args, "dry_run", False))
        self.runner = Runner(self.logger, self.dry_run)
        self.svc = ServiceManager(self.runner)
        self.backups = BackupManager(self.logger, self.runner, self.svc, keep=self.cfg.backup_keep)
        dns = [s.strip() for s in (getattr(args, "dns", None) or "").split(",") if s.strip()]
        fixes = [s.strip() for s in (getattr(args, "fix", None) or "").split(",") if s.strip()]
        self.opts = RepairOptions(
            yes=bool(getattr(args, "yes", False)), force=bool(getattr(args, "force", False)),
            no_watchdog=bool(getattr(args, "no_watchdog", False)), no_backup=bool(getattr(args, "no_backup", False)),
            watchdog_timeout=getattr(args, "watchdog_timeout", None) or self.cfg.watchdog_timeout,
            interface=getattr(args, "interface", None), dns=dns,
            reset_firewall=bool(getattr(args, "reset_firewall", False)), explicit_fixes=fixes)
        self.diagnostic = NetworkDiagnostic(self.logger, self.runner, self.cfg, self.svc)
        self.repair = NetworkRepair(self.logger, self.runner, self.cfg, self.svc, self.dry_run, self.backups, self.opts)
        self.tools = NetTools(self.logger, self.runner, self.cfg, self.repair)
        self.last_diag: Optional[NetworkDiagnostics] = None

    # ---- helpers -----------------------------------------------------------------

    def need_root(self, what: str) -> bool:
        if check_root() or self.dry_run:
            return True
        print(f"\n{Colors.RED}{Symbols.CROSS} {what} requires root privileges.{Colors.RESET}\n"
              f"{Colors.YELLOW}Run: sudo python3 {Path(sys.argv[0]).name} ...   "
              f"(add --dry-run to preview without root){Colors.RESET}\n")
        return False

    def diagnose(self, show: bool = True, fast: Optional[bool] = None) -> NetworkDiagnostics:
        fast = bool(getattr(self.args, "fast", False)) if fast is None else fast
        self.last_diag = self.diagnostic.run_full_diagnostic(show_progress=show, fast=fast)
        return self.last_diag

    def write_output(self, diag: NetworkDiagnostics, path: str, fmt: Optional[str] = None) -> None:
        fmt = fmt or format_from_filename(path)
        fmt = "json" if fmt == "text" else fmt
        text = render_report(diag, fmt, redact=bool(getattr(self.args, "redact", False)))
        Path(path).write_text(text)
        with contextlib.suppress(OSError):
            os.chmod(path, 0o600)
        UI.print_status(f"Report saved to {path} ({fmt})", "success")

    # ---- commands ------------------------------------------------------------------

    def cmd_diagnose(self) -> int:
        fmt = getattr(self.args, "format", None)
        out = getattr(self.args, "output", None)
        to_stdout = fmt in ("json", "md", "html") and not out
        real_stdout = sys.stdout
        if to_stdout:
            sys.stdout = sys.stderr           # keep stdout clean for the machine-readable report
        try:
            diag = self.diagnose(show=not to_stdout)
            if not to_stdout:
                print_report(diag, verbose=bool(getattr(self.args, "verbose", False)))
        finally:
            sys.stdout = real_stdout
        if to_stdout:
            print(render_report(diag, fmt, redact=bool(getattr(self.args, "redact", False))))
        if out:
            self.write_output(diag, out, fmt if fmt not in (None, "text") else None)
        return 0 if getattr(self.args, "exit_zero", False) else diag.exit_code()

    def cmd_check(self) -> int:
        return self.tools.quick_check()

    def _repair_flow(self, mode: str) -> int:
        if not self.need_root("Repair"):
            return 1
        diag = self.diagnose(show=True)
        if getattr(self.args, "output", None):
            self.write_output(diag, self.args.output)
        try:
            with ProcessLock():
                return self.repair.run(diag, mode)
        except RuntimeError as exc:
            UI.print_status(str(exc), "error")
            return 1

    def cmd_repair(self) -> int:
        return self._repair_flow("standard")

    def cmd_deep_repair(self) -> int:
        return self._repair_flow("deep")

    def cmd_fix(self) -> int:
        return self._repair_flow("standard")

    def cmd_reset(self) -> int:
        if not self.need_root("Network reset"):
            return 1
        diag = self.diagnose(show=True)
        try:
            with ProcessLock():
                ok = self.repair.reset_network(diag, with_firewall=self.opts.reset_firewall)
        except RuntimeError as exc:
            UI.print_status(str(exc), "error")
            return 1
        print(f"\n{Colors.GREEN + Symbols.SUCCESS + ' Network reset completed' if ok else Colors.RED + Symbols.FAILURE + ' Network reset did not complete'}"
              f"{Colors.RESET}\n")
        return 0 if ok else 1

    def cmd_list_fixes(self) -> int:
        lines = []
        for spec in sorted(FIXES.values(), key=lambda s: s.order):
            lines.append(f"{Colors.WHITE}{spec.id:<26}{Colors.RESET}{RISK_COLOR[spec.risk]()}{spec.risk:<7}{Colors.RESET}"
                         f"{Colors.DIM}{spec.tier:<9}{Colors.RESET}{spec.title}")
        UI.print_box("Available fixes  (use: --repair --fix id1,id2)", lines, Colors.CYAN, 100)
        return 0

    # backups
    def cmd_backup(self) -> int:
        if not self.need_root("Backup"):
            return 1
        path = self.backups.create_backup()
        print(f"Restore later with: sudo python3 {Path(sys.argv[0]).name} --restore {path.name}")
        return 0

    def print_backups(self) -> int:
        backups = self.backups.list_backups()
        if not backups:
            UI.print_status(f"No backups found in {self.backups.backup_root}", "warning")
            return 0
        lines = []
        for i, b in enumerate(backups, 1):
            m = self.backups.read_manifest(b) or {}
            ok, problems = self.backups.verify(b)
            lines.append(f"{Colors.CYAN}[{i}]{Colors.RESET} {Colors.WHITE}{b.name}{Colors.RESET} "
                         f"{(Colors.GREEN + 'verified') if ok else (Colors.RED + 'CORRUPT')}{Colors.RESET}")
            lines.append(f"    {Colors.DIM}{m.get('created', '?')}  host={m.get('hostname', '?')}  "
                         f"files={len(m.get('files', []))}{Colors.RESET}")
        UI.print_box("Available Backups", lines, Colors.GREEN)
        return 0

    def cmd_list_backups(self) -> int:
        return self.print_backups()

    def cmd_verify_backup(self) -> int:
        b = self.backups.resolve(self.args.verify_backup)
        if not b:
            UI.print_status("Backup not found", "error")
            return 1
        ok, problems = self.backups.verify(b)
        UI.print_status(f"{b.name}: " + ("integrity OK" if ok else "PROBLEMS: " + "; ".join(problems)),
                        "success" if ok else "error")
        return 0 if ok else 1

    def cmd_restore(self) -> int:
        if not self.need_root("Restore"):
            return 1
        b = self.backups.resolve(self.args.restore)
        if not b:
            UI.print_status("No such backup. Use --list-backups.", "error")
            return 1
        UI.print_status(f"Restoring from {b.name}", "info")
        if not self.dry_run and not UI.confirm("This overwrites current network configuration files. Continue?",
                                               default=False):
            return 130
        try:
            with ProcessLock():
                ok = self.backups.restore(b, dry_run=self.dry_run, force=self.opts.force)
        except RuntimeError as exc:
            UI.print_status(str(exc), "error")
            return 1
        if ok and not self.dry_run:
            level = self.repair.wait_health(4, 25).level
            UI.print_status(f"After restore: {LEVEL_NAMES[level]}", "success" if level >= 4 else "warning")
        return 0 if ok else 1

    def cmd_prune_backups(self) -> int:
        keep = self.args.prune_backups
        n = self.backups.prune(keep)
        UI.print_status(f"Removed {n} old backup(s); kept the newest {keep}", "success")
        return 0

    # tools
    def cmd_dns_benchmark(self) -> int:
        return self.tools.dns_benchmark()

    def cmd_mtu_probe(self) -> int:
        return self.tools.mtu_probe(self.args.mtu_probe if self.args.mtu_probe != "auto" else None)

    def cmd_traceroute(self) -> int:
        return self.tools.traceroute(self.args.traceroute)

    def cmd_port_check(self) -> int:
        return self.tools.port_check(self.args.port_check)

    def cmd_wifi_scan(self) -> int:
        return self.tools.wifi_scan()

    def _heal_once(self) -> None:
        diag = self.diagnose(show=False, fast=True)
        saved = UI.assume_yes
        UI.assume_yes = True
        try:
            with ProcessLock():
                self.repair.executed = []
                self.repair.run(diag, "standard")
        finally:
            UI.assume_yes = saved

    def cmd_monitor(self) -> int:
        return self.tools.monitor(self.args.interval, self.args.duration, self.args.auto_heal,
                                  getattr(self.args, "monitor_log", None), self._heal_once)

    # wizard = the friendly guided flow
    def cmd_wizard(self) -> int:
        return SimpleMenu(self).fix_internet(wizard=True)

    def _repair_with(self, diag: NetworkDiagnostics, mode: str) -> int:
        try:
            with ProcessLock():
                return self.repair.run(diag, mode)
        except RuntimeError as exc:
            UI.print_status(str(exc), "error")
            return 1


# ============================================================================
# INTERACTIVE MENU
# ============================================================================

class InteractiveMenu:
    def __init__(self, app: NetRescue):
        self.app = app
        self.running = True

    def _dry_label(self) -> str:
        return f"{Colors.YELLOW}ON{Colors.RESET}" if self.app.runner.dry_run else "off"

    def show_main_menu(self) -> None:
        while self.running:
            UI.clear_screen()
            UI.print_banner()
            print(f"  {Colors.DIM}System: {socket.gethostname()} | {distro_pretty()} | "
                  f"{'root' if check_root() else 'NOT root (read-only mode)'}{Colors.RESET}\n")
            UI.print_menu("Advanced Menu", [
                ("1", "🔍 Full Network Diagnostics"),
                ("2", "⚡ Quick Health Check"),
                ("3", "🔧 Smart Repair (targeted)"),
                ("4", "🛠  Deep Repair (escalating)"),
                ("5", "🚀 Complete Network Reset"),
                ("6", "💾 Backup & Restore"),
                ("7", "🧰 Network Tools"),
                ("8", "🎓 Guided Wizard"),
                ("9", "📚 Help & Documentation"),
                ("d", f"Dry-run mode: {self._dry_label()}"),
                ("0", "Back / Exit"),
            ], Colors.CYAN)
            try:
                choice = UI.prompt_input("Select an option", "1").lower()
            except KeyboardInterrupt:
                choice = "0"
            try:
                if choice == "1":
                    self.run_diagnostics()
                elif choice == "2":
                    self.app.cmd_check()
                    UI.pause()
                elif choice == "3":
                    self.app._repair_flow("standard")
                    UI.pause()
                elif choice == "4":
                    self.app._repair_flow("deep")
                    UI.pause()
                elif choice == "5":
                    self.app.cmd_reset()
                    UI.pause()
                elif choice == "6":
                    self.backup_menu()
                elif choice == "7":
                    self.tools_menu()
                elif choice == "8":
                    self.app.cmd_wizard()
                    UI.pause()
                elif choice == "9":
                    self.show_help()
                elif choice == "d":
                    self.app.runner.dry_run = self.app.repair.dry_run = self.app.dry_run = not self.app.runner.dry_run
                elif choice == "0":
                    self.running = False
                    print(f"\n{Colors.GREEN}Thank you for using NetRescue!{Colors.RESET}\n")
                else:
                    UI.print_status("Invalid option", "error")
                    time.sleep(1)
            except KeyboardInterrupt:
                print(f"\n{Colors.YELLOW}Interrupted.{Colors.RESET}")
                time.sleep(1)

    def run_diagnostics(self) -> None:
        UI.clear_screen()
        UI.print_banner()
        diag = self.app.diagnose(show=True)
        print_report(diag)
        if UI.confirm("Save this report to a file?", default=False, assume_yes_ok=False):
            path = UI.prompt_input("Filename (.json / .md / .html)", "/tmp/netrescue_report.html")
            try:
                self.app.write_output(diag, path)
            except OSError as exc:
                UI.print_status(f"Could not write report: {exc}", "error")
        UI.pause()

    def backup_menu(self) -> None:
        while True:
            UI.clear_screen()
            UI.print_banner()
            UI.print_menu("Backup & Restore", [("1", "List backups"), ("2", "Create backup now"),
                                                ("3", "Restore from backup"), ("4", "Verify a backup"),
                                                ("5", "Delete old backups"), ("0", "Back")], Colors.GREEN)
            choice = UI.prompt_input("Select an option", "0")
            if choice == "1":
                self.app.print_backups()
            elif choice == "2":
                self.app.cmd_backup()
            elif choice in ("3", "4"):
                self.app.print_backups()
                ident = UI.prompt_input("Backup number or name (latest)", "latest")
                if choice == "3":
                    self.app.args.restore = ident
                    self.app.cmd_restore()
                else:
                    self.app.args.verify_backup = ident
                    self.app.cmd_verify_backup()
            elif choice == "5":
                keep = UI.prompt_input("How many of the newest backups to keep?", "5")
                if keep.isdigit():
                    self.app.args.prune_backups = int(keep)
                    self.app.cmd_prune_backups()
            elif choice == "0":
                return
            UI.pause()

    def tools_menu(self) -> None:
        while True:
            UI.clear_screen()
            UI.print_banner()
            UI.print_menu("Network Tools", [
                ("1", "DNS benchmark (find the fastest reliable resolver)"), ("2", "Path MTU probe"),
                ("3", "Traceroute"), ("4", "Port / TLS check"), ("5", "Wi-Fi scan"),
                ("6", "Monitor connection (log outages)"), ("0", "Back")], Colors.MAGENTA)
            choice = UI.prompt_input("Select an option", "0")
            t = self.app.tools
            try:
                if choice == "1":
                    t.dns_benchmark()
                elif choice == "2":
                    t.mtu_probe(UI.prompt_input("Target", self.app.cfg.ping_targets[0]))
                elif choice == "3":
                    t.traceroute(UI.prompt_input("Host", "1.1.1.1"))
                elif choice == "4":
                    t.port_check(UI.prompt_input("host:port", "example.com:443"))
                elif choice == "5":
                    t.wifi_scan()
                elif choice == "6":
                    secs = UI.prompt_input("Run for how many seconds? (blank = until Ctrl-C)", "")
                    t.monitor(5.0, float(secs) if secs.isdigit() else None, False, None, None)
                elif choice == "0":
                    return
            except KeyboardInterrupt:
                print()
            UI.pause()

    def show_help(self) -> None:
        UI.clear_screen()
        UI.print_banner()
        lines = [
            f"{Colors.BOLD}Full Diagnostics{Colors.RESET}",
            "Tests link, IP, gateway, internet, DNS and web access, then names",
            "the first broken layer. Makes no changes.",
            "",
            f"{Colors.BOLD}Smart Repair{Colors.RESET}",
            "Plans only the fixes your problems call for, shows the exact",
            "commands, re-tests after every step and undoes steps that hurt.",
            "",
            f"{Colors.BOLD}Deep Repair{Colors.RESET}",
            "Smart repair, then escalates (manager reset, driver reload)",
            "only while the connection is still broken.",
            "",
            f"{Colors.BOLD}Complete Network Reset{Colors.RESET}",
            f"{Colors.RED}DESTRUCTIVE.{Colors.RESET} Rebuilds the network stack. Backup + watchdog protect you.",
            "",
            f"{Colors.BOLD}Safety net{Colors.RESET}",
            "Backups are checksummed. A watchdog process restores the backup",
            "by itself if the network does not come back after a change.",
        ]
        UI.print_box("Help & Documentation", lines, Colors.BLUE)
        print(f"\n{Colors.CYAN}Tips:{Colors.RESET}")
        print(f"  {Symbols.BULLET} Toggle dry-run with [d] to preview any repair")
        print(f"  {Symbols.BULLET} Logs: {LOG_DIR}    Backups: {BACKUP_DIR}")
        print(f"  {Symbols.BULLET} CLI help: python3 netrescue.py --help")
        UI.pause()


# ============================================================================
# SIMPLE MODE - the default screen for people who just want their internet back
# ============================================================================

SIMPLE_LAYER = {
    "link": "Connected to your network (Wi-Fi or cable)",
    "ip": "Received an address from your router",
    "gateway": "Your router is answering",
    "internet": "Your router has internet access",
    "dns": "Website names work (like google.com)",
    "web": "Secure websites can be opened",
}
PLAIN_LEVEL = ["no network connection found", "connected, but the router gave no address",
               "your computer can't reach the router", "your router has no internet"]
ROUTER_RESTART = ("Unplug your modem AND router for 30 seconds. Plug the modem in first, wait about 2 minutes, "
                  "then plug in the router.")


def simple_advice(diag: NetworkDiagnostics) -> Tuple[str, List[str]]:
    """Plain-language headline and next steps for a diagnosis (no command-line jargon)."""
    v = diag.verdict
    code = v.code if v else "unknown"
    if code == "healthy":
        return ("Your internet connection looks healthy.",
                ["If one website or app doesn't work, the problem is with that site or app, not your connection.",
                 "If everything feels slow, restart your router (unplug it for 30 seconds)."])
    if code == "link":
        return ("Your computer isn't connected to your network.",
                ["Make sure Wi-Fi is switched on and airplane mode is off (try the Wi-Fi key on your keyboard).",
                 "If you use a cable, check that both ends are firmly plugged in.",
                 "Check that your router is powered on with its lights lit."])
    if code == "ip":
        return ("Your computer is connected, but your router didn't give it an address.",
                [ROUTER_RESTART, "Then run the automatic fix again."])
    if code == "gateway":
        return ("Your computer can't reach your router.",
                ["Make sure you are connected to the right Wi-Fi network.",
                 "Move closer to the router, or try a network cable.", ROUTER_RESTART])
    if code == "upstream":
        return ("Your router works, but it has no internet. The problem is outside your computer.",
                [ROUTER_RESTART,
                 "Test a phone on the same Wi-Fi (switch its mobile data off). If it has no internet either, "
                 "the fault is with your internet provider.",
                 "If it's still down, call your internet provider - their service may be out.",
                 "Changing settings on this computer won't help, so I won't touch anything."])
    if code == "local":
        return ("Something on this computer is blocking the internet.",
                ["A firewall or VPN on this computer is probably in the way. If you use a VPN, switch it off and "
                 "test again."])
    if code == "dns":
        if v.local_fix_likely:
            return ("Your internet works, but website names can't be looked up.",
                    ["This can usually be fixed on this computer: run the automatic fix."])
        return ("Your internet works, but website names can't be looked up.",
                ["This network seems to block name lookups. Try a different network (for example your phone's "
                 "hotspot), or ask whoever runs this network."])
    if code == "web":
        if diag.internet_status.get("captive_portal"):
            return ("This network wants you to sign in first.",
                    ["Open a web browser and go to http://neverssl.com",
                     "A sign-in page should appear. Complete it, then test again."])
        if (diag.internet_status.get("tls") or {}).get("kind") == "clock":
            return ("Your computer's clock is wrong, which breaks secure websites.",
                    ["Run the automatic fix - it will correct the clock."])
        return ("Basic internet works, but secure websites fail.",
                ["Check whether a proxy or VPN is set up on this computer.",
                 "Try another network (like your phone's hotspot) to see if this network is the cause."])
    return ("I couldn't pin down the cause.",
            ["Choose 'Find out what's wrong' and save the report so you can send it to someone who can help."])


class SimpleMenu:
    """Numbered, jargon-free menus. Press Enter to accept the recommended choice."""

    def __init__(self, app: "NetRescue"):
        self.app = app
        self.repair = app.repair
        self.repair.plain_labels = True

    # ---- building blocks -------------------------------------------------------

    def status(self) -> Health:
        with Spinner("Checking your internet connection..."):
            h = self.repair.quick_health()
        if h.level >= 5:
            color, icon, text = Colors.GREEN, Symbols.CHECK, "Your internet is working."
        elif h.level == 4:
            color, icon, text = Colors.YELLOW, Symbols.WARN, "You're online, but website names aren't working (some sites won't open)."
        else:
            color, icon, text = Colors.RED, Symbols.CROSS, f"Your internet is NOT working ({PLAIN_LEVEL[min(h.level, 3)]})."
        UI.print_box("Your internet right now", [f"{color}{icon}{Colors.RESET} {Colors.BOLD}{text}{Colors.RESET}"], color)
        return h

    def show_ladder(self, diag: NetworkDiagnostics) -> None:
        lines = [f"{LAYER_ICON[l.status]()}{Colors.RESET} {SIMPLE_LAYER[l.id]}" for l in diag.layers]
        UI.print_box("What I checked", lines, Colors.CYAN)

    def show_advice(self, diag: NetworkDiagnostics) -> None:
        headline, steps = simple_advice(diag)
        print(f"\n{Colors.BOLD}{headline}{Colors.RESET}")
        for n, step in enumerate(steps, 1):
            wrapped = wrap_text(step, UI.width() - 8)
            print(f"  {Colors.YELLOW}{n}.{Colors.RESET} {wrapped[0]}")
            for line in wrapped[1:]:
                print(f"     {line}")

    def scan(self) -> NetworkDiagnostics:
        with Spinner("Testing your connection - this takes about 15 seconds..."):
            return self.app.diagnose(show=False)

    def ensure_root(self, action: str) -> bool:
        """Get administrator rights without making the user know what 'sudo' is."""
        if check_root() or self.app.dry_run:
            return True
        print(f"\n{Colors.BOLD}To do this I need administrator permission.{Colors.RESET}")
        choice = UI.choose([("1", "Give permission (you'll be asked for your computer password)"),
                            ("2", "Only look - don't change anything"), ("0", "Cancel")], default="1")
        if choice == "1":
            self.elevate(action)
        return False

    def elevate(self, action: str) -> None:
        sudo = shutil.which("sudo")
        if not sudo:
            UI.print_status("I can't ask for permission on this system. Open a terminal, type  su -  and then run "
                            f"python3 {Path(sys.argv[0]).name} again.", "error")
            return
        args, skip = [], False
        for a in sys.argv[1:]:
            if skip:
                skip = False
            elif a == "--then":
                skip = True
            else:
                args.append(a)
        print(f"{Colors.DIM}Restarting with administrator permission...{Colors.RESET}")
        os.execvp(sudo, [sudo, sys.executable, os.path.abspath(sys.argv[0])] + args + ["--then", action])

    def save_report(self, diag: NetworkDiagnostics) -> None:
        home = Path.home()
        sudo_user = os.environ.get("SUDO_USER")
        if sudo_user:
            with contextlib.suppress(Exception):
                import pwd
                home = Path(pwd.getpwnam(sudo_user).pw_dir)
        path = home / "netrescue-report.html"
        try:
            path.write_text(render_report(diag, "html", redact=True))
            if sudo_user:
                with contextlib.suppress(Exception):
                    import pwd
                    pw = pwd.getpwnam(sudo_user)
                    os.chown(path, pw.pw_uid, pw.pw_gid)
            UI.print_status(f"Saved: {path}  (private details like your public IP are hidden, so it's safe to share)",
                            "success")
        except OSError as exc:
            UI.print_status(f"Couldn't save the report: {exc}", "error")

    # ---- the main flows ---------------------------------------------------------

    def fix_internet(self, wizard: bool = False) -> int:
        if not self.ensure_root("fix"):
            if check_root() or self.app.dry_run:
                return 1
            return self.find_problem()          # user chose "only look"
        diag = self.scan()
        self.show_ladder(diag)
        self.show_advice(diag)
        code = diag.verdict.code
        if code == "healthy":
            UI.pause()
            return 0
        if code in ("upstream", "gateway"):
            ans = UI.choose([("1", "Yes, they work fine"), ("2", "No, they have no internet either"),
                             ("3", "I don't know / I have no other device")], default="3",
                            header="Do your phone or other devices on the SAME Wi-Fi/cable have internet?")
            if ans == "2":
                print(f"\n{Colors.YELLOW}Then the problem is almost certainly your router or internet provider, "
                      f"not this computer. Follow the steps above - changing settings here won't help.{Colors.RESET}")
                UI.pause()
                return 1
            if ans == "1":
                self.repair.opts.force = True       # the user knows something the tool can't: the router is fine
        plan, optional, notes = self.repair.build_plan(diag)
        if not plan:
            print(f"\n{Colors.YELLOW}I don't have an automatic fix for this one - please follow the steps above."
                  f"{Colors.RESET}")
            if UI.choose([("1", "Save a report I can send to someone for help"), ("0", "Back")], default="0") == "1":
                self.save_report(diag)
            UI.pause()
            return 1
        lines = [f"{Colors.BOLD}{n}.{Colors.RESET} {PLAIN_FIX.get(p.fix.id, p.fix.title)}" for n, p in enumerate(plan, 1)]
        UI.print_box("I can try to fix this", lines, Colors.YELLOW)
        print(f"{Colors.DIM}I save a copy of your current settings first, and I undo any step that makes things "
              f"worse.{Colors.RESET}")
        choice = UI.choose([("1", "Yes, fix it now"), ("2", "Show me the technical details first"), ("0", "No, go back")],
                           default="1")
        if choice == "2":
            self.repair.print_plan(plan, optional, notes)
            choice = UI.choose([("1", "Go ahead and fix it"), ("0", "Cancel")], default="1")
        if choice != "1":
            return 130
        print()
        report = self.repair.apply_plan(plan)
        self.repair.finalize(report)
        if report.level_after < 4 and not self.app.dry_run:
            print(f"\n{Colors.YELLOW}Not fixed yet.{Colors.RESET}")
            if UI.choose([("1", "Try stronger fixes (about a minute, still safe)"), ("0", "Stop here")],
                         default="1") == "1":
                self.repair._escalate(diag, report)
                self.repair.finalize(report)
        return self.show_result(report, diag)

    def show_result(self, report: RepairReport, diag: NetworkDiagnostics) -> int:
        print()
        if self.app.dry_run:
            UI.print_box("Test run finished", ["Nothing was changed - this only showed what I would do."], Colors.YELLOW)
            UI.pause()
            return 0
        if report.level_after >= 5:
            UI.print_box("All done", [f"{Colors.GREEN}{Symbols.SUCCESS} Your internet is working again!{Colors.RESET}",
                                      "Your old settings are saved. If anything looks wrong, choose",
                                      "'Undo' in the main menu."], Colors.GREEN)
            code = 0
        elif report.level_after == 4:
            UI.print_box("Almost there", [f"{Colors.YELLOW}You're online, but website names still don't work.{Colors.RESET}",
                                          "Some sites may not open. Try restarting your router."], Colors.YELLOW)
            code = 1
        else:
            UI.print_box("Still not working", [f"{Colors.RED}I couldn't fix it from this computer.{Colors.RESET}",
                                               "Your settings are back to how they were before I started."], Colors.RED)
            code = 1
        if code:
            self.show_advice(diag)
            if UI.choose([("1", "Save a report I can send to someone for help"), ("0", "Back")], default="0") == "1":
                self.save_report(diag)
        UI.pause()
        return code

    def find_problem(self) -> int:
        diag = self.scan()
        self.show_ladder(diag)
        self.show_advice(diag)
        choice = UI.choose([("1", "Save a report I can send to someone for help"),
                            ("2", "Show the full technical report"), ("0", "Back")], default="0")
        if choice == "1":
            self.save_report(diag)
        elif choice == "2":
            print_report(diag)
        UI.pause()
        return diag.exit_code()

    def test_again(self) -> None:
        self.status()
        UI.pause()

    def undo(self) -> int:
        backups = self.app.backups.list_backups()
        if not backups:
            UI.print_status("Nothing to undo yet - I only change settings after saving a copy of them.", "info")
            UI.pause()
            return 0
        shown = backups[:5]
        options = []
        for i, b in enumerate(shown, 1):
            m = re.match(r"backup_(\d{8})_(\d{6})(?:_(.+))?", b.name)
            when = b.name
            if m:
                with contextlib.suppress(ValueError):
                    when = datetime.datetime.strptime(m.group(1) + m.group(2), "%Y%m%d%H%M%S").strftime("%d %b %Y, %H:%M")
            why = " (saved just before a restore)" if m and m.group(3) == "pre-restore" else ""
            options.append((str(i), f"Settings saved on {when}{why}"))
        options.append(("0", "Back"))
        choice = UI.choose(options, default="1", header="Go back to which saved settings?")
        if choice == "0":
            return 0
        if not self.ensure_root("undo"):
            return 1
        b = shown[int(choice) - 1]
        if not UI.confirm("This puts your network settings back to how they were then. Continue?", default=True,
                          assume_yes_ok=False):
            return 130
        ok = self.app.backups.restore(b, dry_run=self.app.dry_run, force=self.repair.opts.force)
        if ok and not self.app.dry_run:
            level = self.repair.wait_health(4, 25).level
            UI.print_status("Settings restored." + (" Your internet is working." if level >= 4 else
                                                    " Your internet still isn't working."),
                            "success" if level >= 4 else "warning")
        UI.pause()
        return 0 if ok else 1

    # ---- main screen -------------------------------------------------------------

    def run(self, start: Optional[str] = None) -> None:
        if start == "fix":
            self.fix_internet()
        elif start == "undo":
            self.undo()
        elif start == "diagnose":
            self.find_problem()
        while True:
            UI.clear_screen()
            UI.print_banner()
            h = self.status()
            options = [("1", f"{Symbols.WRENCH} Fix my internet automatically"),
                       ("2", f"{Symbols.SEARCH} Find out what's wrong (changes nothing)"),
                       ("3", f"{Symbols.NETWORK} Test my internet again"),
                       ("4", f"{Symbols.BACKUP} Undo - go back to my earlier settings"),
                       ("5", f"{Symbols.GEAR} More options (advanced)"),
                       ("0", "Exit")]
            choice = UI.choose(options, default="1" if h.level < 5 else "0", header="What would you like to do?")
            try:
                if choice == "1":
                    self.fix_internet()
                elif choice == "2":
                    self.find_problem()
                elif choice == "3":
                    continue
                elif choice == "4":
                    self.undo()
                elif choice == "5":
                    InteractiveMenu(self.app).show_main_menu()
                else:
                    print(f"\n{Colors.GREEN}Goodbye!{Colors.RESET}\n")
                    return
            except KeyboardInterrupt:
                print(f"\n{Colors.YELLOW}Stopped.{Colors.RESET}")


# ============================================================================
# COMMAND LINE
# ============================================================================

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netrescue",
        description="NetRescue - layered Linux network diagnosis and safe repair.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  sudo netrescue.py                         interactive menu
  netrescue.py --check                      3-second health check (exit 0/1/2)
  netrescue.py --diagnose                   full report (root gives more detail)
  netrescue.py --diagnose --format json     machine-readable report on stdout
  netrescue.py --diagnose --output r.html   save an HTML report (--redact hides IPs/MACs/SSIDs)
  sudo netrescue.py --repair --dry-run      show exactly what would be done
  sudo netrescue.py --repair                targeted repair with automatic rollback
  sudo netrescue.py --repair --fix set_dns --dns 1.1.1.1,9.9.9.9
  sudo netrescue.py --deep-repair           escalate only while still broken
  sudo netrescue.py --restore latest        restore the newest backup
  netrescue.py --monitor --duration 600     watch for outages for 10 minutes
  netrescue.py --dns-benchmark              find the fastest reliable DNS server

Exit codes (diagnose/check): 0 healthy, 1 warnings/degraded, 2 critical/down.
""")
    ops = parser.add_argument_group("operations (choose one)")
    g = ops.add_mutually_exclusive_group()
    g.add_argument("--diagnose", action="store_true", help="full layered diagnosis (no changes)")
    g.add_argument("--check", action="store_true", help="quick health check")
    g.add_argument("--repair", action="store_true", help="smart repair: only the fixes your problems need")
    g.add_argument("--deep-repair", action="store_true", help="repair + escalation ladder while still broken")
    g.add_argument("--reset-network", action="store_true", help="rebuild the network stack (DESTRUCTIVE)")
    g.add_argument("--wizard", action="store_true", help="guided troubleshooting")
    g.add_argument("--monitor", action="store_true", help="watch connectivity and log outages")
    g.add_argument("--backup", action="store_true", help="create a backup now")
    g.add_argument("--list-backups", action="store_true", help="list backups")
    g.add_argument("--restore", nargs="?", const="latest", metavar="ID", help="restore a backup (default: latest)")
    g.add_argument("--verify-backup", nargs="?", const="latest", metavar="ID", help="verify backup checksums")
    g.add_argument("--prune-backups", nargs="?", const=5, type=int, metavar="N", help="keep only the newest N backups")
    g.add_argument("--list-fixes", action="store_true", help="list available fixes")
    g.add_argument("--dns-benchmark", action="store_true", help="rank DNS servers by speed and reliability")
    g.add_argument("--mtu-probe", nargs="?", const="auto", metavar="HOST", help="discover the path MTU")
    g.add_argument("--traceroute", metavar="HOST", help="trace the route to HOST")
    g.add_argument("--port-check", metavar="HOST:PORT", help="test DNS/TCP/TLS to a service")
    g.add_argument("--wifi-scan", action="store_true", help="list nearby Wi-Fi networks")
    g.add_argument("--version", action="store_true", help="show version")

    opt = parser.add_argument_group("options")
    opt.add_argument("--dry-run", action="store_true", help="simulate: show every command, change nothing")
    opt.add_argument("-y", "--yes", action="store_true", help="answer yes to routine confirmations")
    opt.add_argument("--force", action="store_true", help="skip safety refusals and typed confirmations")
    opt.add_argument("--fix", metavar="ID[,ID]", help="apply specific fixes (see --list-fixes)")
    opt.add_argument("--dns", metavar="IP[,IP]", help="preferred DNS servers for the set_dns fix")
    opt.add_argument("--interface", metavar="IF", help="limit repairs to one interface")
    opt.add_argument("--reset-firewall", action="store_true", help="also flush the firewall (INSECURE)")
    opt.add_argument("--no-backup", action="store_true", help="do not create a backup first (not recommended)")
    opt.add_argument("--no-watchdog", action="store_true", help="do not arm the auto-restore watchdog")
    opt.add_argument("--watchdog-timeout", type=int, metavar="SEC", help="watchdog delay (default 90)")
    opt.add_argument("--fast", action="store_true", help="skip slow probes (MTU, kernel log, IPv6)")
    opt.add_argument("--no-public-ip", action="store_true", help="do not look up the public IP address")
    opt.add_argument("--format", choices=["text", "json", "md", "html"], help="report format (json/md/html go to stdout)")
    opt.add_argument("--json", dest="format", action="store_const", const="json", help="shortcut for --format json")
    opt.add_argument("--output", metavar="FILE", help="save the report to FILE (.json .md .html)")
    opt.add_argument("--redact", action="store_true", help="mask public IP, MACs, hostname, SSIDs in reports")
    opt.add_argument("--exit-zero", action="store_true", help="always exit 0 after --diagnose")
    opt.add_argument("--interval", type=float, default=5.0, metavar="SEC", help="monitor interval (default 5)")
    opt.add_argument("--duration", type=float, metavar="SEC", help="monitor duration (default: until Ctrl-C)")
    opt.add_argument("--auto-heal", action="store_true", help="monitor: run a repair when an outage persists")
    opt.add_argument("--monitor-log", metavar="FILE", help="monitor: append JSON lines to FILE")
    opt.add_argument("--config", metavar="FILE", help=f"config file (default {DEFAULT_CONFIG_PATH})")
    opt.add_argument("--log", metavar="FILE", help="custom log file path")
    opt.add_argument("--menu", choices=["simple", "advanced"], help="interactive menu style (default: simple)")
    opt.add_argument("--then", choices=["fix", "undo", "diagnose"], help=argparse.SUPPRESS)
    opt.add_argument("--no-color", action="store_true", help="disable colors")
    opt.add_argument("-q", "--quiet", action="store_true", help="less output")
    opt.add_argument("-v", "--verbose", action="store_true", help="more detail / debug logging")
    return parser


OPERATIONS = [
    ("diagnose", "cmd_diagnose"), ("check", "cmd_check"), ("repair", "cmd_repair"),
    ("deep_repair", "cmd_deep_repair"), ("reset_network", "cmd_reset"), ("wizard", "cmd_wizard"),
    ("monitor", "cmd_monitor"), ("backup", "cmd_backup"), ("list_backups", "cmd_list_backups"),
    ("restore", "cmd_restore"), ("verify_backup", "cmd_verify_backup"), ("prune_backups", "cmd_prune_backups"),
    ("list_fixes", "cmd_list_fixes"), ("dns_benchmark", "cmd_dns_benchmark"), ("mtu_probe", "cmd_mtu_probe"),
    ("traceroute", "cmd_traceroute"), ("port_check", "cmd_port_check"), ("wifi_scan", "cmd_wifi_scan"),
]


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.version:
        print(f"NetRescue {VERSION}")
        return 0
    if platform.system() != "Linux":
        print("NetRescue only supports Linux.", file=sys.stderr)
        return 2
    if args.no_color or os.environ.get("NO_COLOR") or (not sys.stdout.isatty() and not os.environ.get("FORCE_COLOR")):
        Colors.disable()
    if (getattr(sys.stdout, "encoding", None) or "").lower().replace("-", "") != "utf8":
        Symbols.use_ascii()
    UI.assume_yes = bool(args.yes)
    UI.quiet = bool(args.quiet)
    _ensure_sbin_in_path()

    chosen = [(name, method) for name, method in OPERATIONS
              if getattr(args, name) not in (None, False)]
    if args.fix and not chosen:
        chosen = [("repair", "cmd_fix")]
    app = NetRescue(args)
    try:
        if chosen:
            name, method = chosen[0]
            if args.fix and name in ("repair", "deep_repair"):
                method = "cmd_repair" if name == "repair" else method
            return int(getattr(app, method)() or 0)
        if not sys.stdin.isatty() and not (args.menu or args.then):
            parser.print_help()
            return 2
        if args.menu == "advanced":
            if not check_root():
                UI.print_status("Not running as root: diagnostics work, but repairs need sudo.", "warning")
            InteractiveMenu(app).show_main_menu()
        else:
            SimpleMenu(app).run(start=args.then)
        return 0
    except KeyboardInterrupt:
        print(f"\n\n{Colors.YELLOW}Operation cancelled by user{Colors.RESET}\n")
        return 130
    except BrokenPipeError:
        return 0
    except Exception as exc:
        print(f"\n{Colors.RED}{Symbols.CROSS} Unexpected error: {exc}{Colors.RESET}\n", file=sys.stderr)
        app.logger.exception("Unexpected error")
        return 1


if __name__ == "__main__":
    sys.exit(main())
