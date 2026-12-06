"""Animated Rich Terminal UI (with plain-text fallback) and Tee output logger for SHINRA DroidX."""
from __future__ import annotations

import os
import random
import re
import shutil
import sys
import time
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path

from .__init__ import AUTHORS_MEMBERS, AUTHORS_TEAM, FEATURE_CATALOG, TAGLINE, TOOL_NAME, VERSION
from .config import fmt_size

try:
    from rich import box
    from rich.align import Align
    from rich.console import Console
    from rich.live import Live
    from rich.markup import escape
    from rich.panel import Panel
    from rich.progress import (
        BarColumn,
        MofNCompleteColumn,
        Progress,
        SpinnerColumn,
        TextColumn,
        TimeElapsedColumn,
    )
    from rich.rule import Rule
    from rich.table import Table
    from rich.text import Text

    HAVE_RICH = True
except ImportError:
    HAVE_RICH = False

ANSI_RE = re.compile(r"\033\[[0-9;]*m")

SCRAMBLE_CHARS = "!<>-_\\/[]{}=+*^?#%$01"

WORDMARK = [
    "  ███████╗██╗  ██╗██╗███╗   ██╗██████╗  █████╗     ██████╗ ██████╗  ██████╗ ██╗██████╗ ██╗  ██╗",
    "  ██╔════╝██║  ██║██║████╗  ██║██╔══██╗██╔══██╗    ██╔══██╗██╔══██╗██╔═══██╗██║██╔══██╗╚██╗██╔╝",
    "  ███████╗███████║██║██╔██╗ ██║██████╔╝███████║    ██║  ██║██████╔╝██║   ██║██║██║  ██║ ╚███╔╝ ",
    "  ╚════██║██╔══██║██║██║╚██╗██║██╔══██╗██╔══██║    ██║  ██║██╔══██╗██║   ██║██║██║  ██║ ██╔██╗ ",
    "  ███████║██║  ██║██║██║ ╚████║██║  ██║██║  ██║    ██████╔╝██║  ██║╚██████╔╝██║██████╔╝██╔╝ ██╗",
    "  ╚══════╝╚═╝  ╚═╝╚═╝╚═╝  ╚═══╝╚═╝  ╚═╝╚═╝  ╚═╝    ╚═════╝ ╚═╝  ╚═╝ ╚═════╝ ╚═╝╚═════╝ ╚═╝  ╚═╝",
]

COMPACT_LOGO = [
    "╔══════════════════════════════════════════════╗",
    "║   $ SHINRA DroidX  v" + VERSION + "                    ║",
    "║   ANDROID FORENSICS & MALWARE ANALYZER       ║",
    "╚══════════════════════════════════════════════╝",
]

VERDICTS = ("malicious", "suspicious", "undetected", "unknown", "failed", "unscanned")

VERDICT_STYLE = {
    "malicious": "bold red",
    "suspicious": "bold yellow",
    "undetected": "bold green",
    "unknown": "magenta",
    "failed": "red",
    "unscanned": "dim",
}

VERDICT_ICON = {
    "malicious": "✖",
    "suspicious": "▲",
    "undetected": "✓",
    "unknown": "?",
    "failed": "⊘",
    "unscanned": "·",
}

RISK_STYLES = {
    "CLEAN": "bold green",
    "SUSPICIOUS": "bold yellow",
    "MALICIOUS": "bold red",
    "CRITICAL": "bold white on red",
}

RISK_TAGS = {
    "CLEAN": "[ OK ]",
    "SUSPICIOUS": "[ ! ]",
    "MALICIOUS": "[ XX ]",
    "CRITICAL": "[!!!!]",
}

CATEGORY_STYLE = {
    "installed": "bright_red",
    "user": "bright_red",
    "system": "red",
    "uninstalled": "yellow",
    "default": "magenta",
}

ANSI = {
    "reset": "\033[0m",
    "bold": "\033[1m",
    "dim": "\033[2m",
    "cyan": "\033[96m",
    "blue": "\033[94m",
    "purple": "\033[95m",
    "magenta": "\033[95m",
    "green": "\033[92m",
    "yellow": "\033[93m",
    "red": "\033[91m",
    "white": "\033[97m",
    "gray": "\033[90m",
}


def init_windows_console():
    """Enable ANSI VT processing and UTF-8 output on Windows consoles."""
    if sys.platform == "win32":
        try:
            import ctypes
            k = ctypes.windll.kernel32
            k.SetConsoleMode(k.GetStdHandle(-11), 7)
        except Exception:
            pass
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


class Tee:
    """Mirror stdout to a plain-text file (or memory buffer) with ANSI escape codes stripped."""

    def __init__(self, path=None):
        import io
        self.path = path
        self.file = open(path, "w", encoding="utf-8") if path else io.StringIO()
        self.orig = sys.__stdout__

    def write(self, s):
        self.orig.write(s)
        try:
            self.file.write(ANSI_RE.sub("", s))
        except Exception:
            pass
        return len(s)

    def flush(self):
        for target in (self.orig, self.file):
            try:
                target.flush()
            except Exception:
                pass

    def isatty(self):
        try:
            return self.orig.isatty()
        except Exception:
            return False

    def header(self, cmdline: str):
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.file.write(
            f"{'═' * 76}\n"
            f" {TOOL_NAME} v{VERSION} — Malware Analysis & Forensic Report\n"
            f"{'─' * 76}\n"
            f" Generated : {ts}\n"
            f" Command   : {cmdline}\n"
            f"{'═' * 76}\n\n"
        )

    def getvalue(self) -> str:
        if hasattr(self.file, "getvalue"):
            return self.file.getvalue()
        try:
            self.file.flush()
            return Path(self.path).read_text(encoding="utf-8", errors="replace")
        except Exception:
            return ""

    def close(self):
        try:
            self.file.close()
        except Exception:
            pass


def _plain_color(text, style=None, enabled=True):
    if not enabled or not style:
        return str(text)
    prefix = "".join(ANSI.get(part, "") for part in style.split())
    return f"{prefix}{text}{ANSI['reset']}" if prefix else str(text)


class _PlainBar:
    def __init__(self, desc, total):
        self.desc, self.total, self.n = desc, max(total, 1), 0
        self.step = max(1, self.total // 10)

    def advance(self, n=1, note=None):
        self.n += n
        if self.n >= self.total or self.n % self.step == 0:
            suffix = f" ({note})" if note else ""
            print(f"  [{self.n}/{self.total}] {self.desc}{suffix}", flush=True)


class _RichBar:
    def __init__(self, prog, tid):
        self.p, self.tid = prog, tid

    def advance(self, n=1, note=None):
        if note is None:
            self.p.advance(self.tid, n)
        else:
            self.p.update(self.tid, advance=n, note=escape(str(note))[:42])


def _render_bar(value, total, width=26, fill="#", empty="-"):
    total = max(total, 1)
    filled = min(width, round(width * value / total))
    return fill * filled + empty * (width - filled)


class ShinraUI:
    def __init__(self, plain: bool = False, animate: bool = True):
        self.plain = plain
        self.rich = HAVE_RICH and not plain
        self.animate = animate and not plain and bool(getattr(sys.stdout, "isatty", lambda: False)())
        self.c = Console(highlight=False) if self.rich else None
        self.color = bool(getattr(sys.stdout, "isatty", lambda: False)()) and "NO_COLOR" not in os.environ
        self.box = box.ROUNDED if self.rich else None

    def clear(self):
        if self.rich and self.animate:
            self.c.clear()

    def intro_animation(self):
        """Animated dark-crimson hacker decrypt-scramble intro + boot sequence."""
        if not self.rich or not self.animate:
            self.banner(pulse=False)
            return

        width = shutil.get_terminal_size((110, 24)).columns
        lines = [
            ("================================================================", "dim red"),
            (f"  >_ {TOOL_NAME}  //  v{VERSION}  [CRIMSON OPERATOR EDITION]", "bold bright_red"),
            (f"  {TAGLINE}", "bold white"),
            (f"  TEAM {AUTHORS_TEAM.upper()} · {' · '.join(AUTHORS_MEMBERS)}", "bold red"),
            ("================================================================", "dim red"),
        ]
        max_len = max(len(t) for t, _ in lines)
        self.c.clear()
        with Live(console=self.c, refresh_per_second=30, transient=True) as live:
            for step in range(max_len + 8):
                grid = Table.grid()
                grid.add_column(justify="center")
                for text, style in lines:
                    revealed = max(0, min(len(text), step - 2))
                    chars = []
                    for i, ch in enumerate(text):
                        if ch == " " or i < revealed:
                            chars.append(ch)
                        else:
                            chars.append(random.choice(SCRAMBLE_CHARS))
                    grid.add_row(Text("".join(chars), style=style))
                live.update(Align.center(grid))
                time.sleep(0.022)

        boot_steps = [
            "initializing SHINRA DroidX crimson forensic kernel",
            "arming Hash Converter (SHA-256 + MD5 / on-device sha256sum)",
            "loading Hybrid ADB Root/Non-Root acquisition engine",
            "connecting Multi-Key + Proxy VirusTotal failover client",
            "system armed",
        ]
        pad = " " * max(0, (width - 66) // 2)
        for msg in boot_steps:
            self.c.print(f"{pad}[bold bright_red]>>[/] [dim]{msg}...[/]")
            time.sleep(0.07)
        time.sleep(0.14)

    def pulse_status(self, text: str = "SHINRA ENGINE ARMED", cycles: int = 10):
        """Smooth crimson radar-pulse indicator beneath the banner."""
        if not self.rich or not self.animate:
            return
        shades = ["bright_red", "red", "white", "bright_red", "dim red"]
        frames = ["◈", "◆", "◇", "◆"]
        with Live(console=self.c, refresh_per_second=14, transient=True) as live:
            for i in range(cycles):
                shade = shades[i % len(shades)]
                dot = frames[i % len(frames)]
                live.update(Align.center(Text(f"{dot}  {text}  {dot}", style=f"bold {shade}")))
                time.sleep(0.065)
        self.c.print(Align.center(Text(f"◈  {text}  ◈", style="bold bright_red")))

    def banner(self, subtitle: str | None = None, pulse: bool = True):
        """Render responsive dark-crimson hacker banner for SHINRA DroidX."""
        width = shutil.get_terminal_size((100, 24)).columns
        credit_line = f"By {AUTHORS_TEAM} ({' · '.join(AUTHORS_MEMBERS)})"
        if self.rich:
            split_idx = 50
            if width >= 98:
                for idx, line in enumerate(WORDMARK):
                    t = Text()
                    t.append(line[:split_idx], style="bold white" if idx % 2 == 0 else "bold bright_white")
                    t.append(line[split_idx:], style="bold bright_red" if idx % 2 == 0 else "bold red")
                    self.c.print(Align.center(t), crop=False, overflow="ignore")
            elif width >= 48:
                for idx, line in enumerate(WORDMARK):
                    left_part = line[:split_idx].strip()
                    self.c.print(
                        Align.center(Text(left_part, style="bold white" if idx % 2 == 0 else "bold bright_white")),
                        crop=False,
                        overflow="ignore",
                    )
                for idx, line in enumerate(WORDMARK):
                    right_part = line[split_idx:].strip()
                    self.c.print(
                        Align.center(Text(right_part, style="bold bright_red" if idx % 2 == 0 else "bold red")),
                        crop=False,
                        overflow="ignore",
                    )
            else:
                for i, line in enumerate(COMPACT_LOGO):
                    style = "bold bright_red" if i in (0, 3) else "bold white"
                    self.c.print(Align.center(Text(line, style=style)), crop=False, overflow="ignore")
            self.c.print(Align.center(Text(f"--[ {TAGLINE} | v{VERSION} ]--", style="bold bright_red")))
            self.c.print(Align.center(Text(credit_line, style="dim white")))
            if subtitle:
                self.c.print(Align.center(Text(subtitle, style="red")))
            if pulse:
                self.pulse_status()
            self.c.print()
        else:
            for line in COMPACT_LOGO:
                left = max(0, (width - len(line)) // 2)
                print((" " * left) + _plain_color(line, "bold red", self.color))
            sub = f"--[ {TAGLINE} | v{VERSION} ]--"
            left = max(0, (width - len(sub)) // 2)
            print((" " * left) + _plain_color(sub, "bold red", self.color))
            cleft = max(0, (width - len(credit_line)) // 2)
            print((" " * cleft) + _plain_color(credit_line, "dim white", self.color))
            if subtitle:
                print((" " * max(0, (width - len(subtitle)) // 2)) + subtitle)
            print()

    def _say(self, tag, style, msg):
        if self.rich:
            self.c.print(f"[{style}]{tag}[/] {escape(str(msg))}")
        else:
            print(
                f"{_plain_color(tag, style, self.color)} {msg}",
                file=sys.stderr if tag == "[x]" else sys.stdout,
                flush=True,
            )

    def info(self, m):
        self._say("[*]", "bold bright_red", m)

    def ok(self, m):
        self._say("[+]", "bold green", m)

    def warn(self, m):
        self._say("[!]", "bold yellow", m)

    def err(self, m):
        self._say("[x]", "bold red", m)

    @contextmanager
    def spinner(self, msg: str):
        if self.rich and self.animate:
            with self.c.status(f"[bold bright_red]{escape(msg)}...[/]", spinner="dots12") as st:
                yield st
        elif self.rich:
            self.c.print(f"[red]● {escape(msg)}...[/]")
            yield None
        else:
            print(f"● {msg}...", flush=True)
            yield None

    @contextmanager
    def progress(self, desc: str, total: int):
        if self.rich:
            p = Progress(
                SpinnerColumn("dots12", style="bright_red"),
                TextColumn("[bold bright_red]{task.description}"),
                BarColumn(bar_width=30, complete_style="bright_red", finished_style="red"),
                MofNCompleteColumn(),
                TimeElapsedColumn(),
                TextColumn("[dim]{task.fields[note]}"),
                console=self.c,
                transient=True,
            )
            with p:
                yield _RichBar(p, p.add_task(desc, total=max(total, 1), note=""))
        else:
            yield _PlainBar(desc, total)

    def rate_limit_countdown(self, wait_seconds: float, done: int, total: int, start_ts: float, hits: int):
        """Animated countdown alert showing Rest / Cooldown time between VirusTotal batches."""
        wait = max(1, int(round(wait_seconds)))
        elapsed = max(0.1, time.time() - start_ts)
        el_str = f"{elapsed:.0f}s" if elapsed < 60 else f"{elapsed // 60:.0f}m {elapsed % 60:.0f}s"
        rate = done / elapsed if done > 0 else 0
        eta = (total - done) / rate if rate > 0 else 0
        eta_str = f"{eta:.0f}s" if eta < 60 else f"{eta // 60:.0f}m {eta % 60:.0f}s"

        if self.rich and self.animate:
            with Live(console=self.c, refresh_per_second=4, transient=True) as live:
                for rem in range(wait, 0, -1):
                    bar = _render_bar(wait - rem, wait, width=28, fill="█", empty="░")
                    txt = Text()
                    txt.append("⚠ VT REST / COOLDOWN  ", style="bold bright_red")
                    txt.append(f"Resuming in {rem}s  ", style="bold yellow")
                    txt.append(f"[{bar}]  ", style="red")
                    txt.append(f"Elapsed {el_str} · {done}/{total} · ETA {eta_str} · Hits {hits}", style="dim")
                    live.update(Panel(Align.center(txt), border_style="bright_red", box=box.ROUNDED))
                    time.sleep(1)
        else:
            self.warn(
                f"Rest / Cooldown: waiting {wait}s (elapsed {el_str}, progress {done}/{total}, ETA {eta_str}, hits {hits})"
            )
            time.sleep(wait)

    # ---- Live Tree Scan Stream (from apk-forensic) ----
    def tree_app_start(self, serial: int, category: str, pkg: str):
        cat_st = CATEGORY_STYLE.get(category, "bright_red")
        if self.rich:
            self.c.print(
                f"[red]╭─[/] [dim]\\[{serial:03d}][/] "
                f"[bold {cat_st}]{category:<11}[/] [bold white]{escape(pkg)}[/]"
            )
        else:
            print(f"╭─ [{serial:03d}] {category:<11} {pkg}")

    def tree_apk_result(self, filename: str, verdict: str, mal: int, sus: int, total: int,
                        is_last: bool, cached: bool = False, err_code: str = ""):
        branch = "╰─" if is_last else "├─"
        label = filename if len(filename) <= 38 else filename[:35] + "..."
        ratio = f"{mal + sus}/{total}" if total else "—"
        icon = VERDICT_ICON.get(verdict, "?")
        st = VERDICT_STYLE.get(verdict, "white")
        if self.rich:
            extra = " [dim]·cache[/]" if cached else ""
            if err_code:
                extra += f" [dim]({escape(err_code)})[/]"
            self.c.print(
                f"[red]│[/]  [dim]{branch}[/] [white]{escape(label):<39}[/] "
                f"[{st}]{icon} {verdict.upper():<10}[/] [dim]\\[{ratio}][/]{extra}"
            )
        else:
            extra = " ·cache" if cached else ""
            if err_code:
                extra += f" ({err_code})"
            print(f"│  {branch} {label:<39} {icon} {verdict.upper():<10} [{ratio}]{extra}")

    def tree_app_end(self, overall_verdict: str):
        icon = VERDICT_ICON.get(overall_verdict, "?")
        st = VERDICT_STYLE.get(overall_verdict, "white")
        if self.rich:
            self.c.print(f"[red]╰─[/] [{st}]{icon} {overall_verdict.upper()}[/]\n")
        else:
            print(f"╰─ {icon} {overall_verdict.upper()}\n")

    def table(self, title, cols, rows, styles=None, nowrap=(), maxw=None):
        styles, maxw = styles or {}, maxw or {}
        if self.rich:
            t = Table(
                title=title,
                box=box.SIMPLE_HEAD,
                show_header=True,
                header_style="bold bright_red",
                padding=(0, 2),
                pad_edge=False,
            )
            for c in cols:
                t.add_column(
                    c,
                    overflow="ellipsis" if c in nowrap else "fold",
                    no_wrap=c in nowrap,
                    max_width=maxw.get(c),
                )
            for r in rows:
                cells = []
                for c, v in zip(cols, r):
                    value = escape(str(v))
                    style = styles.get((c, v)) or {
                        "#": "bold red",
                        "Package": "bold white",
                        "Version": "bold bright_red",
                        "Notes": "yellow",
                        "File": "white",
                        "Verdict": "bold magenta",
                        "Detections": "bold yellow",
                        "Category": "bold red",
                    }.get(c)
                    cells.append(f"[{style}]{value}[/]" if style else value)
                t.add_row(*cells)
            self.c.print()
            self.c.print(t)
            return

        print(f"\n=== {title} ===")
        print("  ".join(str(c) for c in cols))
        print("-" * 72)
        for r in rows:
            print("  ".join(str(v) for v in r))

    def display_file_report(self, report: dict, filepath, sha256: str, md5: str):
        """Render MR.R00t-inspired security dashboard for a local file/APK scan."""
        attrs = (report or {}).get("data", {}).get("attributes") or {}
        stats = attrs.get("last_analysis_stats") or {}
        total = sum(stats.values()) or 1
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        harmless = stats.get("harmless", 0) + stats.get("undetected", 0)

        if malicious >= 5:
            level = "CRITICAL"
        elif malicious > 0:
            level = "MALICIOUS"
        elif suspicious > 0:
            level = "SUSPICIOUS"
        else:
            level = "CLEAN"

        results = attrs.get("last_analysis_results") or {}
        flagged = [
            (eng, info.get("category"), info.get("result") or "-")
            for eng, info in results.items()
            if info.get("category") in ("malicious", "suspicious")
        ]
        flagged.sort(key=lambda x: (x[1] != "malicious", x[0].lower()))
        threat_label = (attrs.get("popular_threat_classification") or {}).get("suggested_threat_label")
        last_seen = attrs.get("last_analysis_date")
        last_str = datetime.fromtimestamp(last_seen).strftime("%Y-%m-%d %H:%M:%S") if last_seen else "Just now"

        if self.rich:
            self.c.print(Rule("[bold bright_red]SHINRA DroidX // SECURITY REPORT[/]", style="red"))
            info = Table(box=None, show_header=False, pad_edge=False)
            info.add_column(style="bold bright_red")
            info.add_column()
            info.add_row("File", filepath.name)
            info.add_row("Size", fmt_size(filepath.stat().st_size))
            info.add_row("Type", attrs.get("type_description", "Unknown"))
            info.add_row("SHA-256", sha256)
            info.add_row("MD5", md5)
            info.add_row("Last Scanned", last_str)
            self.c.print(Panel(info, title="File & Hash Converter Info", box=box.ROUNDED, border_style="red"))

            det = Table(box=None, show_header=False, pad_edge=False)
            det.add_column(style="bold", width=13)
            det.add_column()
            det.add_column(justify="right")
            det.add_row("[red]Malicious[/]", f"[red]{_render_bar(malicious, total, 28, '█', '░')}[/]", f"{malicious}/{total} ({round(100 * malicious / total)}%)")
            det.add_row("[yellow]Suspicious[/]", f"[yellow]{_render_bar(suspicious, total, 28, '█', '░')}[/]", f"{suspicious}/{total} ({round(100 * suspicious / total)}%)")
            det.add_row("[green]Clean/Undet[/]", f"[green]{_render_bar(harmless, total, 28, '█', '░')}[/]", f"{harmless}/{total} ({round(100 * harmless / total)}%)")
            self.c.print(Panel(det, title="Detection Ratio", box=box.ROUNDED, border_style="red"))

            tag = RISK_TAGS[level]
            badge = Align.center(Text(f" {tag}  {level}  {tag} ", style=RISK_STYLES[level]))
            self.c.print(Panel(badge, title="Risk Status", box=box.ROUNDED, border_style="red"))
            if threat_label and level != "CLEAN":
                self.c.print(Align.center(Text(f"Suggested Threat Label: {threat_label}", style="bold red")))

            if flagged:
                th = Table(box=box.SIMPLE_HEAD, border_style="red")
                th.add_column("Engine", style="bright_red")
                th.add_column("Category")
                th.add_column("Signature / Threat Name")
                for eng, cat, res in flagged[:20]:
                    cat_style = "red" if cat == "malicious" else "yellow"
                    th.add_row(eng, f"[{cat_style}]{cat}[/]", res)
                self.c.print(Panel(th, title="Threat Details", box=box.ROUNDED, border_style="red"))
                if len(flagged) > 20:
                    self.c.print(f"[dim]...and {len(flagged) - 20} more engines flagged this file.[/]")
            else:
                self.c.print(Panel("[bold green]No security vendor flagged this file.[/]", title="Threat Details", box=box.ROUNDED, border_style="green"))
            self.c.print(f"[dim]VirusTotal GUI: https://www.virustotal.com/gui/file/{sha256}[/]")
        else:
            print(f"\n=== SECURITY REPORT: {filepath.name} ===")
            print(f"SHA-256 : {sha256}")
            print(f"MD5     : {md5}")
            print(f"Risk    : {level} (Malicious {malicious}/{total}, Suspicious {suspicious}/{total})")
            if threat_label:
                print(f"Threat  : {threat_label}")
            for eng, cat, res in flagged[:15]:
                print(f"  - {eng} [{cat}]: {res}")

        return level, malicious, total

    def display_feature_catalog(self, vt_keys_count: int):
        """Show merged Common & Unique features + current API key readiness."""
        if self.rich:
            t = Table(title=f"{TOOL_NAME} — Merged Feature Architecture", box=box.ROUNDED, border_style="red")
            t.add_column("Type", style="bold bright_red", no_wrap=True)
            t.add_column("Feature", style="bold white")
            t.add_column("Origin", style="yellow", no_wrap=True)
            t.add_column("Capabilities")
            for item in FEATURE_CATALOG:
                t.add_row(item["kind"], item["feature"], item["source"], item["description"])
            self.c.print(t)
            key_msg = (
                f"[bold green]{vt_keys_count} VirusTotal API key(s) loaded[/] "
                f"(3 free starter keys included for first-time testing · add your own keys for heavy/ongoing scans)"
                if vt_keys_count
                else "[bold yellow]0 VirusTotal API keys configured[/] — paste keys into Settings or set VT_API_KEY env var."
            )
            self.c.print(Panel(key_msg, title="API Key Status", box=box.ROUNDED, border_style="red"))
        else:
            print(f"\n=== {TOOL_NAME} Feature Architecture ===")
            for item in FEATURE_CATALOG:
                print(f"[{item['kind']}] {item['feature']} ({item['source']}): {item['description']}")
            print(f"API Keys Loaded: {vt_keys_count}")

    def show_history(self, entries: list[dict]):
        if not entries:
            self.warn("No local file scan history recorded yet.")
            return
        rows = [
            (
                e.get("timestamp", "-"),
                e.get("file", "-"),
                (e.get("sha256", "")[:16] + "...") if e.get("sha256") else "-",
                e.get("risk", "-"),
                f"{e.get('malicious', 0)}/{e.get('total_engines', 0)}",
            )
            for e in entries[:25]
        ]
        styles = {}
        for r in rows:
            risk = r[3]
            if risk in ("MALICIOUS", "CRITICAL"):
                styles[("Risk", risk)] = "bold red"
            elif risk == "SUSPICIOUS":
                styles[("Risk", risk)] = "bold yellow"
            elif risk == "CLEAN":
                styles[("Risk", risk)] = "bold green"
        self.table("Local Scan History", ["Date", "File", "SHA-256", "Risk", "Detections"], rows, styles=styles)
