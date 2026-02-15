"""
Network Agent - Continuous network monitor and diagnostic tool.

Pings a public address at regular intervals. On packet loss, automatically
runs a traceroute to identify the point of failure in the network path.
"""

import subprocess
import re
import time
import sys
import signal
import logging
import getpass
import urllib.request
import urllib.parse
import http.cookiejar
from pathlib import Path
from datetime import datetime
from enum import Enum, auto


class State(Enum):
    MONITORING = auto()
    INVESTIGATING = auto()


# ── Configuration ────────────────────────────────────────────────────────────
TARGET = "google.com"
PING_INTERVAL_SEC = 2          # seconds between pings while monitoring
PING_TIMEOUT_MS = 3000         # ms before a single ping is considered lost
MAX_CONSECUTIVE_OK = 3         # successful pings after failure to return to MONITORING
TRACERT_MAX_HOPS = 30          # max hops for traceroute
TRACERT_TIMEOUT_MS = 5000      # timeout per hop in traceroute
RETRY_AFTER_INVESTIGATE = 10   # seconds to wait before resuming monitoring after investigation
REPORT_INTERVAL_SEC = 3600     # seconds between periodic summary reports (1 hour)

# Local infrastructure to probe during outages
ROUTER_IP = "192.168.101.1"    # cabled router (default gateway)
MODEM_IP = "192.168.100.1"     # modem / bridge between router and ISP
MODEM_URL = "http://192.168.100.1"  # modem web admin
MODEM_HTTP_TIMEOUT = 30        # seconds – modem is slow

# ── Paths ────────────────────────────────────────────────────────────────────
_SCRIPT_DIR = Path(__file__).resolve().parent
_LOG_DIR = _SCRIPT_DIR / "logs"


# ── File-logging setup ───────────────────────────────────────────────────────
def _setup_file_logger() -> logging.Logger:
    """Create a logger that appends to a daily log file in ./logs/."""
    _LOG_DIR.mkdir(exist_ok=True)
    log_file = _LOG_DIR / f"network_agent_{datetime.now():%Y-%m-%d}.log"
    logger = logging.getLogger("network_agent")
    logger.setLevel(logging.DEBUG)
    if not logger.handlers:
        fh = logging.FileHandler(log_file, encoding="utf-8")
        fh.setLevel(logging.DEBUG)
        fh.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s",
                                          datefmt="%Y-%m-%d %H:%M:%S"))
        logger.addHandler(fh)
    return logger


_file_logger: logging.Logger | None = None


# ── Helpers ──────────────────────────────────────────────────────────────────
def timestamp() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def log(msg: str, level: str = "INFO"):
    print(f"[{timestamp()}] [{level}] {msg}")
    if _file_logger:
        getattr(_file_logger, level.lower(), _file_logger.info)(msg)


def ping(target: str) -> bool:
    """Send a single ICMP ping. Returns True if the host replied."""
    try:
        result = subprocess.run(
            ["ping", "-n", "1", "-w", str(PING_TIMEOUT_MS), target],
            capture_output=True, text=True, timeout=PING_TIMEOUT_MS / 1000 + 5
        )
        # Windows ping returns 0 even on "Request timed out", so check output
        output = result.stdout
        if "Reply from" in output and "TTL=" in output:
            return True
        return False
    except (subprocess.TimeoutExpired, Exception):
        return False


def extract_rtt_ms(ping_output: str) -> int | None:
    """Pull the round-trip time in ms (as int) from a Windows ping reply line."""
    m = re.search(r"time[=<](\d+)ms", ping_output)
    return int(m.group(1)) if m else None


def ping_verbose(target: str) -> tuple[bool, int | None]:
    """Ping and return (success, rtt_ms)."""
    try:
        result = subprocess.run(
            ["ping", "-n", "1", "-w", str(PING_TIMEOUT_MS), target],
            capture_output=True, text=True, timeout=PING_TIMEOUT_MS / 1000 + 5
        )
        output = result.stdout
        if "Reply from" in output and "TTL=" in output:
            return True, extract_rtt_ms(output)
        return False, None
    except (subprocess.TimeoutExpired, Exception):
        return False, None


def ping_diagnostic(targets: list[str]) -> dict[str, bool]:
    """Ping a list of local infrastructure IPs and return reachability."""
    results = {}
    for t in targets:
        ok = ping(t)
        results[t] = ok
        status = "reachable" if ok else "UNREACHABLE"
        log(f"  Diagnostic ping → {t:<18}  {status}", "DIAG")
    return results


# ── Traceroute analysis ─────────────────────────────────────────────────────

def run_traceroute(target: str) -> list[dict]:
    """
    Run ``tracert`` and return a list of hop dicts:
        { "hop": int, "ip": str|None, "rtts": list[str], "timedout": bool }
    """
    log(f"Running traceroute to {target} (max {TRACERT_MAX_HOPS} hops) …", "DIAG")

    try:
        proc = subprocess.run(
            ["tracert", "-d", "-w", str(TRACERT_TIMEOUT_MS),
             "-h", str(TRACERT_MAX_HOPS), target],
            capture_output=True, text=True, timeout=TRACERT_MAX_HOPS * (TRACERT_TIMEOUT_MS / 1000 + 1) + 10
        )
        raw = proc.stdout
    except subprocess.TimeoutExpired:
        log("Traceroute process timed out.", "ERROR")
        return []

    hops: list[dict] = []
    # Typical line:   3    12 ms    11 ms    12 ms  192.168.1.1
    hop_re = re.compile(
        r"^\s*(\d+)"                          # hop number
        r"\s+([\d<]+\s*ms|\*)"                # rtt1
        r"\s+([\d<]+\s*ms|\*)"                # rtt2
        r"\s+([\d<]+\s*ms|\*)"                # rtt3
        r"\s+(\S+)?\s*$"                      # ip (may be absent for all-*)
    )
    for line in raw.splitlines():
        m = hop_re.match(line)
        if not m:
            # Try matching lines where all three probes timed out (no IP shown)
            m2 = re.match(r"^\s*(\d+)\s+(\*\s+)+.*$", line)
            if m2:
                hops.append({
                    "hop": int(m2.group(1)),
                    "ip": None,
                    "rtts": ["*", "*", "*"],
                    "timedout": True
                })
            continue
        hop_num = int(m.group(1))
        rtts = [m.group(2).strip(), m.group(3).strip(), m.group(4).strip()]
        ip = m.group(5)
        all_stars = all(r == "*" for r in rtts)
        hops.append({
            "hop": hop_num,
            "ip": ip,
            "rtts": rtts,
            "timedout": all_stars
        })

    return hops


def analyse_traceroute(hops: list[dict], target: str) -> None:
    """Pretty-print the traceroute and highlight the failure point."""
    if not hops:
        log("No traceroute data collected – the local network stack may be "
            "down or tracert is blocked.", "ERROR")
        return

    reached_target = False
    last_ok_hop = None
    first_fail_hop = None

    print()
    log("─── Traceroute results ───", "DIAG")
    print(f"  {'Hop':>4}  {'IP':<18} {'RTT 1':>9} {'RTT 2':>9} {'RTT 3':>9}  Status")
    print(f"  {'─'*4}  {'─'*18} {'─'*9} {'─'*9} {'─'*9}  {'─'*12}")

    for h in hops:
        ip_str = h["ip"] if h["ip"] else "* * *"
        status = ""
        if h["timedout"]:
            status = "  ⚠  TIMEOUT"
            if first_fail_hop is None:
                first_fail_hop = h
        else:
            last_ok_hop = h
            status = "  ✓"
            # Check if this hop is the target itself
            if h["ip"] and (h["ip"] == target or h["ip"] in _resolve(target)):
                reached_target = True
                status = "  ✓  TARGET REACHED"
        print(f"  {h['hop']:>4}  {ip_str:<18} {h['rtts'][0]:>9} {h['rtts'][1]:>9} {h['rtts'][2]:>9}{status}")

    print()

    if reached_target:
        log("Traceroute completed successfully – target is reachable now. "
            "The earlier packet loss may have been transient.", "DIAG")
        return

    # Determine failure narrative
    if first_fail_hop and last_ok_hop:
        log(
            f"Connection breaks AFTER hop {last_ok_hop['hop']} "
            f"({last_ok_hop['ip']}).",
            "DIAG"
        )
        log(
            f"Hop {first_fail_hop['hop']} is the first point that did NOT "
            f"respond. The problem likely lies between "
            f"{last_ok_hop['ip']} and the next network segment.",
            "DIAG"
        )
        _classify_failure(last_ok_hop, first_fail_hop)
    elif first_fail_hop and first_fail_hop["hop"] == 1:
        log("The FIRST hop (your default gateway) is not responding. "
            "Check your local router / modem or physical connection.", "DIAG")
    elif not any(h["timedout"] for h in hops):
        log("All hops responded but the target was not reached within "
            f"{TRACERT_MAX_HOPS} hops.", "DIAG")
    else:
        log("Could not determine a clear failure point.", "DIAG")


def _classify_failure(last_ok: dict, first_fail: dict):
    """Give the user a human-readable hint about where the issue is."""
    ip = last_ok.get("ip", "")
    if not ip:
        return

    if ip.startswith(("192.168.", "10.", "172.16.", "172.17.", "172.18.",
                       "172.19.", "172.2", "172.30.", "172.31.")):
        log("↳ The last responding hop is a PRIVATE address – the "
            "problem is likely within your local / ISP network.", "DIAG")
    else:
        log("↳ The last responding hop is a PUBLIC address – the "
            "problem is likely in the wider internet / upstream ISP.", "DIAG")


def _resolve(hostname: str) -> set[str]:
    """Best-effort DNS resolution to a set of IPs (used to match target)."""
    try:
        import socket
        infos = socket.getaddrinfo(hostname, None)
        return {info[4][0] for info in infos}
    except Exception:
        return set()


# ── Modem event-log scraper ──────────────────────────────────────────────────
# Netgear Nighthawk CM3000 – login, fetch event log, parse, classify.

_modem_password: str | None = None   # set at startup, kept in memory only
_modem_last_events: list[dict] = []  # cache of last-fetched events for dedup


def _modem_prompt_password() -> None:
    """Ask the user for the modem admin password (stored in memory only)."""
    global _modem_password
    pw = getpass.getpass("Enter modem admin password (leave blank to skip): ")
    _modem_password = pw if pw else None
    if _modem_password:
        log("Modem password saved (in memory only).", "INFO")
    else:
        log("Modem log scraping disabled (no password provided).", "INFO")


def _modem_fetch_event_log() -> list[dict]:
    """
    Login to the CM3000, fetch the event log page, parse events.
    Returns a list of dicts: {"time": str, "level": str, "text": str}
    sorted newest-first (as the modem provides them).
    """
    if not _modem_password:
        return []

    cookie_jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(cookie_jar)
    )

    try:
        # 1) GET login page → extract dynamic form action id
        req = urllib.request.Request(
            f"{MODEM_URL}/",
            headers={"User-Agent": "Mozilla/5.0"}
        )
        resp = opener.open(req, timeout=MODEM_HTTP_TIMEOUT)
        login_html = resp.read().decode("utf-8", errors="replace")

        m = re.search(r'action="(/goform/Login\?id=\d+)"', login_html)
        action_path = m.group(1) if m else "/goform/Login"

        # 2) POST login
        post_data = urllib.parse.urlencode({
            "loginName": "admin",
            "loginPassword": _modem_password,
        }).encode("utf-8")
        req = urllib.request.Request(
            f"{MODEM_URL}{action_path}",
            data=post_data,
            headers={
                "User-Agent": "Mozilla/5.0",
                "Content-Type": "application/x-www-form-urlencoded",
                "Referer": f"{MODEM_URL}/",
            },
            method="POST",
        )
        resp = opener.open(req, timeout=MODEM_HTTP_TIMEOUT)
        index_html = resp.read().decode("utf-8", errors="replace")

        if "loginPassword" in index_html:
            log("Modem login failed – wrong password?", "ERROR")
            return []

        # 3) Wait (modem is slow), then GET event log
        time.sleep(3)
        req = urllib.request.Request(
            f"{MODEM_URL}/eventLog.htm",
            headers={
                "User-Agent": "Mozilla/5.0",
                "Referer": f"{MODEM_URL}/index.htm",
            },
        )
        resp = opener.open(req, timeout=MODEM_HTTP_TIMEOUT)
        event_html = resp.read().decode("utf-8", errors="replace")

        # 4) Logout
        time.sleep(1)
        try:
            req = urllib.request.Request(
                f"{MODEM_URL}/Logout.htm",
                headers={"User-Agent": "Mozilla/5.0"},
            )
            opener.open(req, timeout=MODEM_HTTP_TIMEOUT)
        except Exception:
            pass  # non-critical

        # 5) Parse events from embedded XML in InitTagValue()
        return _modem_parse_events(event_html)

    except Exception as e:
        log(f"Modem log fetch failed: {e}", "ERROR")
        return []


def _modem_parse_events(html: str) -> list[dict]:
    """Extract event entries from the eventLog.htm page."""
    # The events are in a JS string inside InitTagValue():
    #   var xmlFormat = "<docsDevEventTable>...<\/docsDevEventTable>";
    m = re.search(
        r'var\s+xmlFormat\s*=\s*"(.*?)"\s*;',
        html,
        re.DOTALL,
    )
    if not m:
        log("Could not find event data in modem page.", "ERROR")
        return []

    raw_xml = m.group(1).replace("\\/", "/")  # unescape JS slashes

    events: list[dict] = []
    # Parse each <tr>…</tr> block
    for tr in re.finditer(
        r"<tr>\s*"
        r"<docsDevEvTime>(.*?)</docsDevEvTime>\s*"
        r"<docsDevEvLevel>(.*?)</docsDevEvLevel>\s*"
        r"<docsDevEvText>(.*?)</docsDevEvText>\s*"
        r"</tr>",
        raw_xml,
        re.DOTALL,
    ):
        events.append({
            "time": tr.group(1).strip(),
            "level": tr.group(2).strip(),
            "text": tr.group(3).strip(),
        })
    return events


# Critical event patterns we care about
_CRITICAL_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("T3_timeout",     re.compile(r"T3 time-?out", re.IGNORECASE)),
    ("T4_timeout",     re.compile(r"T4 time-?out", re.IGNORECASE)),
    ("DRW_violation",  re.compile(r"Dynamic Range Window violation", re.IGNORECASE)),
    ("DRW_power",      re.compile(r"CCAP Commanded Power", re.IGNORECASE)),
    ("ranging_fail",   re.compile(r"Unicast Maintenance Ranging.*No Response", re.IGNORECASE)),
    ("consecutive_T3", re.compile(r"consecutive T3", re.IGNORECASE)),
    ("sync_loss",      re.compile(r"SYNC Timing Synchronization failure", re.IGNORECASE)),
    ("MDD_timeout",    re.compile(r"MDD message timeout", re.IGNORECASE)),
]


def _modem_classify_events(events: list[dict]) -> dict[str, int]:
    """Count events by critical category. Returns {category: count}."""
    counts: dict[str, int] = {}
    for ev in events:
        for cat, pat in _CRITICAL_PATTERNS:
            if pat.search(ev["text"]):
                counts[cat] = counts.get(cat, 0) + 1
    return counts


def _modem_report_events(events: list[dict]) -> None:
    """
    Analyse and print modem event log findings.
    Only reports new events since the last fetch (by comparing timestamps).
    """
    global _modem_last_events

    if not events:
        log("  Modem log: fetch returned no events.", "REPORT")
        return

    # Determine which events are new since last check
    old_timestamps = {ev["time"] + ev["text"] for ev in _modem_last_events}
    new_events = [ev for ev in events
                  if ev["time"] + ev["text"] not in old_timestamps]

    _modem_last_events = events  # update cache

    # Classify ALL events (full picture) + NEW events
    all_counts = _modem_classify_events(events)
    new_counts = _modem_classify_events(new_events)

    total_crit = sum(all_counts.values())
    new_crit = sum(new_counts.values())

    log(f"  Modem log: {len(events)} events total, "
        f"{len(new_events)} new since last check", "REPORT")

    if total_crit:
        parts = [f"{cat}={cnt}" for cat, cnt in sorted(all_counts.items())]
        log(f"  Modem critical (all): {', '.join(parts)}", "REPORT")

    if new_crit:
        parts = [f"{cat}={cnt}" for cat, cnt in sorted(new_counts.items())]
        log(f"  ⚠ NEW modem critical: {', '.join(parts)}", "WARN")
        # Print the actual new critical events
        for ev in new_events:
            for cat, pat in _CRITICAL_PATTERNS:
                if pat.search(ev["text"]):
                    # Shorten the text by removing CM-MAC etc.
                    short = re.sub(r";CM-MAC=.*", "", ev["text"])
                    log(f"    {ev['time']}  [{ev['level']}]  {short}",
                        "WARN")
                    break
    elif not new_events:
        log("  Modem log: no new events.", "REPORT")
    else:
        log(f"  Modem log: {len(new_events)} new (all non-critical).",
            "REPORT")


# ── Main loop ────────────────────────────────────────────────────────────────
_running = True


def _handle_sigint(sig, frame):
    global _running
    print()
    log("Interrupted – shutting down.", "INFO")
    _running = False


def _rtt_summary(rtts: list[int]) -> str:
    """Format a list of RTT samples into avg/min/max text."""
    if not rtts:
        return "no replies"
    avg = sum(rtts) / len(rtts)
    return f"avg={avg:.0f}ms  min={min(rtts)}ms  max={max(rtts)}ms"


def _print_report(rtts: list[int], modem_rtts: list[int], modem_lost: int,
                  window_sent: int, window_lost: int,
                  total_sent: int, total_lost: int,
                  window_modem_down: int, window_upstream_fail: int,
                  total_modem_down: int, total_upstream_fail: int) -> None:
    """Print a periodic summary of the last reporting window."""
    if window_sent == 0:
        return
    loss_pct = (window_lost / window_sent) * 100
    total_loss_pct = (total_lost / total_sent) * 100 if total_sent else 0

    print()
    log("─── Hourly report ───", "REPORT")
    log(f"  Target :  sent={window_sent}  lost={window_lost}  "
        f"loss={loss_pct:.1f}%  |  {_rtt_summary(rtts)}", "REPORT")
    modem_loss_pct = (modem_lost / window_sent) * 100 if window_sent else 0
    log(f"  Modem  :  lost={modem_lost}  "
        f"loss={modem_loss_pct:.1f}%  |  {_rtt_summary(modem_rtts)}", "REPORT")
    crits = window_modem_down + window_upstream_fail
    log(f"  Critical:  modem_down={window_modem_down}  "
        f"upstream_fail={window_upstream_fail}  total_critical={crits}", "REPORT")
    log(f"  Session:  sent={total_sent}  lost={total_lost}  "
        f"loss={total_loss_pct:.1f}%  |  "
        f"modem_down={total_modem_down}  upstream_fail={total_upstream_fail}", "REPORT")
    print()


def main():
    global _file_logger
    signal.signal(signal.SIGINT, _handle_sigint)
    _file_logger = _setup_file_logger()

    state = State.MONITORING
    total_sent = 0
    total_lost = 0

    # Per-window accumulators (reset every REPORT_INTERVAL_SEC)
    window_sent = 0
    window_lost = 0
    window_rtts: list[int] = []
    window_modem_rtts: list[int] = []
    window_modem_lost = 0
    window_modem_down = 0       # modem unreachable during investigation
    window_upstream_fail = 0    # upstream (modem→ISP) failures
    total_modem_down = 0
    total_upstream_fail = 0
    last_report_time = time.monotonic()

    # Prompt for modem password
    _modem_prompt_password()

    print("=" * 62)
    print("  Network Agent  –  continuous connectivity monitor")
    print(f"  Target: {TARGET}")
    interval_label = (f"{REPORT_INTERVAL_SEC // 3600} hr" if REPORT_INTERVAL_SEC >= 3600
                      else f"{REPORT_INTERVAL_SEC // 60} min")
    modem_label = "ON" if _modem_password else "OFF"
    print(f"  Ping every {PING_INTERVAL_SEC}s  |  Report every "
          f"{interval_label}  |  Modem scrape: {modem_label}")
    print(f"  Ctrl+C to stop  |  Logs: {_LOG_DIR}")
    print("=" * 62)
    print()

    while _running:
        if state == State.MONITORING:
            ok, rtt_ms = ping_verbose(TARGET)
            total_sent += 1
            window_sent += 1

            if ok:
                if rtt_ms is not None:
                    window_rtts.append(rtt_ms)

                # Also ping modem to track its health
                modem_ok, modem_rtt = ping_verbose(MODEM_IP)
                if modem_ok and modem_rtt is not None:
                    window_modem_rtts.append(modem_rtt)
                elif not modem_ok:
                    window_modem_lost += 1
            else:
                total_lost += 1
                window_lost += 1
                loss_pct = (total_lost / total_sent) * 100
                log(f"Packet LOST to {TARGET}  "
                    f"[sent={total_sent} lost={total_lost} "
                    f"loss={loss_pct:.1f}%]", "WARN")

                # Transition to investigation
                state = State.INVESTIGATING
                log("Switching to INVESTIGATION state …", "WARN")
                continue

            # Periodic report
            now = time.monotonic()
            if now - last_report_time >= REPORT_INTERVAL_SEC:
                _print_report(window_rtts, window_modem_rtts, window_modem_lost,
                              window_sent, window_lost,
                              total_sent, total_lost,
                              window_modem_down, window_upstream_fail,
                              total_modem_down, total_upstream_fail)

                # Fetch & report modem event log
                if _modem_password:
                    log("Fetching modem event log …", "REPORT")
                    modem_events = _modem_fetch_event_log()
                    _modem_report_events(modem_events)

                window_sent = 0
                window_lost = 0
                window_rtts = []
                window_modem_rtts = []
                window_modem_lost = 0
                window_modem_down = 0
                window_upstream_fail = 0
                last_report_time = now

            time.sleep(PING_INTERVAL_SEC)

        elif state == State.INVESTIGATING:
            # Quick-probe local infrastructure first
            log("─── Local infrastructure check ───", "DIAG")
            diag = ping_diagnostic([ROUTER_IP, MODEM_IP])

            router_ok = diag.get(ROUTER_IP, False)
            modem_ok = diag.get(MODEM_IP, False)

            if not router_ok:
                log("Router is UNREACHABLE – problem is between this "
                    "PC and the router.", "WARN")
            elif not modem_ok:
                log("Router OK but modem is UNREACHABLE – problem is "
                    "between the router and the modem (cable / modem "
                    "crash).", "WARN")
                window_modem_down += 1
                total_modem_down += 1
            else:
                log("Router & modem both OK – problem is upstream "
                    "(modem → ISP).", "DIAG")
                window_upstream_fail += 1
                total_upstream_fail += 1

            hops = run_traceroute(TARGET)
            analyse_traceroute(hops, TARGET)

            # Cool-down before returning to monitoring
            log(f"Resuming monitoring in {RETRY_AFTER_INVESTIGATE}s …", "INFO")
            for _ in range(RETRY_AFTER_INVESTIGATE):
                if not _running:
                    break
                time.sleep(1)

            state = State.MONITORING

    # Final report for any remaining window data
    _print_report(window_rtts, window_modem_rtts, window_modem_lost,
                  window_sent, window_lost,
                  total_sent, total_lost,
                  window_modem_down, window_upstream_fail,
                  total_modem_down, total_upstream_fail)

    # Summary on exit
    print()
    loss_pct = (total_lost / total_sent * 100) if total_sent else 0
    log(f"Session summary: sent={total_sent}  lost={total_lost}  "
        f"loss={loss_pct:.1f}%", "INFO")


if __name__ == "__main__":
    main()
