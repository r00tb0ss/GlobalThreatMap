#!/usr/bin/env python3
"""Global Threat Intel sensor agent (standalone, Python 3.8+, standard library only).

Runs on ANOTHER machine (a Pi, a VPS, a honeypot box) and pushes what that machine observes to your dashboard:
  * SSH login failures and UFW firewall blocks, read from the systemd journal (read-only, via journalctl)
  * optionally a Cowrie honeypot JSON log (--cowrie-log /home/cowrie/cowrie/var/log/cowrie/cowrie.json): failed
    logins, accepted logins, commands run, files downloaded/uploaded and tunnelling attempts, with their detail

Create the sensor in the dashboard (Settings > Sensors) to get its token, then:

    python3 gti-sensor-agent.py --url https://192.168.1.50 --token <id.secret>

Use --cafile root.crt if the dashboard uses the self-signed HTTPS certificate (sudo gti https cert), or
--insecure to skip verification on a trusted LAN. The token can also come from GTI_SENSOR_TOKEN or --token-file.
Only globally-routable source IPs are reported. Nothing is sent except: attacker IP, category, port, protocol, time and,
for honeypot events, the attacker's own input (credentials tried, command, URL/hash of a download), at most 200 characters.
New events are pushed within a few seconds; a heartbeat goes out every --interval seconds.
"""
import argparse
import calendar
import ipaddress
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request

AGENT_VERSION = "1.3"
MAX_BATCH = 500
MAX_BUFFER = 5000
MAX_JOURNAL_LINES = 5000
PUSH_GAP = 3            # seconds: pushes are at least this far apart (the server allows 120 per minute)
JOURNAL_EVERY = 10      # seconds between journal reads (the Cowrie log is checked every second)

_SSH = re.compile(
    r"(?:Failed (?:password|publickey|keyboard-interactive/pam)|Invalid user|authentication failure"
    r"|Connection closed by invalid user|Disconnected from invalid user|maximum authentication attempts)"
    r".*?(?:from|rhost=)\s*([0-9a-fA-F:.]+)")
_UFW = re.compile(r"\[UFW BLOCK\].*?\bSRC=(\S+).*?\bPROTO=(\w+)(?:.*?\bDPT=(\d+))?")


def norm_ip(text):
    try:
        ip = ipaddress.ip_address(text.strip())
    except (ValueError, AttributeError):
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return str(ip) if ip.is_global else None


def parse_line(ident, message):
    """Same rules as the dashboard's own local sensor (backend/gti/sensor.py)."""
    if not message:
        return None
    if ident in ("sshd", "sshd-session", "ssh"):
        m = _SSH.search(message)
        ip = norm_ip(m.group(1)) if m else None
        return {"ip": ip, "category": "ssh_bruteforce", "port": 22, "proto": "tcp"} if ip else None
    if "[UFW BLOCK]" in message:
        m = _UFW.search(message)
        ip = norm_ip(m.group(1)) if m else None
        if ip:
            port = int(m.group(3)) if m.group(3) else None
            return {"ip": ip, "category": "blocked_connection",
                    "port": port if port and 0 < port < 65536 else None, "proto": m.group(2).lower()}
    return None


def trusted(entry):
    """Reject lines a normal local user could forge with `logger -t sshd`: kernel lines, or sshd run as root."""
    return entry.get("_TRANSPORT") == "kernel" or entry.get("_UID") == "0"


def read_journal(cursor):
    cmd = ["journalctl", "-o", "json", "--no-pager", "-q", "-n", str(MAX_JOURNAL_LINES),
           "SYSLOG_IDENTIFIER=sshd", "+", "SYSLOG_IDENTIFIER=sshd-session", "+", "_TRANSPORT=kernel"]
    cmd += ["--after-cursor", cursor] if cursor else ["--since", "-2min"]
    out = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    if out.returncode not in (0, 1):
        raise RuntimeError("journalctl failed: " + out.stderr.strip()[:200])
    if out.returncode == 1 and not out.stdout.strip() and out.stderr.strip():
        # e.g. the saved cursor was rotated away: start over from a recent window instead of staying stuck
        log("journalctl: " + out.stderr.strip()[:150] + " (restarting from the last 2 minutes)")
        return [], None
    recs, last = [], cursor
    for line in out.stdout.splitlines():
        try:
            j = json.loads(line)
        except ValueError:
            continue
        last = j.get("__CURSOR", last)
        msg = j.get("MESSAGE")
        if isinstance(msg, list):
            msg = bytes(msg).decode("utf-8", "replace")
        if not trusted(j):
            continue
        r = parse_line(j.get("SYSLOG_IDENTIFIER") or j.get("_COMM") or "", msg)
        if r:
            try:
                r["ts"] = int(j.get("__REALTIME_TIMESTAMP", "0")) // 1_000_000
            except ValueError:
                continue
            recs.append(r)
    return recs, last


class CowrieTail:
    """Follows a Cowrie JSON-lines log and turns what attackers do into observations:
    failed login -> ssh_bruteforce or telnet_bruteforce (credentials as detail)      accepted login -> honeypot_access
    command typed -> honeypot_command                            file download/upload -> malware_download
    tunnel request -> proxy_abuse
    A bare connection without a login attempt is not reported (it is noise; scans without credentials)."""

    def __init__(self, path):
        self.path, self.inode, self.pos = path, None, None
        self.sessions = {}                  # Cowrie session id -> "ssh" | "telnet", learned from its connect event
        self.problem = None                 # last reported problem, so each one is logged once, not every cycle
        self.private = 0                    # attack events skipped because the source was not a public IP
        self.private_example = None

    def _status(self, problem):
        if problem != self.problem:
            if problem:
                log(f"WARNING: Cowrie log {self.path}: {problem}. Nothing from Cowrie is sent until this is fixed.")
            elif self.problem:
                log(f"Cowrie log {self.path} is readable again")
            self.problem = problem

    def read(self):
        try:
            st = os.stat(self.path)
        except FileNotFoundError:
            parent = os.path.dirname(self.path) or "."
            self._status("not found" + ("" if os.path.isdir(parent) else f" (the folder {parent} does not exist either)")
                         + "; check --cowrie-log (a Docker Cowrie writes inside its volume, see INSTALL.md)")
            return []
        except PermissionError:
            self._status("permission denied (this user cannot reach the file; see INSTALL.md, Remote sensors)")
            return []
        except OSError as e:
            self._status(f"cannot read it ({e.strerror or e})")
            return []
        first = self.inode is None
        if self.inode != st.st_ino or (self.pos is not None and st.st_size < self.pos):
            self.pos = 0 if self.inode is not None else st.st_size   # first start: only new lines; rotated: from top
            self.inode = st.st_ino
        recs = []
        try:
            with open(self.path, "rb") as f:
                f.seek(self.pos)
                data = f.read(4_000_000)
        except PermissionError:
            self._status("permission denied when opening it (it needs to be readable by this user)")
            return []
        except OSError as e:
            self._status(f"cannot read it ({e.strerror or e})")
            return []
        self._status(None)
        if first:
            log(f"following Cowrie log {self.path} from its current end (earlier entries are not sent)")
        end = data.rfind(b"\n") + 1                # only whole lines
        self.pos += end
        for line in data[:end].splitlines():
            r = self.parse(line.decode("utf-8", "replace"))
            if r:
                recs.append(r)
        return recs

    def take_private(self):
        """(count, example) of attack events skipped for a private source since the last call."""
        n, ex = self.private, self.private_example
        self.private, self.private_example = 0, None
        return n, ex

    @staticmethod
    def _s(j, key, limit=200):
        v = j.get(key)
        return v[:limit] if isinstance(v, str) else None

    def parse(self, line):
        try:
            j = json.loads(line)
        except ValueError:
            return None
        if not isinstance(j, dict):
            return None
        ev = j.get("eventid")
        if not isinstance(ev, str):
            return None
        ip = norm_ip(str(j.get("src_ip", "")))
        s = self._s
        sid = j.get("session") if isinstance(j.get("session"), str) else None
        if ev == "cowrie.session.connect":           # not reported itself, but tells us which service this session uses
            if sid:
                while len(self.sessions) >= 20000:          # bounded: forget the oldest sessions first
                    self.sessions.pop(next(iter(self.sessions)))
                self.sessions[sid] = "telnet" if str(j.get("protocol", "")).lower() == "telnet" else "ssh"
            return None
        if ev == "cowrie.session.closed":
            self.sessions.pop(sid, None)
            return None
        # Cowrie's own dst_port is its listening port (often 2222/2223 behind a redirect), so report the service's
        # standard port instead. A session whose connect event predates the agent's start is assumed to be SSH.
        proto = self.sessions.get(sid, "ssh")
        port = 23 if proto == "telnet" else 22
        cat, detail = None, None
        if ev == "cowrie.login.failed" or ev == "cowrie.login.success":
            cat = ("telnet_bruteforce" if proto == "telnet" else "ssh_bruteforce") if ev.endswith("failed") else "honeypot_access"
            detail = "%s / %s" % (s(j, "username", 60) or "?", s(j, "password", 100) or "?")
        elif ev == "cowrie.command.input":
            cat, detail = "honeypot_command", s(j, "input")
        elif ev.startswith("cowrie.session.file_download") or ev == "cowrie.session.file_upload":
            cat = "malware_download"
            what = s(j, "url", 120) or s(j, "filename", 120) or s(j, "outfile", 120) or "file"
            sha = s(j, "shasum", 64)
            detail = what + (" sha256:" + sha if sha else "") + (" (failed)" if ev.endswith(".failed") else "")
        elif ev in ("cowrie.direct-tcpip.request", "cowrie.direct-tcpip.data"):
            cat, detail = "proxy_abuse", "%s:%s" % (s(j, "dst_ip", 60) or "?", j.get("dst_port") if isinstance(j.get("dst_port"), int) else "?")
        if not cat or not detail:
            return None
        if not ip:                                   # an attack event from a private/LAN source: count it, say so later
            src = str(j.get("src_ip", ""))[:45]
            if src:
                self.private += 1
                self.private_example = src
            return None
        ts = int(time.time())
        try:
            if isinstance(j.get("timestamp"), str):
                ts = int(calendar.timegm(time.strptime(j["timestamp"][:19], "%Y-%m-%dT%H:%M:%S")))
        except (ValueError, OverflowError):
            pass
        return {"ip": ip, "category": cat, "port": port, "proto": "tcp", "ts": ts, "detail": detail}


def post(url, token, events, ctx, timeout=20):
    body = json.dumps({"version": AGENT_VERSION, "events": events}).encode()
    req = urllib.request.Request(url.rstrip("/") + "/api/sensors/ingest", data=body, method="POST", headers={
        "Authorization": "Bearer " + token, "Content-Type": "application/json", "User-Agent": "gti-sensor-agent/" + AGENT_VERSION})
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
        return json.loads(r.read(100_000) or b"{}")


def log(msg):
    print(time.strftime("%F %T"), msg, flush=True)


def journal_readable():
    """True if this user can read the system journal (sshd and kernel lines), not only its own user journal.
    PID 1 (systemd) always logs at boot, so an empty answer means the system journal is not visible."""
    try:
        out = subprocess.run(["journalctl", "-q", "-n", "1", "-o", "cat", "--no-pager", "_PID=1"],
                             capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return False
    return out.returncode == 0 and bool(out.stdout.strip())


def main(argv=None):
    ap = argparse.ArgumentParser(description="Push this machine's observations to a Global Threat Intel dashboard.")
    ap.add_argument("--url", required=True, help="dashboard address, e.g. https://192.168.1.50 or http://192.168.1.50:8080")
    ap.add_argument("--token", help="sensor token from Settings > Sensors (or env GTI_SENSOR_TOKEN)")
    ap.add_argument("--token-file", help="read the token from this file (keeps it out of the process list)")
    ap.add_argument("--interval", type=int, default=30, help="heartbeat interval in seconds (default 30); new events are pushed within seconds")
    ap.add_argument("--cafile", help="CA certificate to trust (sudo gti https cert on the dashboard)")
    ap.add_argument("--insecure", action="store_true", help="do not verify the dashboard's HTTPS certificate")
    ap.add_argument("--cowrie-log", help="also follow this Cowrie JSON log")
    ap.add_argument("--no-journal", action="store_true", help="do not read the systemd journal")
    ap.add_argument("--once", action="store_true", help="push one batch and exit (testing)")
    a = ap.parse_args(argv)
    try:
        os.nice(10)          # monitoring must never compete with the machine's real work
    except (OSError, AttributeError):
        pass
    token = a.token or os.environ.get("GTI_SENSOR_TOKEN", "")
    if a.token_file:
        token = open(a.token_file).read().strip()
    if not token or "." not in token:
        ap.error("a sensor token (id.secret) is required: --token, --token-file or GTI_SENSOR_TOKEN")
    if a.url.startswith("http://") and not re.match(r"http://(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|localhost)", a.url):
        log("WARNING: plain HTTP over a non-private address sends the token unencrypted; use HTTPS")
    use_journal = not a.no_journal and shutil.which("journalctl") is not None
    if not use_journal and not a.cowrie_log:
        ap.error("nothing to watch: journalctl not found (or --no-journal) and no --cowrie-log given")
    ctx = ssl.create_default_context(cafile=a.cafile) if a.cafile else ssl.create_default_context()
    if a.insecure:
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    cowrie = CowrieTail(a.cowrie_log) if a.cowrie_log else None
    cursor, buf, backoff = None, [], 0
    last_push, last_journal, next_ok = 0.0, 0.0, 0.0
    log(f"gti-sensor-agent {AGENT_VERSION} -> {a.url} (journal: {'on' if use_journal else 'off'}, cowrie: {'on' if cowrie else 'off'})")
    if use_journal and not journal_readable():
        log("WARNING: this user cannot read the system journal, so SSH login failures and firewall blocks on this "
            "machine are not seen. Run the agent as root, or in the systemd-journal group (the service in "
            "INSTALL.md does this with SupplementaryGroups=systemd-journal).")
    next_private_note = 0
    while True:
        now = time.time()
        try:
            if cowrie:
                buf += cowrie.read()
                if now >= next_private_note:
                    n, ex = cowrie.take_private()
                    if n:
                        log(f"skipped {n} Cowrie event(s) from private/LAN addresses (e.g. {ex}); only public IPs are "
                            "reported. Tests from your own network, or via your public IP from inside it, look like this.")
                        next_private_note = now + 600       # at most one such note every 10 minutes
            if use_journal and (a.once or now - last_journal >= JOURNAL_EVERY):
                recs, cursor = read_journal(cursor)
                buf += recs
                last_journal = now
        except Exception as e:                                     # keep running: logs may be briefly unreadable
            log(f"read error: {e}")
        buf = buf[-MAX_BUFFER:]
        # push when there is something new (at most every PUSH_GAP s), and as a heartbeat every --interval s
        due = (buf and now - last_push >= PUSH_GAP) or now - last_push >= a.interval or a.once
        if due and now >= next_ok:
            try:
                batch = buf[:MAX_BATCH]
                res = post(a.url, token, batch, ctx)
                buf = buf[len(batch):]
                backoff, last_push = 0, now
                if batch:
                    log(f"sent {len(batch)} (accepted {res.get('accepted')}, rejected {res.get('rejected')})")
            except urllib.error.HTTPError as e:
                detail = ""
                try:
                    detail = json.loads(e.read(2000)).get("detail", "")
                except Exception:
                    pass
                log(f"dashboard refused the push: HTTP {e.code} {detail}")
                if e.code in (400, 413):
                    buf = buf[MAX_BATCH:]                            # never retry a batch the server will not accept
                backoff = min(300, max(60, backoff * 2)) if e.code in (401, 403, 409, 429) else min(300, max(5, backoff * 2))
                next_ok = now + backoff
            except Exception as e:
                log(f"cannot reach the dashboard: {e}")
                backoff = min(300, max(5, backoff * 2))
                next_ok = now + backoff
        if a.once:
            return 0
        time.sleep(1)


if __name__ == "__main__":
    sys.exit(main())
