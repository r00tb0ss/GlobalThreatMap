#!/usr/bin/env python3
"""Global Threat Intel sensor agent (standalone, Python 3.8+, standard library only).

Runs on ANOTHER machine (a Pi, a VPS, a honeypot box) and pushes what that machine observes to your dashboard:
  * SSH login failures and UFW firewall blocks, read from the systemd journal (read-only, via journalctl)
  * optionally web server access logs (--web-log /var/log/nginx/access.log): requests that match a known exploit (Log4Shell,
    Shellshock, Spring4Shell, router and VPN bugs, ...) or a generic injection/traversal attack, with the CVE and the real IP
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
import datetime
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
import urllib.parse
import urllib.request

AGENT_VERSION = "1.4"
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

    LABEL = "Cowrie log"
    HINT = "check --cowrie-log (a Docker Cowrie writes inside its volume, see INSTALL.md)"

    def __init__(self, path):
        self.path, self.inode, self.pos = path, None, None
        self.sessions = {}                  # Cowrie session id -> "ssh" | "telnet", learned from its connect event
        self.problem = None                 # last reported problem, so each one is logged once, not every cycle
        self.private = 0                    # attack events skipped because the source was not a public IP
        self.private_example = None

    def _status(self, problem):
        if problem != self.problem:
            if problem:
                log(f"WARNING: {self.LABEL} {self.path}: {problem}. Nothing from it is sent until this is fixed.")
            elif self.problem:
                log(f"{self.LABEL} {self.path} is readable again")
            self.problem = problem

    def read(self):
        try:
            st = os.stat(self.path)
        except FileNotFoundError:
            parent = os.path.dirname(self.path) or "."
            self._status("not found" + ("" if os.path.isdir(parent) else f" (the folder {parent} does not exist either)")
                         + "; " + self.HINT)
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
            log(f"following {self.LABEL} {self.path} from its current end (earlier entries are not sent)")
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



# ---------------------------------------------------------------------------------------------------------------
# Web exploit detection. A request is checked against signatures of exploits actively used in the wild, then against
# generic attack classes. Patterns are deliberately specific: ordinary browsing, search queries and API calls must not
# match. Each match is reported as "<exploit or attack> | <METHOD> <request>" with the real client IP.
# kind "exploit" = a known vulnerability (usually with a CVE), "attack" = a generic injection/traversal class.
SIGNATURES = [
    # (label, regex on the URL-decoded, lower-cased text, kind, required method or None, also search UA/Referer)
    ("CVE-2021-44228 Log4Shell", r"\$\{jndi:", "exploit", None, True),
    ("CVE-2014-6271 Shellshock", r"\(\)\s*\{\s*:?\s*;\s*\}\s*;", "exploit", None, True),
    ("CVE-2022-22965 Spring4Shell", r"class\.module\.classloader", "exploit", None, False),
    ("CVE-2017-9841 PHPUnit eval-stdin", r"/vendor/phpunit/.{0,80}eval-stdin\.php", "exploit", None, False),
    ("CVE-2021-41773 Apache path traversal", r"/(?:cgi-bin|icons)/(?:\.\./)+(?:bin/(?:ba)?sh|etc/passwd)", "exploit", None, False),
    ("CVE-2019-19781 Citrix ADC traversal", r"/vpns?/(?:\.\./vpns/|portal/scripts/)", "exploit", None, False),
    ("CVE-2018-13379 Fortinet SSL-VPN file read", r"/remote/fgt_lang\?lang=/?(?:\.\./)+", "exploit", None, False),
    ("CVE-2019-11510 Pulse Secure file read", r"/dana-na/(?:\.\./)+dana/html5acc/guacamole/", "exploit", None, False),
    ("CVE-2020-5902 F5 BIG-IP TMUI RCE", r"/tmui/login\.jsp/\.\.;/tmui/", "exploit", None, False),
    ("CVE-2022-1388 F5 BIG-IP iControl RCE", r"/mgmt/tm/util/bash", "exploit", None, False),
    ("CVE-2022-26134 Confluence OGNL RCE", r"\$\{.{0,60}?(?:java\.lang\.|ognl|#a=@)", "exploit", None, False),
    ("CVE-2021-26084 Confluence OGNL injection", r"/pages/doenterpagevariables\.action", "exploit", None, False),
    ("CVE-2023-22515 Confluence setup bypass", r"setupcomplete=false", "exploit", None, False),
    ("CVE-2017-5638 Apache Struts OGNL RCE", r"#_?memberaccess|\(#_=.multipart/form-data", "exploit", None, True),
    ("CVE-2018-20062 ThinkPHP RCE", r"think[\\/]+app[\\/]+invokefunction", "exploit", None, False),
    ("CVE-2018-10561 GPON router auth bypass", r"/gponform/diag_form\?images/", "exploit", None, False),
    ("CVE-2021-36260 Hikvision camera RCE", r"/sdk/weblanguage", "exploit", "PUT", False),
    ("CVE-2021-34473 Exchange ProxyShell", r"/autodiscover/autodiscover\.json\?.{0,80}@.{0,80}/(?:mapi|powershell|ecp)", "exploit", None, False),
    ("CVE-2023-46805 Ivanti Connect Secure bypass", r"/api/v1/totp/user-backup-code/(?:\.\./)+license/keys-status", "exploit", None, False),
    ("CVE-2021-3129 Laravel Ignition RCE", r"/_ignition/execute-solution", "exploit", None, False),
    ("CVE-2024-23897 Jenkins CLI file read", r"/cli\?remoting=false", "exploit", None, False),
    ("CVE-2023-51467 Apache OFBiz auth bypass", r"/webtools/control/\w+\?.{0,80}requirepasswordchange=y", "exploit", None, False),
    ("CVE-2020-14882 WebLogic console RCE", r"/console/(?:images/)?(?:\.\./)+console\.portal", "exploit", None, False),
    ("CVE-2014-8361 Realtek SDK UPnP RCE", r"/picsdesc\.xml", "exploit", "POST", False),
    ("CVE-2012-1823 PHP-CGI argument injection", r"auto_prepend_file|allow_url_include", "exploit", None, False),
    ("Command injection (botnet dropper)", r"(?:[;|&`]|\$\(|\n)\s*(?:wget|curl|tftp|ftpget|busybox|chmod\s+[0-7+x]+|nc\s+-|bash\s+-[ci]|sh\s+-c|/bin/(?:ba)?sh)\b", "attack", None, False),
    ("SQL injection attempt", r"union(?:\s|/\*.*?\*/)+(?:all(?:\s|/\*.*?\*/)+)?select|\bor\s+1\s*=\s*1\b|sleep\(\s*\d+\s*\)|information_schema|extractvalue\(|updatexml\(", "attack", None, False),
    ("Path traversal / file read attempt", r"(?:\.\./){3,}|/etc/(?:passwd|shadow)\b|\bwin\.ini\b|\bboot\.ini\b|/proc/self/(?:environ|cmdline)", "attack", None, False),
]
_SIG = [(lab, re.compile(rx, re.I | re.S), kind, meth, hdr) for lab, rx, kind, meth, hdr in SIGNATURES]
_LOOKUPS = (re.compile(r"\$\{(?:lower|upper):([^{}$]*)\}", re.I),      # ${lower:j}
            re.compile(r"\$\{[^{}$]*?:-([^{}$]*)\}"))                    # ${::-j}, ${env:NaN:-j}


def _decode(text, rounds=2):
    for _ in range(rounds):
        new = urllib.parse.unquote(text.replace("+", " "))
        if new == text:
            break
        text = new
    return text


def _deobfuscate_lookups(text):
    """Log4Shell hides itself as ${${lower:j}ndi:...} or ${${::-j}${::-n}di:...}: resolve the lookups."""
    for _ in range(4):
        new = text
        for rx in _LOOKUPS:
            new = rx.sub(r"\1", new)
        if new == text:
            break
        text = new
    return text


def classify_request(method, uri, ua="", referer=""):
    """-> (label, kind) of the first matching signature, or None."""
    req = _decode(uri).lower()
    hdr = (_decode(ua) + " " + _decode(referer)).lower()
    for label, rx, kind, need, in_hdr in _SIG:
        if need and need != method.upper():
            continue
        text = req + " " + hdr if in_hdr else req
        if rx.search(text):
            return label, kind
        if label.endswith("Log4Shell") and rx.search(_deobfuscate_lookups(text)):   # ${${lower:j}ndi:...} and friends
            return label, kind
    return None


_WEB = re.compile(r'^(\S+) \S+ \S+ \[([^\]]+)\] "([A-Za-z]+) ([^"]*?)(?: HTTP/[\d.]+)?" (\d{3}) \S+(?: "([^"]*)" "([^"]*)")?')
_MONTH = {m: i + 1 for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split())}
_WEBTS = re.compile(r"(\d+)/(\w{3})/(\d{4}):(\d+):(\d+):(\d+) ([+-]\d{2})(\d{2})")


def _web_ts(s):
    m = _WEBTS.match(s)
    if not m or m.group(2) not in _MONTH:
        return int(time.time())
    d, mon, y, hh, mm, ss, oh, om = m.groups()
    try:
        t = calendar.timegm((int(y), _MONTH[mon], int(d), int(hh), int(mm), int(ss)))
    except (ValueError, OverflowError):
        return int(time.time())
    off = (int(oh[1:]) * 3600 + int(om) * 60) * (1 if oh[0] == "+" else -1)
    return t - off


class WebTail(CowrieTail):
    """Follows a web server access log in the common/combined format (nginx, Apache, Caddy with that format) and reports
    requests that are exploit attempts. Needs the real client address in the log (behind a proxy, log X-Forwarded-For)."""
    LABEL = "web log"
    HINT = "check --web-log (nginx: /var/log/nginx/access.log, Apache: /var/log/apache2/access.log)"

    def __init__(self, path, port=80):
        super().__init__(path)
        self.port = port

    def parse(self, line):
        m = _WEB.match(line)
        if not m:
            return None
        ip_s, when, method, uri, status, ref, ua = m.groups()
        hit = classify_request(method, uri, ua or "", ref or "")
        if not hit:
            return None
        label, kind = hit
        ip = norm_ip(ip_s)
        if not ip:                                   # an attack from a private/LAN address: count it, say so later
            self.private += 1
            self.private_example = ip_s[:45]
            return None
        shown = "".join(ch if ch.isprintable() else " " for ch in uri)[:140]
        return {"ip": ip, "category": "web_exploit" if kind == "exploit" else "web_attack", "port": self.port,
                "proto": "tcp", "ts": _web_ts(when), "detail": "%s | %s %s" % (label, method.upper()[:8], shown)}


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
    ap.add_argument("--web-log", action="append", default=[], metavar="FILE",
                    help="also follow this web server access log (common/combined format) for exploit attempts; repeatable")
    ap.add_argument("--web-port", type=int, default=80, help="port to report for web exploit events (80, or 443 for an HTTPS site)")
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
    if not use_journal and not a.cowrie_log and not a.web_log:
        ap.error("nothing to watch: journalctl not found (or --no-journal) and no --cowrie-log or --web-log given")
    ctx = ssl.create_default_context(cafile=a.cafile) if a.cafile else ssl.create_default_context()
    if a.insecure:
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    tails = ([CowrieTail(a.cowrie_log)] if a.cowrie_log else []) + [WebTail(w, a.web_port) for w in a.web_log]
    cursor, buf, backoff = None, [], 0
    last_push, last_journal, next_ok = 0.0, 0.0, 0.0
    log(f"gti-sensor-agent {AGENT_VERSION} -> {a.url} (journal: {'on' if use_journal else 'off'}, cowrie: {'on' if a.cowrie_log else 'off'}, web logs: {len(a.web_log)})")
    if use_journal and not journal_readable():
        log("WARNING: this user cannot read the system journal, so SSH login failures and firewall blocks on this "
            "machine are not seen. Run the agent as root, or in the systemd-journal group (the service in "
            "INSTALL.md does this with SupplementaryGroups=systemd-journal).")
    next_private_note = 0
    while True:
        now = time.time()
        try:
            for tail in tails:
                buf += tail.read()
                if now >= next_private_note:
                    n, ex = tail.take_private()
                    if n:
                        log(f"skipped {n} {tail.LABEL} event(s) from private/LAN addresses (e.g. {ex}); only public IPs are "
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
