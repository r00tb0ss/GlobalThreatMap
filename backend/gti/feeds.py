"""Intelligence feed definitions and parsers.

Every record carries: ip, category, optional malware/port.
All current feeds are THIRD-PARTY REPORTS (observation_type="third_party_report"):
they say a provider listed an IP, not that this platform observed an attack.
"""
import ipaddress
import json
import re

OBSERVATION_TYPE = "third_party_report"
MAX_BODY = 25 * 1024 * 1024


class FeedFormatError(ValueError):
    """A feed answered with something other than the expected JSON (empty body, HTML page, truncated text)."""


def load_json(body, provider, empty_hint=""):
    """json.loads with a readable error instead of a bare JSONDecodeError ('Expecting value: line 1 column 1')."""
    text = body if isinstance(body, str) else (body or b"").decode("utf-8", "replace")
    if not text.strip():
        raise FeedFormatError(f"{provider} returned an empty response (no JSON)" + (f"; {empty_hint}" if empty_hint else "")
                              + "; previous data kept")
    try:
        return json.loads(text)
    except ValueError:
        head = " ".join(text.lstrip()[:80].split())
        kind = "an HTML page" if head[:1] == "<" else "a non-JSON response"
        raise FeedFormatError(f"{provider} returned {kind} instead of JSON (starts: {head!r}); previous data kept") from None


def norm_ip(text):
    """Return canonical global IP string or None."""
    try:
        ip = ipaddress.ip_address(text.strip())
    except (ValueError, AttributeError):
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if not ip.is_global:
        return None
    return str(ip)


_IP_LINE = re.compile(r"^\s*([0-9a-fA-F:.]+)\s*(?:[#;].*)?$")


def parse_plain_ip_list(body, category):
    out = []
    for line in body.splitlines():
        if not line.strip() or line.lstrip().startswith(("#", ";")):
            continue
        m = _IP_LINE.match(line)
        ip = norm_ip(m.group(1)) if m else None
        if ip:
            out.append({"ip": ip, "category": category})
    return out


def parse_feodo(body):
    data = load_json(body, "Feodo Tracker")
    if isinstance(data, dict):
        data = data.get("blocklist", data.get("data"))
    if not isinstance(data, list):
        raise ValueError("unexpected Feodo format: no list")
    out = []
    for r in data:
        if not isinstance(r, dict):
            continue
        ip = norm_ip(str(r.get("ip_address", "")))
        if not ip:
            continue
        port = r.get("port")
        out.append({"ip": ip, "category": "botnet_c2",
                    "malware": r.get("malware") or None,
                    "port": port if isinstance(port, int) and 0 < port < 65536 else None})
    return out


def parse_blocklist_de(body):
    return parse_plain_ip_list(body, "reported_attacker")


def parse_cins(body):
    return parse_plain_ip_list(body, "reported_attacker")


def parse_et_compromised(body):
    return parse_plain_ip_list(body, "compromised_host")


def parse_abuseipdb(body):
    data = load_json(body, "AbuseIPDB")
    rows = data.get("data") if isinstance(data, dict) else None
    if not isinstance(rows, list):
        raise ValueError("unexpected AbuseIPDB format: no data list")
    out = []
    for r in rows:
        if not isinstance(r, dict):
            continue
        ip = norm_ip(str(r.get("ipAddress", "")))
        if ip:
            out.append({"ip": ip, "category": "reported_attacker"})
    return out


def _unpad(ip):
    """DShield sometimes zero-pads octets ("045.033.032.156"); ipaddress rejects those."""
    parts = ip.split(".")
    if len(parts) == 4 and all(p.isdigit() for p in parts):
        return ".".join(str(int(p)) for p in parts)
    return ip


DSHIELD_MAX_AGE_DAYS = 3        # only IPs seen attacking in the last few days: this is "who is attacking now"
DSHIELD_MIN_TARGETS = 5         # reported by at least this many different victims (filters one-off noise)
DSHIELD_LIMIT = 5000            # rows asked for; well above the few hundred to ~2,000 that pass the filters


def dshield_url(today=None):
    """Ask for the whole 3-day window, not just "today": without a date the API only covers the current UTC day,
    so just after midnight UTC almost no IP has been reported by 10 targets yet and the list collapses
    (2,000 -> ~150), even though nothing is wrong."""
    import datetime as _dt
    today = today or _dt.datetime.now(_dt.timezone.utc).date()
    since = today - _dt.timedelta(days=DSHIELD_MAX_AGE_DAYS - 1)
    return f"https://isc.sans.edu/api/sources/attacks/{DSHIELD_LIMIT}/{since.isoformat()}?json"


def parse_dshield(body, today=None):
    """SANS ISC / DShield `sources/attacks` JSON: [{"ip", "attacks" (distinct targets that reported it),
    "count" (reports), "firstseen", "lastseen"}]. Keeps IPs seen recently by several targets."""
    import datetime as _dt
    data = load_json(body, "DShield")
    if not isinstance(data, list):
        raise ValueError("unexpected DShield format: not a list")
    today = today or _dt.datetime.now(_dt.timezone.utc).date()
    cutoff = today - _dt.timedelta(days=DSHIELD_MAX_AGE_DAYS)
    if not data:
        # A well-formed but empty list: ISC has no source seen since the window start. This happens when ISC's
        # per-source table stops updating upstream (Dec 2026: lastseen stuck at 12-08 while reports kept coming).
        raise ValueError(f"ISC returned an empty list: no attacker reported since {cutoff + _dt.timedelta(days=1)}. "
                         "Usually an ISC-side delay that clears by itself; previous data kept")
    out, newest = [], None
    for r in data:
        if not isinstance(r, dict):
            continue
        ip = norm_ip(_unpad(str(r.get("ip", ""))))
        try:
            targets = int(r.get("attacks", 0))
            last = _dt.date.fromisoformat(str(r.get("lastseen", ""))[:10])
        except (TypeError, ValueError):
            continue
        newest = last if newest is None or last > newest else newest
        if ip and targets >= DSHIELD_MIN_TARGETS and last >= cutoff:
            out.append({"ip": ip, "category": "reported_attacker"})
    if not out and newest is not None and newest < cutoff:
        raise ValueError(f"ISC data is stale: newest attacker last seen {newest}, older than the "
                         f"{DSHIELD_MAX_AGE_DAYS}-day window. Usually an ISC-side delay that clears by itself; previous data kept")
    return out


THREATFOX_MIN_CONFIDENCE = 50   # ThreatFox rates each IOC 0-100; below this is too uncertain to show


def parse_threatfox(body):
    """abuse.ch ThreatFox `get_iocs` JSON. Keeps ip:port IOCs of reasonable confidence: botnet C2 servers become
    "botnet_c2" (with malware family and port), other malware infrastructure (payload delivery) "reported_attacker"."""
    data = load_json(body, "ThreatFox")
    if not isinstance(data, dict):
        raise ValueError("unexpected ThreatFox format")
    status = data.get("query_status")
    if status == "no_result":
        return []
    if status != "ok":
        raise ValueError("ThreatFox refused the request: " + str(status or data.get("error") or "unknown")[:80] +
                         " (check the Auth-Key)")
    rows = data.get("data")
    if not isinstance(rows, list):
        raise ValueError("unexpected ThreatFox format: no data list")
    out = []
    for r in rows:
        if not isinstance(r, dict) or r.get("ioc_type") != "ip:port":
            continue
        ioc = str(r.get("ioc", ""))
        host, _, port = ioc.rpartition(":")
        ip = norm_ip(host.strip("[]"))
        try:
            conf = int(r.get("confidence_level", 100))
            port = int(port)
        except (TypeError, ValueError):
            continue
        if not ip or conf < THREATFOX_MIN_CONFIDENCE:
            continue
        rec = {"ip": ip, "category": "botnet_c2" if r.get("threat_type") == "botnet_cc" else "reported_attacker"}
        if 0 < port < 65536:
            rec["port"] = port
        mal = r.get("malware_printable")
        if isinstance(mal, str) and mal.strip() and mal.strip().lower() != "unknown malware":
            rec["malware"] = mal.strip()[:40]
        out.append(rec)
    return out


# URLhaus tags that describe the file or how it was fetched, not the malware family
URLHAUS_GENERIC_TAGS = {
    "elf", "exe", "dll", "sh", "bash", "bat", "cmd", "ps1", "powershell", "js", "vbs", "hta", "msi", "apk", "jar", "lnk",
    "zip", "rar", "7z", "iso", "doc", "docx", "xls", "xlsx", "pdf", "html", "txt", "ascii", "script", "python", "php",
    "32-bit", "64-bit", "arm", "arm4", "arm5", "arm6", "arm7", "aarch64", "mips", "mipsel", "mpsl", "x86", "x86-64",
    "x86_64", "i686", "i586", "sparc", "sh4", "m68k", "ppc", "powerpc", "arc", "ua-wget", "ua-curl", "opendir",
    "geofenced", "encrypted", "malware", "payload", "trojan", "rat", "stealer", "loader", "botnet", "miner", "dropper",
    "downloader", "backdoor", "ransomware", "c2", "github", "bitbucket", "discord", "cdn", "google-drive",
}


def _urlhaus_family(tags):
    """First tag that names a malware family (e.g. "mirai", "AsyncRAT"), or None."""
    for t in tags if isinstance(tags, list) else []:
        if not isinstance(t, str):
            continue
        t = t.strip()
        if (not t or not t.isprintable() or len(t) > 40 or t.lower() in URLHAUS_GENERIC_TAGS
                or t.lower().startswith("dropped-by") or re.fullmatch(r"[A-Z]{3}", t)):
            continue
        return t
    return None


def parse_urlhaus(body):
    """abuse.ch URLhaus `urls/recent` JSON (additions of the last 3 days, newest 1,000).

    Only URLs whose host is an IP address are kept: those are plotted as malware download sites. URLs on a domain
    name are skipped rather than resolved, because resolving them would send a DNS query for attacker-controlled
    names from this host and often lands on shared hosting or a CDN, which would put an innocent IP on the map.
    URLs that URLhaus already saw go offline are skipped too."""
    from urllib.parse import urlsplit
    data = json.loads(body)
    if not isinstance(data, dict):
        raise ValueError("unexpected URLhaus format")
    status = data.get("query_status")
    if status in ("no_results", "no_result"):
        return []
    if status != "ok":
        raise ValueError("URLhaus refused the request: " + str(status or data.get("error") or "unknown")[:80] +
                         " (check the Auth-Key)")
    rows = data.get("urls")
    if not isinstance(rows, list):
        raise ValueError("unexpected URLhaus format: no urls list")
    out = []
    for r in rows:
        if not isinstance(r, dict) or r.get("url_status") == "offline":
            continue
        ip = norm_ip(str(r.get("host") or "").strip("[]"))
        if not ip:
            continue
        rec = {"ip": ip, "category": "malware_host"}
        try:
            u = urlsplit(str(r.get("url") or ""))
            port = u.port or {"http": 80, "https": 443}.get(u.scheme.lower())
        except ValueError:
            port = None
        if port and 0 < port < 65536:
            rec["port"] = port
        mal = _urlhaus_family(r.get("tags"))
        if mal:
            rec["malware"] = mal
        out.append(rec)
    return out


_KEV_ID = re.compile(r"^CVE-\d{4}-\d{4,7}$")
KEV_MIN_ENTRIES = 500   # the catalog has had well over 1,000 entries since 2023: fewer means a broken download


def parse_kev(body):
    """CISA Known Exploited Vulnerabilities catalog JSON -> list of {cve, vendor, product, name, date_added,
    ransomware}. Not IP data: it marks CVEs that are known to be exploited in the wild."""
    data = json.loads(body)
    rows = data.get("vulnerabilities") if isinstance(data, dict) else None
    if not isinstance(rows, list):
        raise ValueError("unexpected CISA KEV format: no vulnerabilities list")
    out, seen = [], set()
    for r in rows:
        if not isinstance(r, dict):
            continue
        cve = str(r.get("cveID") or "").strip().upper()
        if not _KEV_ID.match(cve) or cve in seen:
            continue
        seen.add(cve)
        added = str(r.get("dateAdded") or "")[:10]
        out.append({"cve": cve, "vendor": _clean_text(r.get("vendorProject"), 80),
                    "product": _clean_text(r.get("product"), 80), "name": _clean_text(r.get("vulnerabilityName"), 160),
                    "date_added": added if re.fullmatch(r"\d{4}-\d{2}-\d{2}", added) else None,
                    "ransomware": str(r.get("knownRansomwareCampaignUse") or "").strip().lower() == "known"})
    if len(out) < KEV_MIN_ENTRIES:
        raise ValueError(f"CISA KEV catalog has only {len(out)} valid entries (expected over {KEV_MIN_ENTRIES}); "
                         "truncated or changed format, previous catalog kept")
    return out


TACTICS = ("reconnaissance", "resource-development", "initial-access", "execution", "persistence",
           "privilege-escalation", "defense-evasion", "credential-access", "discovery", "lateral-movement",
           "collection", "command-and-control", "exfiltration", "impact")
_SENSOR_NAME = re.compile(r"^[^\x00-\x1f\x7f]{1,80}$")
MAX_FLOWS_PER_RUN = 500


def _coord(v, lim):
    return isinstance(v, (int, float)) and not isinstance(v, bool) and -lim <= v <= lim


def parse_greynoise_beacons(body):
    """GreyNoise threat-map beacons: attacker area -> GreyNoise sensor, with MITRE tactic.

    Returns (generated_at_epoch_or_None, flows). Entries with invalid coordinates, unknown tactics or
    bad counts are dropped. An empty beacon list is valid (quiet minute); a missing list is a format change.
    """
    data = load_json(body, "GreyNoise")
    if not isinstance(data, dict) or not isinstance(data.get("beacons"), list):
        raise ValueError("unexpected GreyNoise format: no beacons list")
    gen = None
    g = data.get("generatedAt")
    if isinstance(g, str):
        from datetime import datetime
        try:
            gen = int(datetime.fromisoformat(g.replace("Z", "+00:00")).timestamp())
        except ValueError:
            gen = None
    out = []
    for b in data["beacons"]:
        if not isinstance(b, dict):
            continue
        sl, so, dl, do = b.get("srcLat"), b.get("srcLng"), b.get("lat"), b.get("lng")
        if not (_coord(sl, 90) and _coord(so, 180) and _coord(dl, 90) and _coord(do, 180)):
            continue
        tactic = b.get("tactic")
        if tactic not in TACTICS:
            continue
        cnt = b.get("count")
        if isinstance(cnt, bool) or not isinstance(cnt, int) or not 0 < cnt <= 10_000_000:
            continue
        sid = str(b.get("sessionId") or "")[:64]
        if not sid:
            continue
        name = b.get("sensorName")
        name = name if isinstance(name, str) and _SENSOR_NAME.match(name) else None
        also = [t for t in (b.get("alsoSeen") or []) if t in TACTICS][:len(TACTICS)]
        out.append({"session_id": sid, "src_lat": float(sl), "src_lon": float(so), "dst_lat": float(dl),
                    "dst_lon": float(do), "dst_name": name, "tactic": tactic, "also_seen": also, "count": cnt})
        if len(out) >= MAX_FLOWS_PER_RUN:
            break
    return gen, out


# ---------------------------------------------------------------------------------------------
# Vendor threat-map feeds (no attacker IPs). Use permitted by the owner of this installation.
# ---------------------------------------------------------------------------------------------
_COUNTRIES = None


def countries():
    """ISO-3166 alpha-2 -> (lat, lon, name) label points from Natural Earth (backend/gti/data/countries.json)."""
    global _COUNTRIES
    if _COUNTRIES is None:
        import os
        with open(os.path.join(os.path.dirname(__file__), "data", "countries.json"), encoding="utf-8") as fh:
            _COUNTRIES = {k: tuple(v) for k, v in json.load(fh).items()}
    return _COUNTRIES


_WORD = re.compile(r"^[a-z][a-z_]{0,23}$")
_CC = re.compile(r"^[A-Z]{2}$")


def _clean_text(v, n):
    return v.strip()[:n] if isinstance(v, str) and v.strip() and v.isprintable() else None


def parse_checkpoint_attack(data):
    """One Check Point 'attack' SSE event (JSON text) -> flow dict, or None if invalid."""
    try:
        d = json.loads(data)
    except ValueError:
        return None
    if not isinstance(d, dict):
        return None
    sl, so, dl, do = d.get("s_la"), d.get("s_lo"), d.get("d_la"), d.get("d_lo")
    if not (_coord(sl, 90) and _coord(so, 180) and _coord(dl, 90) and _coord(do, 180)):
        return None
    atype = d.get("a_t")
    if not isinstance(atype, str) or not _WORD.match(atype.lower()):
        return None
    cnt = d.get("a_c", 1)
    if isinstance(cnt, bool) or not isinstance(cnt, int) or not 0 < cnt <= 1_000_000:
        return None
    sc, dc = d.get("s_co"), d.get("d_co")
    names = countries()
    return {"src_lat": float(sl), "src_lon": float(so), "dst_lat": float(dl), "dst_lon": float(do),
            "attack_type": atype.lower(), "attack_name": _clean_text(d.get("a_n"), 120), "count": cnt,
            "src_name": names[sc][2] if isinstance(sc, str) and sc in names else None,
            "dst_name": names[dc][2] if isinstance(dc, str) and dc in names else None}


RADWARE_TYPES = ("scanners", "botnets", "webAttackers", "dDosAttackers", "ioTBotnets", "intruders", "anonymizers")


def radware_time(s):
    """'2026-11-17T23:58:11.9366667' (UTC, up to 7 fractional digits) -> epoch seconds (float)."""
    from datetime import datetime, timezone
    base, _, frac = s.partition(".")
    t = datetime.strptime(base, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc).timestamp()
    return t + (float("0." + frac) if frac.isdigit() else 0.0)


def parse_radware(body):
    """Radware /api/map/attacks -> list of events {at, src, dst|None, type}. Invalid entries dropped.

    The response is a list of per-second batches. Radware schedules these for playback: timestamps are display
    times assigned by Radware and extend into the future, so they are NOT used as attack times by this platform.
    """
    data = load_json(body, "Radware", "Radware answers HTTP 204 No Content while its live map is down for maintenance")
    if not isinstance(data, list):
        raise ValueError("unexpected Radware format: not a list")
    out = []
    for batch in data:
        if not isinstance(batch, list):
            continue
        for e in batch:
            if not isinstance(e, dict) or e.get("type") not in RADWARE_TYPES:
                continue
            src = (e.get("sourceCountry") or "").strip().upper()
            dst = (e.get("destinationCountry") or "").strip().upper()
            if not _CC.match(src):
                continue
            try:
                at = radware_time(str(e.get("attackTime", "")))
            except ValueError:
                continue
            out.append({"at": at, "src": src, "dst": dst if _CC.match(dst) else None, "type": e["type"]})
    return out


# id -> definition. weight: see scoring.py. interval in seconds. key: HTTP header name for the API key.
FEEDS = {
    "feodo": dict(name="abuse.ch Feodo Tracker", url="https://feodotracker.abuse.ch/downloads/ipblocklist.json",
                  parse=parse_feodo, weight=90, interval=3600, key=None,
                  desc="Botnet C2 servers (Emotet, Dridex, QakBot, ...). No key required."),
    "blocklist_de": dict(name="blocklist.de (last 48h)", url="https://lists.blocklist.de/lists/all.txt",
                         parse=parse_blocklist_de, weight=50, interval=3 * 3600, key=None,
                         # per-service lists: record WHAT each IP was reported attacking (shown in IP details)
                         tag_lists={t: f"https://lists.blocklist.de/lists/{t}.txt" for t in
                                    ("ssh", "mail", "imap", "apache", "bruteforcelogin", "ftp", "sip", "bots",
                                     "strongips")},
                         desc="IPs reported for SSH/mail/web attacks by fail2ban users, with the service each "
                              "IP attacked. No key required."),
    "cins": dict(name="CINS Army list", url="https://cinsscore.com/list/ci-badguys.txt",
                 parse=parse_cins, weight=55, interval=3 * 3600, key=None,
                 desc="Poorly-rated IPs from Collective Intelligence Network Security. No key required."),
    "et_compromised": dict(name="Emerging Threats compromised IPs",
                           url="https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
                           parse=parse_et_compromised, weight=60, interval=6 * 3600, key=None,
                           desc="Hosts believed compromised. No key required."),
    "abuseipdb": dict(name="AbuseIPDB blacklist", url="https://api.abuseipdb.com/api/v2/blacklist?limit=10000",
                      parse=parse_abuseipdb, weight=65, interval=24 * 3600, key="Key",
                      desc="Community-reported abusive IPs. Requires a free API key (rate limited)."),
    "dshield": dict(name="DShield (SANS Internet Storm Center)",
                    url="https://isc.sans.edu/api/sources/attacks/", url_for=dshield_url,
                    parse=parse_dshield, weight=45, interval=6 * 3600, key=None,
                    desc="Top attacking IPs of the last days, reported by thousands of firewalls and sensors worldwide "
                         "(only IPs seen in the last 3 days by at least 5 different targets). Includes some research "
                         "scanners, so a listing alone is not proof of malice. No key required. Data from the SANS "
                         "Internet Storm Center (isc.sans.edu), licence CC BY-NC-SA 4.0: personal and non-commercial use."),
    "threatfox": dict(name="abuse.ch ThreatFox", url="https://threatfox-api.abuse.ch/api/v1/", method="POST",
                      body='{"query": "get_iocs", "days": 7}',
                      parse=parse_threatfox, weight=75, interval=3600, key="Auth-Key",
                      desc="Malware command-and-control and payload servers (IP and port) shared in the last 7 days, with "
                           "the malware family. Only IOCs rated 50% confidence or higher. Needs a free Auth-Key from "
                           "auth.abuse.ch, which you paste here; the source switches on once a key is saved."),
    "urlhaus": dict(name="abuse.ch URLhaus", url="https://urlhaus-api.abuse.ch/v1/urls/recent/limit/1000/",
                    parse=parse_urlhaus, weight=70, interval=3600, key="Auth-Key", shares_key="threatfox",
                    desc="Malware download sites: servers handing out malware (bot binaries, loaders, droppers) added to "
                         "URLhaus in the last 3 days (newest 1,000), with the malware family when tagged. Only URLs on a "
                         "bare IP address are plotted; URLs on a domain name are not resolved. Uses the same free abuse.ch "
                         "Auth-Key as ThreatFox: a key saved on ThreatFox is used here too, or paste one here."),
    "cisa_kev": dict(name="CISA Known Exploited Vulnerabilities",
                     url="https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
                     # CISA's own copy on GitHub, used when cisa.gov refuses or fails (its CDN sometimes blocks scripts)
                     mirror_url="https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json",
                     parse=parse_kev, weight=0, interval=12 * 3600, key=None, kind="catalog",
                     desc="The US CISA catalog of vulnerabilities known to be exploited in the wild, with a flag for use "
                          "in ransomware campaigns. Not a map layer: it marks CVEs in the exploit lists, attack details "
                          "and Shodan results as 'exploited in the wild'. Public, no key required."),
    "local_sensor": dict(name="Local sensor (this host)", url=None, parse=None, weight=60, interval=60, key=None,
                         kind="sensor",
                         desc="SSH login failures and UFW firewall blocks seen by this machine's own logs. "
                              "Direct observations of traffic sent to this host. No key required."),
    "remote_sensors": dict(name="Remote sensors (yours)", url=None, parse=None, weight=60, interval=60, key=None,
                           kind="remote",
                           desc="SSH login failures and firewall blocks seen by your own other machines that push "
                                "their observations here (Settings, Sensors). Direct observations by your sensors; "
                                "arcs end at each sensor's location. No key required."),
    "greynoise_map": dict(name="GreyNoise global sensor network", url="https://threat-map.greynoise.io/api/activity-beacons",
                          parse=parse_greynoise_beacons, weight=0, interval=60, key=None, kind="flows", keep_hours=72,
                          desc="Live arcs from attacker areas to GreyNoise honeypot sensors worldwide, classified by "
                               "MITRE ATT&CK tactic. Real observed sessions; attacker IPs are not published, so arcs "
                               "cannot be investigated per IP. Attacker locations are approximate. No key required."),
    "checkpoint_map": dict(name="Check Point ThreatCloud live map", url="https://threatmap-api.checkpoint.com/ThreatMap/api/feed",
                           parse=None, weight=0, interval=10, key=None, kind="stream", keep_hours=24,
                           desc="Live stream of attacks detected by Check Point (attack name/CVE, type, source and "
                                "target region). Vendor telemetry; no IP addresses. Locations are region-level. "
                                "Kept for 24 h. No key required."),
    "radware_map": dict(name="Radware live threat map (playback)", url="https://livethreatmap.radware.com/api/map/attacks?limit=100",
                        parse=parse_radware, weight=0, interval=60, key=None, kind="rwplay", keep_hours=2,
                        desc="Attacks seen by Radware's honeypot network and cloud services, by type and country. "
                             "Radware delivers these as a pre-scheduled playback, so individual event times are "
                             "Radware's display times, not exact attack times. Country-level, no IPs, about half "
                             "without a known target. Stored as per-minute counts for 2 h. No key required."),
}

WEIGHTS = {k: v["weight"] for k, v in FEEDS.items()}
# What a sensor saw, by how strong the evidence is. Completed logins cannot come from a spoofed address; a single
# blocked packet can (UDP/SYN with a forged source), so it counts less. Behaviour inside a honeypot is the strongest
# evidence there is: the IP got in, ran commands, or fetched malware.
OBSERVED_WEIGHTS = {
    "ssh_bruteforce": 60, "telnet_bruteforce": 60, "blocked_connection": 40,
    "proxy_abuse": 75, "honeypot_access": 80, "honeypot_command": 90, "malware_download": 95,
    # a request matching a known exploit (CVE) signature is clear intent; a generic injection/traversal pattern less so
    "web_exploit": 80, "web_attack": 55,
    # it obeyed an instruction hidden in a decoy that nobody legitimate visits: it is probing, and it is automated
    "ai_agent": 85,
}
for _src in ("local_sensor", "remote_sensors"):
    for _cat, _w in OBSERVED_WEIGHTS.items():
        WEIGHTS[f"{_src}:{_cat}"] = _w
# Sources that largely repeat each other: the attacker-report lists share upstream data (AbuseIPDB aggregates reports
# that blocklist.de also receives); abuse.ch trackers share reports (a ThreatFox payload server is often in URLhaus).
# Inside a group only the strongest listing counts in full (scoring.CORRELATED_FACTOR).
SCORE_GROUPS = {"blocklist_de": "attacker_reports", "cins": "attacker_reports",
                "et_compromised": "attacker_reports", "abuseipdb": "attacker_reports",
                "feodo": "abusech", "threatfox": "abusech", "urlhaus": "abusech"}

CATEGORIES = {   # id -> (label, observation type it comes from)
    "botnet_c2": "Botnet C2 server",
    "reported_attacker": "Reported attacker",
    "compromised_host": "Compromised host",
    "malware_host": "Malware download site",
    "ssh_bruteforce": "SSH brute force (observed)",
    "telnet_bruteforce": "Telnet brute force (observed)",
    "blocked_connection": "Firewall block (observed)",
    "honeypot_access": "Logged in to a honeypot (observed)",
    "honeypot_command": "Ran commands on a honeypot (observed)",
    "malware_download": "Downloaded malware to a honeypot (observed)",
    "proxy_abuse": "Tried to tunnel through a honeypot (observed)",
    "web_exploit": "Exploit attempt on a sensor (observed)",
    "web_attack": "Web attack on a sensor (observed)",
    "ai_agent": "Likely AI agent, took a decoy's bait (observed)",
}


def observation_type(fid):
    kind = FEEDS.get(fid, {}).get("kind")
    if kind in ("sensor", "remote"):
        return "direct_observation"
    if kind == "flows":
        return "sensor_network_observation"
    if kind in ("stream", "rwplay"):
        return "vendor_telemetry"
    if kind == "catalog":
        return "reference_catalog"
    return OBSERVATION_TYPE


FLOW_KINDS = ("flows", "stream", "rwplay")   # sources that produce arcs (flows table), not IP indicators
NON_IP_KINDS = FLOW_KINDS + ("catalog",)     # sources with no IP indicators (arcs, reference catalogs)


def request_headers(feed_id, api_key):
    f = FEEDS[feed_id]
    h = {"User-Agent": "GlobalThreatIntel/1.0", "Accept": "application/json, text/plain", "Accept-Encoding": "gzip"}
    if f.get("method") == "POST":
        h["Content-Type"] = "application/json"
    if f["key"] and api_key:
        h[f["key"]] = api_key
    return h
