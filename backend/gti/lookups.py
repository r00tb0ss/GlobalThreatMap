"""On-demand per-IP enrichment from free services that need no key: Shodan InternetDB, GreyNoise Community, RDAP.

Each lookup runs only when someone opens an IP in the dashboard, only for public IPs already in the database, and is
cached (see app.LOOKUP_TTL). Each provider can be switched off in Settings. Responses are reduced to plain fields;
nothing from them is rendered as HTML.
"""
from urllib.parse import quote

UA = {"User-Agent": "GlobalThreatIntel/1.2", "Accept": "application/json"}


def _s(v, n=200):
    return v[:n] if isinstance(v, str) else None


def _strs(v, n=50, each=120):
    return [x[:each] for x in v if isinstance(x, str)][:n] if isinstance(v, list) else []


# ---- Shodan InternetDB: open ports, software (CPE), known CVEs, tags, hostnames --------------------------------
def parse_internetdb(d):
    if not isinstance(d, dict):
        raise ValueError("unexpected InternetDB format")
    ports = sorted({p for p in d.get("ports") or [] if isinstance(p, int) and 0 < p < 65536})
    return {"found": True, "ports": ports[:100], "cpes": _strs(d.get("cpes")), "vulns": sorted(_strs(d.get("vulns"), 200)),
            "tags": _strs(d.get("tags")), "hostnames": _strs(d.get("hostnames"), 20)}


# ---- GreyNoise Community: internet-wide scanner?, benign/malicious, actor name, last seen ------------------------
def parse_greynoise(d):
    if not isinstance(d, dict):
        raise ValueError("unexpected GreyNoise format")
    cls = d.get("classification")
    return {"found": bool(d.get("noise") or d.get("riot")), "noise": d.get("noise") is True,
            "riot": d.get("riot") is True,
            "classification": cls if cls in ("malicious", "benign", "unknown", "suspicious") else None,
            "name": _s(d.get("name"), 120), "last_seen": _s(d.get("last_seen"), 25), "message": _s(d.get("message"))}


# ---- RDAP (registry WHOIS): network owner, range, country, dates, abuse contact ----------------------------------
def _vcard(ent):
    out = {}
    try:
        for item in ent.get("vcardArray", [None, []])[1]:
            if not isinstance(item, list) or len(item) < 4:
                continue
            k, params, _t, val = item[0], item[1], item[2], item[3]
            if k == "fn" and isinstance(val, str):
                out.setdefault("name", val[:150])
            elif k == "email" and isinstance(val, str):
                out.setdefault("email", val[:150])
            elif k == "adr" and isinstance(params, dict) and isinstance(params.get("label"), str):
                out.setdefault("address", " ".join(params["label"].split())[:200])
    except (AttributeError, IndexError, TypeError):
        pass
    return out


def _walk(ents, depth=0):
    for e in ents or []:
        if isinstance(e, dict):
            yield e
            if depth < 3:
                yield from _walk(e.get("entities"), depth + 1)


def parse_rdap(d):
    if not isinstance(d, dict) or "startAddress" not in d and "handle" not in d:
        raise ValueError("unexpected RDAP format")
    org = abuse = None
    for e in _walk(d.get("entities")):
        roles = e.get("roles") or []
        v = _vcard(e)
        if "abuse" in roles and v.get("email") and not abuse:
            abuse = {"email": v["email"], "name": v.get("name")}
        if not org and any(r in roles for r in ("registrant", "administrative")) and v.get("name"):
            org = {"name": v["name"], "address": v.get("address"), "handle": _s(e.get("handle"), 80)}
    events = {ev.get("eventAction"): _s(ev.get("eventDate"), 25) for ev in d.get("events") or [] if isinstance(ev, dict)}
    cidrs = []
    for c in d.get("cidr0_cidrs") or []:
        if isinstance(c, dict) and isinstance(c.get("length"), int):
            pre = c.get("v4prefix") or c.get("v6prefix")
            if isinstance(pre, str):
                cidrs.append(f"{pre}/{c['length']}")
    remarks = []
    for r in d.get("remarks") or []:
        if isinstance(r, dict):
            remarks += _strs(r.get("description"), 3, 160)
    port = _s(d.get("port43"), 60) or ""
    registry = next((name for key, name in (("arin", "ARIN"), ("ripe", "RIPE NCC"), ("apnic", "APNIC"),
                                            ("lacnic", "LACNIC"), ("afrinic", "AFRINIC")) if key in port.lower()), None)
    return {"found": True, "handle": _s(d.get("handle"), 80), "name": _s(d.get("name"), 120), "type": _s(d.get("type"), 60),
            "range": f"{d.get('startAddress')} - {d.get('endAddress')}" if d.get("startAddress") else None,
            "cidrs": cidrs[:5], "country": _s(d.get("country"), 2), "org": org, "abuse": abuse,
            "registered": events.get("registration"), "last_changed": events.get("last changed"),
            "registry": registry, "remarks": remarks[:3]}


PROVIDERS = {
    "internetdb": dict(name="Shodan InternetDB", setting="lookup_internetdb",
                       url=lambda ip: "https://internetdb.shodan.io/" + quote(ip, safe=""), headers=UA,
                       parse=parse_internetdb, not_found={"found": False},
                       about="Shodan's free database of what is exposed on the host (ports, software, known CVEs), "
                             "from Shodan's own scans. No key."),
    "greynoise": dict(name="GreyNoise Community", setting="lookup_greynoise", key_setting="greynoise_key",
                      key_header="key",
                      limit_note="without an account GreyNoise allows about 25 lookups per week; add a free "
                                 "GreyNoise API key in Settings for more",
                      url=lambda ip: "https://api.greynoise.io/v3/community/" + quote(ip, safe=""), headers=UA,
                      parse=parse_greynoise,
                      not_found={"found": False, "noise": False, "riot": False, "classification": None,
                                 "message": "Not seen scanning the internet by GreyNoise"},
                      about="Whether GreyNoise sees this IP mass-scanning the internet, and if so whether it is a "
                            "known benign scanner or malicious. No key needed, but only ~25 lookups per week without one."),
    "rdap": dict(name="Registry (RDAP / WHOIS)", setting="lookup_rdap",
                 url=lambda ip: "https://rdap.org/ip/" + quote(ip, safe=""),
                 headers={**UA, "Accept": "application/rdap+json, application/json"},
                 parse=parse_rdap, not_found={"found": False},
                 about="The official registration record of the network block (via rdap.org to ARIN, RIPE NCC, "
                       "APNIC, LACNIC or AFRINIC): owner, country, dates and abuse contact. No key."),
}
