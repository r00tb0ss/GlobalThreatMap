"""abuse.ch URLhaus (malware download sites on the map) and the CISA KEV catalog (exploited-in-the-wild tags)."""
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from fastapi.testclient import TestClient
from gti import collector as C, feeds as F
from conftest import do_setup
from test_dshield_threatfox import TF

# shape as documented at https://urlhaus-api.abuse.ch/ ("Query recent URLs"), with the cases the parser must handle
UH = {"query_status": "ok", "urls": [
    {"id": "1", "url": "http://45.61.49.78/razor/r4z0r.mips", "url_status": "online", "host": "45.61.49.78",
     "date_added": "2026-12-12 09:02:05 UTC", "threat": "malware_download", "tags": ["elf", "mips", "mirai"]},
    {"id": "2", "url": "http://45.61.49.78:8080/r4z0r.arm7", "url_status": "online", "host": "45.61.49.78",
     "threat": "malware_download", "tags": ["32-bit", "arm", "elf", "Mozi"]},                 # same IP, other port
    {"id": "3", "url": "https://evil.example/load.exe", "url_status": "online", "host": "evil.example",
     "threat": "malware_download", "tags": ["exe", "AsyncRAT"]},                              # domain: not resolved
    {"id": "4", "url": "http://203.0.113.9/x.sh", "url_status": "offline", "host": "203.0.113.9", "tags": ["sh"]},
    {"id": "5", "url": "http://10.0.0.5/x", "url_status": "online", "host": "10.0.0.5", "tags": []},     # private
    {"id": "6", "url": "https://[2606:4700::6810:84e5]/a.bin", "url_status": "unknown", "host": "2606:4700::6810:84e5",
     "tags": ["dropped-by-SmokeLoader", "USA", "geofenced", "Lumma"]},
    {"id": "7", "url": "http://5.6.7.8:99999/x", "url_status": "online", "host": "5.6.7.8", "tags": None},  # bad port
    "junk"]}


def test_urlhaus_parser():
    out = F.parse_urlhaus(json.dumps(UH))
    assert out == [
        {"ip": "45.61.49.78", "category": "malware_host", "port": 80, "malware": "mirai"},
        {"ip": "45.61.49.78", "category": "malware_host", "port": 8080, "malware": "Mozi"},
        {"ip": "2606:4700::6810:84e5", "category": "malware_host", "port": 443, "malware": "Lumma"},
        {"ip": "5.6.7.8", "category": "malware_host"},
    ]
    assert F.parse_urlhaus('{"query_status": "no_results"}') == []
    with pytest.raises(ValueError, match="Auth-Key"):
        F.parse_urlhaus('{"query_status": "unknown_auth_key"}')
    with pytest.raises(ValueError):
        F.parse_urlhaus('{"query_status": "ok", "urls": "x"}')


def test_urlhaus_request_is_a_get_with_the_key_header(monkeypatch):
    seen = {}

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.update(path=self.path, key=self.headers.get("Auth-Key"))
            out = json.dumps(UH).encode()
            self.send_response(200); self.send_header("Content-Length", str(len(out))); self.end_headers(); self.wfile.write(out)

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    assert F.FEEDS["urlhaus"]["url"].endswith("/v1/urls/recent/limit/1000/")
    monkeypatch.setitem(F.FEEDS["urlhaus"], "url", f"http://127.0.0.1:{srv.server_port}/v1/urls/recent/limit/1000/")
    try:
        body = C.default_fetcher("urlhaus", "SECRET-KEY")
    finally:
        srv.shutdown()
    assert seen == {"path": "/v1/urls/recent/limit/1000/", "key": "SECRET-KEY"}
    assert F.parse_urlhaus(body)
    # abuse.ch asks for no more than one dump fetch per 5 minutes; the API is polled far less often than that
    assert F.FEEDS["urlhaus"]["interval"] >= 3600


def test_urlhaus_uses_the_threatfox_key(make_app):
    keys = []

    def fetch(fid, key):
        keys.append((fid, key))
        return {"urlhaus": json.dumps(UH), "threatfox": json.dumps(TF)}[fid]
    app = make_app(fetch)
    with TestClient(app, base_url="http://testserver") as cl:
        cl.headers["x-csrf-token"] = do_setup(cl, app)
        src = {s["id"]: s for s in cl.get("/api/sources").json()["sources"]}
        assert src["urlhaus"]["enabled"] is False and src["urlhaus"]["status"] == "disabled" and src["urlhaus"]["key_from"] is None
        assert cl.put("/api/sources/urlhaus", json={"enabled": True}).status_code == 422          # no key anywhere yet
        assert cl.put("/api/sources/threatfox", json={"api_key": "ABUSECH-KEY", "enabled": True}).status_code == 200
        r = cl.put("/api/sources/urlhaus", json={"enabled": True})
        assert r.status_code == 200 and r.json()["enabled"] and r.json()["key_from"] == "abuse.ch ThreatFox"
        assert r.json()["status"] == "pending" and r.json()["has_key"] is False                  # its own key stays empty
        assert app.state.collector.run_source("urlhaus")["ok"]
        assert keys[-1] == ("urlhaus", "ABUSECH-KEY")
        # its own key wins over the shared one
        assert cl.put("/api/sources/urlhaus", json={"api_key": "OWN-KEY"}).status_code == 200
        app.state.collector.run_source("urlhaus")
        assert keys[-1] == ("urlhaus", "OWN-KEY")
        # ThreatFox's key removed: URLhaus keeps its own and stays on
        assert cl.put("/api/sources/threatfox", json={"api_key": ""}).status_code == 200
        src = {s["id"]: s for s in cl.get("/api/sources").json()["sources"]}
        assert src["urlhaus"]["enabled"] and src["urlhaus"]["has_key"] and src["threatfox"]["enabled"] is False


def test_urlhaus_end_to_end_dot_score_and_wording(make_app):
    tf = {"query_status": "ok", "data": [dict(TF["data"][0], ioc="45.61.49.78:80")]}
    app = make_app(lambda fid, key: {"urlhaus": json.dumps(UH), "threatfox": json.dumps(tf)}[fid])
    with app.state.db.conn() as c:
        c.execute("UPDATE sources SET api_key='K', enabled=1 WHERE id IN ('urlhaus', 'threatfox')")
    res = app.state.collector.run_source("urlhaus")
    assert res["ok"] and res["count"] == 3          # one row per (IP, category): 45.61.49.78 is listed once
    with TestClient(app, base_url="http://testserver") as cl:
        do_setup(cl, app)
        pts = {p["ip"]: p for p in cl.get("/api/map?category=malware_host").json()["points"]}
        assert set(pts) == {"45.61.49.78", "2606:4700::6810:84e5", "5.6.7.8"}
        assert pts["45.61.49.78"]["score"] == 70 and pts["45.61.49.78"]["malware"] == ["mirai"]
        d = cl.get("/api/ip/45.61.49.78").json()
        assert "malware download site" in d["activity"][0]["what"] and "mirai" in d["activity"][0]["what"]
        assert d["indicators"][0]["category_label"] == "Malware download site"
        ev = cl.get("/api/events?source=urlhaus").json()["events"]
        assert "Serves mirai malware downloads (port 80)" in {e["doing"] for e in ev}
        assert cl.get("/api/settings").json()["categories"]["malware_host"] == "Malware download site"
        # URLhaus and ThreatFox share abuse.ch reports: on the same IP the second one counts at 25%, not in full
        assert app.state.collector.run_source("threatfox")["ok"]
        sc = cl.get("/api/ip/45.61.49.78").json()["score"]
        assert sc["independent"] == 1 and sc["score"] == round(100 * (1 - 0.25 * (1 - 0.70 * 0.25)))
        assert {b["source"]: b["counted_at"] for b in sc["breakdown"]} == {"threatfox": "full", "urlhaus": "25%"}


# ---------------------------------------------------------------------------------------------------------------
# CISA KEV
# real entries from https://github.com/cisagov/kev-data (catalog 2026.12.11), plus filler to reach a realistic size
KEV_REAL = [
    {"cveID": "CVE-2021-44228", "vendorProject": "Apache", "product": "Log4j2",
     "vulnerabilityName": "Apache Log4j2 Remote Code Execution Vulnerability", "dateAdded": "2021-12-10",
     "knownRansomwareCampaignUse": "Known"},
    {"cveID": "CVE-2026-140097", "vendorProject": "Vite", "product": "Vite",
     "vulnerabilityName": "Vite Improper Encoding or Escaping of Output Vulnerability", "dateAdded": "2026-12-11",
     "knownRansomwareCampaignUse": "Unknown", "forensicTriage": "Yes", "cwes": ["CWE-116"]},
]


def kev_body(n=600, extra=()):
    filler = [{"cveID": f"CVE-2019-{10000 + i}", "vendorProject": "V", "product": "P", "vulnerabilityName": "N",
               "dateAdded": "2022-01-01", "knownRansomwareCampaignUse": "Unknown"} for i in range(n)]
    return json.dumps({"title": "CISA Catalog of Known Exploited Vulnerabilities", "catalogVersion": "2026.12.11",
                       "count": n + 2, "vulnerabilities": KEV_REAL + list(extra) + filler})


def test_kev_parser():
    bad = [{"cveID": "not-a-cve"}, "junk", {"cveID": "cve-2021-44228"}, {"cveID": "CVE-2020-1", "dateAdded": "<b>"}]
    out = F.parse_kev(kev_body(extra=bad))
    assert len(out) == 602                         # invalid ids and the lower-case duplicate dropped
    log4j = out[0]
    assert log4j == {"cve": "CVE-2021-44228", "vendor": "Apache", "product": "Log4j2",
                     "name": "Apache Log4j2 Remote Code Execution Vulnerability", "date_added": "2021-12-10",
                     "ransomware": True}
    assert out[1]["ransomware"] is False
    with pytest.raises(ValueError, match="truncated"):
        F.parse_kev(kev_body(n=10))
    with pytest.raises(ValueError):
        F.parse_kev('{"vulnerabilities": "x"}')
    with pytest.raises(Exception):
        F.parse_kev("<html>maintenance</html>")


def test_kev_is_a_catalog_not_a_map_layer(make_app):
    app = make_app(lambda fid, key: kev_body() if fid == "cisa_kev" else "1.2.3.4\n")
    with TestClient(app, base_url="http://testserver") as cl:
        cl.headers["x-csrf-token"] = do_setup(cl, app)
        src = {s["id"]: s for s in cl.get("/api/sources").json()["sources"]}["cisa_kev"]
        assert src["enabled"] and not src["requires_key"] and src["weight"] == 0
        assert src["observation_type"] == "reference_catalog"
        r = cl.post("/api/sources/cisa_kev/refresh").json()
        assert r == {"ok": True, "count": 602, "new_events": 0}
        assert cl.get("/api/map").json()["total"] == 0                  # no dots
        src = {s["id"]: s for s in cl.get("/api/sources").json()["sources"]}["cisa_kev"]
        assert src["status"] == "ok" and src["record_count"] == 602
        # a much smaller catalog is rejected and the stored one kept; a broken download too
        app.state.collector.fetcher = lambda fid, key: kev_body(n=520)
        r = cl.post("/api/sources/cisa_kev/refresh").json()
        assert not r["ok"] and "shrank" in r["error"]
        app.state.collector.fetcher = lambda fid, key: "<html>"
        assert not cl.post("/api/sources/cisa_kev/refresh").json()["ok"]
        with app.state.db.conn() as c:
            assert c.execute("SELECT COUNT(*) FROM kev").fetchone()[0] == 602


def _flow(app, name, ts):
    with app.state.db.conn() as c:
        c.execute("""INSERT INTO flows(ts,source,session_id,src_lat,src_lon,dst_lat,dst_lon,tactic,count,attack_type,attack_name)
                     VALUES(?, 'checkpoint_map', ?, 1, 2, 3, 4, '', 5, 'exploit', ?)""", (ts, name, name))


def test_kev_tags_exploits_flows_and_shodan(make_app):
    from gti.db import now
    idb = {"ip": "8.8.8.8", "ports": [443], "cpes": [], "vulns": ["CVE-2021-44228", "CVE-2023-1"], "tags": [], "hostnames": []}
    lookups = []

    def lookup(url, headers):
        lookups.append(url)
        return json.dumps(idb)
    app = make_app(lambda fid, key: kev_body() if fid == "cisa_kev" else "8.8.8.8\n", lookup_fetcher=lookup)
    col = app.state.collector
    assert col.run_source("cisa_kev")["ok"] and col.run_source("cins")["ok"]
    _flow(app, "Apache Log4j Remote Code Execution (CVE-2021-44228)", now())
    _flow(app, "Some Router RCE (CVE-2024-99999)", now())
    with app.state.db.conn() as c:
        c.execute("""INSERT INTO events(ts, ip, source, category, observation_type, detail)
                     VALUES(?, '8.8.8.8', 'remote_sensors', 'web_exploit', 'direct_observation',
                            'CVE-2026-140097 Vite path | GET /@fs/etc/passwd')""", (now(),))
    with TestClient(app, base_url="http://testserver") as cl:
        cl.headers["x-csrf-token"] = do_setup(cl, app)
        f = cl.get("/api/flows?minutes=60").json()
        ex = {e["cves"][0]: e for e in f["exploits"]}
        assert ex["CVE-2021-44228"]["kev"][0]["ransomware"] is True and ex["CVE-2021-44228"]["kev"][0]["date_added"] == "2021-12-10"
        assert ex["CVE-2024-99999"]["kev"] == []
        assert {r["attack_name"]: bool(r["kev"]) for r in f["flows"]} == {
            "Apache Log4j Remote Code Execution (CVE-2021-44228)": True, "Some Router RCE (CVE-2024-99999)": False}
        mine = cl.get("/api/exploits").json()["exploits"]
        assert mine[0]["cves"] == ["CVE-2026-140097"] and mine[0]["kev"][0]["name"].startswith("Vite")
        d = cl.get("/api/ip/8.8.8.8/lookup/internetdb").json()
        assert [k["cve"] for k in d["kev"]] == ["CVE-2021-44228"]
        assert [k["cve"] for k in cl.get("/api/ip/8.8.8.8/lookup/internetdb").json()["kev"]] == ["CVE-2021-44228"]  # cached
        assert len(lookups) == 1
        # switched off: the tags disappear everywhere, the catalog stays stored
        assert cl.put("/api/sources/cisa_kev", json={"enabled": False}).status_code == 200
        assert all(e["kev"] == [] for e in cl.get("/api/flows?minutes=60").json()["exploits"])
        assert cl.get("/api/exploits").json()["exploits"][0]["kev"] == []
        assert cl.get("/api/ip/8.8.8.8/lookup/internetdb").json()["kev"] == []


def test_kev_tags_live_flows():
    """Arcs pushed to browsers as they arrive carry the same KEV tags as the API."""
    import os
    import tempfile
    from gti.db import Database

    class Geo:
        available = False

        def lookup(self, ip):
            return {k: None for k in ("country", "city", "lat", "lon", "asn", "org")}

    class Cfg:
        max_indicators_per_source, max_events_per_run, retention_days, flow_retention_days = 1000, 100, 30, 3

    db = Database(os.path.join(tempfile.mkdtemp(), "t.db"))
    pub = []
    col = C.Collector(db, Geo(), Cfg(), publish=lambda ev, kind="event": pub.append(ev),
                      fetcher=lambda fid, key: kev_body(), journal_reader=lambda cur: ([], None))
    assert col.run_source("cisa_kev")["ok"]
    col._store_flows("checkpoint_map", 100, [{"session_id": "a", "src_lat": 1, "src_lon": 2, "dst_lat": 3, "dst_lon": 4,
                                               "count": 1, "attack_type": "exploit",
                                               "attack_name": "Apache Log4j Remote Code Execution (CVE-2021-44228)"}])
    assert pub[-1]["kev"][0]["cve"] == "CVE-2021-44228"


def test_kev_falls_back_to_cisas_github_copy(monkeypatch):
    hits = []

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            if self.path == "/cisa.json":                 # cisa.gov's CDN refusing a script
                self.send_response(403); self.send_header("Content-Length", "0"); self.end_headers()
                return
            out = kev_body().encode()
            self.send_response(200); self.send_header("Content-Length", str(len(out))); self.end_headers(); self.wfile.write(out)

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_port}"
    assert F.FEEDS["cisa_kev"]["mirror_url"].startswith("https://raw.githubusercontent.com/cisagov/kev-data/")
    monkeypatch.setitem(F.FEEDS["cisa_kev"], "url", base + "/cisa.json")
    monkeypatch.setitem(F.FEEDS["cisa_kev"], "mirror_url", base + "/mirror.json")
    try:
        assert len(F.parse_kev(C.default_fetcher("cisa_kev", None))) == 602
        # sources without a mirror still fail as before
        monkeypatch.setitem(F.FEEDS["cins"], "url", base + "/cisa.json")
        with pytest.raises(Exception):
            C.default_fetcher("cins", None)
    finally:
        srv.shutdown()
    assert hits == ["/cisa.json", "/mirror.json", "/cisa.json"]
