import datetime
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from fastapi.testclient import TestClient
from gti import collector as C, feeds as F
from conftest import do_setup

# first rows of a real response from https://isc.sans.edu/api/sources/attacks/10/?json (fetched 2026-12-01)
DSHIELD_REAL = ('[{"ip":"91.191.209.198","attacks":8153,"count":157503,"firstseen":"2022-06-13","lastseen":"2026-12-01"},'
                '{"ip":"185.94.111.1","attacks":7310,"count":92652,"firstseen":"2021-09-11","lastseen":"2026-12-01"},'
                '{"ip":"74.50.61.103","attacks":5888,"count":126939,"firstseen":"2021-11-19","lastseen":"2026-12-01"}]')
TODAY = datetime.date(2026, 12, 1)


def test_dshield_parses_real_rows():
    out = F.parse_dshield(DSHIELD_REAL, today=TODAY)
    assert [r["ip"] for r in out] == ["91.191.209.198", "185.94.111.1", "74.50.61.103"]
    assert all(r["category"] == "reported_attacker" for r in out)


def test_dshield_asks_for_the_whole_window():
    # without a date the API covers only the current UTC day, which is nearly empty just after midnight
    assert F.dshield_url(today=TODAY) == "https://isc.sans.edu/api/sources/attacks/5000/%s?json" % (
        TODAY - datetime.timedelta(days=F.DSHIELD_MAX_AGE_DAYS - 1)).isoformat()


def test_dshield_quality_filters():
    rows = [
        {"ip": "045.033.032.156", "attacks": 50, "count": 90, "firstseen": "2026-01-01", "lastseen": "2026-11-30"},   # zero-padded
        {"ip": "8.8.8.8", "attacks": 4, "count": 90, "firstseen": "2026-01-01", "lastseen": "2026-12-01"},          # too few victims
        {"ip": "8.8.4.4", "attacks": 500, "count": 900, "firstseen": "2020-01-01", "lastseen": "2026-11-20"},       # stale
        {"ip": "10.0.0.1", "attacks": 500, "count": 900, "firstseen": "2020-01-01", "lastseen": "2026-12-01"},      # private
        {"ip": "1.1.1.1", "attacks": "x", "lastseen": "2026-12-01"}, "junk", {"ip": "9.9.9.9"},                      # malformed
        {"ip": "1.0.0.1", "attacks": 5, "count": 10, "firstseen": "2026-11-29", "lastseen": "2026-11-28"},         # exactly 3 days: kept
    ]
    assert [r["ip"] for r in F.parse_dshield(json.dumps(rows), today=TODAY)] == ["45.33.32.156", "1.0.0.1"]
    with pytest.raises(ValueError):
        F.parse_dshield('{"not": "a list"}', today=TODAY)
    with pytest.raises(Exception):
        F.parse_dshield("<html>429 too many requests</html>", today=TODAY)


TF = {"query_status": "ok", "data": [
    {"id": "1", "ioc": "139.180.203.104:443", "threat_type": "botnet_cc", "ioc_type": "ip:port", "malware": "win.cobalt_strike",
     "malware_printable": "Cobalt Strike", "confidence_level": 75, "first_seen": "2026-11-30 10:00:00 UTC", "last_seen": None},
    {"id": "2", "ioc": "gaga.com", "threat_type": "botnet_cc", "ioc_type": "domain", "malware_printable": "Dridex", "confidence_level": 100},
    {"id": "3", "ioc": "45.76.1.2:8080", "threat_type": "payload_delivery", "ioc_type": "ip:port", "malware_printable": "Unknown malware",
     "confidence_level": 100},
    {"id": "4", "ioc": "198.51.100.7:80", "threat_type": "botnet_cc", "ioc_type": "ip:port", "malware_printable": "X", "confidence_level": 49},
    {"id": "5", "ioc": "10.1.1.1:443", "threat_type": "botnet_cc", "ioc_type": "ip:port", "malware_printable": "X", "confidence_level": 90},
    {"id": "6", "ioc": "[2606:4700:4700::1111]:443", "threat_type": "botnet_cc", "ioc_type": "ip:port", "malware_printable": "Mirai", "confidence_level": "90"},
    {"id": "7", "ioc": "1.2.3.4:notaport", "threat_type": "botnet_cc", "ioc_type": "ip:port", "confidence_level": 90}]}


def test_threatfox_parser():
    out = F.parse_threatfox(json.dumps(TF))
    assert out == [{"ip": "139.180.203.104", "category": "botnet_c2", "port": 443, "malware": "Cobalt Strike"},
                   {"ip": "45.76.1.2", "category": "reported_attacker", "port": 8080},      # payload server, not C2; "Unknown malware" dropped
                   {"ip": "2606:4700:4700::1111", "category": "botnet_c2", "port": 443, "malware": "Mirai"}]
    # not kept: a domain IOC, confidence 49, a private address, a non-numeric port
    assert F.parse_threatfox('{"query_status": "no_result"}') == []
    with pytest.raises(ValueError, match="Auth-Key"):
        F.parse_threatfox('{"error": "Unauthorized"}')
    with pytest.raises(ValueError):
        F.parse_threatfox('{"query_status": "ok", "data": "x"}')


def test_threatfox_needs_a_key_dshield_does_not(make_app):
    app = make_app(None)
    with TestClient(app, base_url="http://testserver") as cl:
        do_setup(cl, app)
        src = {s["id"]: s for s in cl.get("/api/sources").json()["sources"]}
        assert src["dshield"]["enabled"] is True and src["dshield"]["requires_key"] is False        # on by default
        assert src["threatfox"]["enabled"] is False and src["threatfox"]["requires_key"] is True   # off until a key is saved
        assert "auth.abuse.ch" in src["threatfox"]["description"] and "CC BY-NC-SA" in src["dshield"]["description"]


def test_threatfox_request_is_a_post_with_the_key_header(monkeypatch):
    seen = {}

    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            seen.update(method="POST", key=self.headers.get("Auth-Key"), ctype=self.headers.get("Content-Type"),
                        body=self.rfile.read(int(self.headers["Content-Length"])).decode(), ua=self.headers.get("User-Agent"))
            out = json.dumps(TF).encode()
            self.send_response(200); self.send_header("Content-Length", str(len(out))); self.end_headers(); self.wfile.write(out)

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    monkeypatch.setitem(F.FEEDS["threatfox"], "url", f"http://127.0.0.1:{srv.server_port}/api/v1/")
    try:
        body = C.default_fetcher("threatfox", "SECRET-KEY")
    finally:
        srv.shutdown()
    assert seen["method"] == "POST" and seen["key"] == "SECRET-KEY" and seen["ctype"] == "application/json"
    assert json.loads(seen["body"]) == {"query": "get_iocs", "days": 7} and seen["ua"].startswith("GlobalThreatIntel")
    assert F.parse_threatfox(body)


def test_dshield_and_threatfox_end_to_end(make_app):
    ts = datetime.date.today().isoformat()
    ds = json.dumps([{"ip": "91.191.209.198", "attacks": 8153, "count": 1, "firstseen": "2022-06-13", "lastseen": ts}])
    tf = json.dumps({"query_status": "ok", "data": [TF["data"][0]]})
    app = make_app(lambda fid, key: {"dshield": ds, "threatfox": tf}[fid])
    with app.state.db.conn() as c:
        c.execute("UPDATE sources SET api_key='K', enabled=1 WHERE id='threatfox'")
    for fid in ("dshield", "threatfox"):
        assert app.state.collector.run_source(fid)["ok"]
    with TestClient(app, base_url="http://testserver") as cl:
        do_setup(cl, app)
        a = cl.get("/api/ip/91.191.209.198").json()
        assert a["score"]["score"] == 45 and "research" in a["activity"][0]["what"]
        b = cl.get("/api/ip/139.180.203.104").json()
        assert b["score"]["score"] == 75 and "Cobalt Strike" in b["activity"][0]["what"] and b["malware"] == ["Cobalt Strike"]
        ev = cl.get("/api/events?limit=10").json()["events"]
        assert {e["doing"] for e in ev} >= {"Botnet C2 server for Cobalt Strike (port 443)", "Scanning / attacking many networks (reported to DShield)"}


def test_dshield_empty_or_stale_window_is_explained():
    # Dec 2026: ISC's per-source table stopped at lastseen 2026-12-08, so the dated window came back as "[]"
    with pytest.raises(ValueError, match="empty list.*previous data kept"):
        F.parse_dshield("[]", today=TODAY)
    stale = json.dumps([{"ip": "91.191.209.198", "attacks": 8153, "count": 1, "firstseen": "2022-06-13", "lastseen": "2026-11-20"}])
    with pytest.raises(ValueError, match="stale.*2026-11-20"):
        F.parse_dshield(stale, today=TODAY)
    # rows that are recent but all filtered for quality are not "stale": just an empty result
    few = json.dumps([{"ip": "91.191.209.198", "attacks": 2, "count": 1, "firstseen": "2022-06-13", "lastseen": "2026-12-01"}])
    assert F.parse_dshield(few, today=TODAY) == []


def test_dshield_empty_window_keeps_previous_data(make_app):
    ts = datetime.date.today().isoformat()
    good = json.dumps([{"ip": "91.191.209.198", "attacks": 8153, "count": 1, "firstseen": "2022-06-13", "lastseen": ts}])
    body = {"v": good}
    app = make_app(lambda fid, key: body["v"])
    col = app.state.collector
    assert col.run_source("dshield")["ok"]
    body["v"] = "[]"
    r = col.run_source("dshield")
    assert not r["ok"] and "ISC returned an empty list" in r["error"] and "previous data kept" in r["error"]
    with app.state.db.conn() as c:
        assert c.execute("SELECT COUNT(*) FROM indicators WHERE source='dshield' AND active=1").fetchone()[0] == 1
        assert "empty list" in c.execute("SELECT last_error FROM sources WHERE id='dshield'").fetchone()[0]
