"""Per-IP lookups: Shodan InternetDB, GreyNoise Community, RDAP. Parsers, caching, switches, keys, errors."""
import json
import urllib.error

from fastapi.testclient import TestClient

from gti import lookups as L
from conftest import do_setup
from test_intel import fetch_with_tags

IDB = {"ip": "8.8.8.8", "ports": [53, 443, 99999, "x"], "cpes": ["cpe:/a:isc:bind:9.18"], "vulns": ["CVE-2023-1", "CVE-2022-2"],
       "tags": ["pqc"], "hostnames": ["dns.google"]}
GN = {"ip": "8.8.8.8", "noise": True, "riot": False, "classification": "malicious", "name": "unknown",
      "last_seen": "2026-11-27", "message": "Success"}
RDAP = {"handle": "NET-8-8-8-0-2", "name": "GOGL", "type": "DIRECT ALLOCATION", "startAddress": "8.8.8.0",
        "endAddress": "8.8.8.255", "port43": "whois.arin.net", "cidr0_cidrs": [{"v4prefix": "8.8.8.0", "length": 24}],
        "events": [{"eventAction": "registration", "eventDate": "2023-12-28T17:24:33-05:00"}],
        "entities": [{"roles": ["registrant"], "handle": "GOGL",
                      "vcardArray": ["vcard", [["fn", {}, "text", "Google LLC"],
                                               ["adr", {"label": "1600 Amphitheatre Parkway\nMountain View"}, "text", ["", ""]]]],
                      "entities": [{"roles": ["abuse"], "vcardArray": ["vcard", [["fn", {}, "text", "Abuse"],
                                                                                 ["email", {}, "text", "network-abuse@google.com"]]]}]}]}


def test_parsers():
    d = L.parse_internetdb(IDB)
    assert d["ports"] == [53, 443] and d["vulns"] == ["CVE-2022-2", "CVE-2023-1"] and d["hostnames"] == ["dns.google"]
    g = L.parse_greynoise(GN)
    assert g["found"] and g["classification"] == "malicious" and g["noise"] and not g["riot"]
    assert L.parse_greynoise({**GN, "classification": "<b>x</b>"})["classification"] is None
    r = L.parse_rdap(RDAP)
    assert r["org"]["name"] == "Google LLC" and r["abuse"]["email"] == "network-abuse@google.com"
    assert r["cidrs"] == ["8.8.8.0/24"] and r["registry"] == "ARIN" and r["org"]["address"] == "1600 Amphitheatre Parkway Mountain View"
    for bad in ([], "x", {"nothing": 1}):
        for fn in (L.parse_rdap,):
            try:
                fn(bad)
                raise AssertionError("expected ValueError")
            except ValueError:
                pass


def make(make_app, responder):
    calls = []

    def fetch(url, headers):
        calls.append((url, dict(headers)))
        return responder(url, headers)
    app = make_app(fetch_with_tags, lookup_fetcher=fetch)
    return app, calls


def test_lookup_endpoint_cache_switch_and_errors(make_app):
    def responder(url, headers):
        if "internetdb" in url:
            return json.dumps(IDB)
        if "rdap" in url:
            return json.dumps(RDAP)
        raise urllib.error.HTTPError(url, 404, "Not Found", {}, None)      # GreyNoise: not observed
    app, calls = make(make_app, responder)
    with TestClient(app, base_url="http://testserver") as cl:
        cl.headers["x-csrf-token"] = do_setup(cl, app)
        app.state.collector.run_source("blocklist_de")
        d = cl.get("/api/ip/8.8.8.8/lookup/internetdb").json()
        assert d["available"] and not d["cached"] and d["ports"] == [53, 443] and d["provider_name"] == "Shodan InternetDB"
        assert calls[-1][0] == "https://internetdb.shodan.io/8.8.8.8"
        assert cl.get("/api/ip/8.8.8.8/lookup/internetdb").json()["cached"] and len(calls) == 1
        g = cl.get("/api/ip/8.8.8.8/lookup/greynoise").json()
        assert g["available"] and g["found"] is False and "Not seen" in g["message"]       # 404 = not observed
        assert cl.get("/api/ip/8.8.8.8/lookup/rdap").json()["abuse"]["email"] == "network-abuse@google.com"
        # unknown provider, private IP, IP not in the database: refused without any request
        n = len(calls)
        assert cl.get("/api/ip/8.8.8.8/lookup/whois-evil").status_code == 404
        assert cl.get("/api/ip/10.0.0.1/lookup/rdap").status_code == 422
        assert cl.get("/api/ip/4.4.4.4/lookup/rdap").status_code == 404
        assert len(calls) == n
        # switched off in Settings: no request, explained
        s = cl.get("/api/settings").json()
        assert s["lookups"]["rdap"]["enabled"] and "has_key" in s["lookups"]["greynoise"]
        assert cl.put("/api/settings", json={"lookup_rdap": 0}).status_code == 200
        with app.state.db.conn() as c:
            c.execute("DELETE FROM ip_lookups")
        r = cl.get("/api/ip/8.8.8.8/lookup/rdap").json()
        assert r["available"] is False and "Settings" in r["reason"] and len(calls) == n
        assert cl.put("/api/settings", json={"lookup_rdap": 2}).status_code == 422


def test_greynoise_key_is_write_only_sent_and_scrubbed(make_app):
    KEY = "gnKEY-123_abc.def"
    mode = {"m": "429"}

    def responder(url, headers):
        if mode["m"] == "429":
            raise urllib.error.HTTPError(url, 429, "Too Many Requests", {}, None)
        if mode["m"] == "boom":
            raise RuntimeError("failed with " + headers.get("key", ""))
        return json.dumps(GN)
    app, calls = make(make_app, responder)
    with TestClient(app, base_url="http://testserver") as cl:
        cl.headers["x-csrf-token"] = do_setup(cl, app)
        app.state.collector.run_source("blocklist_de")
        r = cl.get("/api/ip/8.8.8.8/lookup/greynoise")              # no key, quota hit: says how to get more
        assert r.status_code == 502 and "25 lookups per week" in r.json()["detail"] and "key" not in calls[-1][1]
        assert cl.put("/api/settings", json={"greynoise_key": "bad key!"}).status_code == 422
        s = cl.put("/api/settings", json={"greynoise_key": KEY})
        assert s.status_code == 200 and KEY not in s.text and s.json()["lookups"]["greynoise"]["has_key"]
        assert KEY not in cl.get("/api/settings").text
        mode["m"] = "ok"
        d = cl.get("/api/ip/8.8.8.8/lookup/greynoise").json()
        assert d["classification"] == "malicious" and calls[-1][1]["key"] == KEY
        with app.state.db.conn() as c:
            c.execute("DELETE FROM ip_lookups")
        mode["m"] = "boom"
        r = cl.get("/api/ip/8.8.8.8/lookup/greynoise")
        assert r.status_code == 502 and KEY not in r.text and "***" in r.text
        mode["m"] = "429"                                          # with a key: no "get a key" advice
        assert "per week" not in cl.get("/api/ip/8.8.8.8/lookup/greynoise").json()["detail"]
        assert cl.put("/api/settings", json={"greynoise_key": ""}).json()["lookups"]["greynoise"]["has_key"] is False
