import json
import time

from fastapi.testclient import TestClient
from gti import sensor
from gti.db import MIGRATIONS, Database
from conftest import do_setup

GOOD = [
    {"ip": "45.33.32.156", "category": "ssh_bruteforce"},
    {"ip": "45.33.32.156", "category": "ssh_bruteforce", "port": 2222},
    {"ip": "185.220.101.1", "category": "blocked_connection", "port": 3389, "proto": "TCP"},
]
BAD = [
    {"ip": "192.168.1.5", "category": "ssh_bruteforce"},          # private: ignored
    {"ip": "8.8.8.8", "category": "made_up"},                       # unknown category
    {"ip": "not-an-ip", "category": "ssh_bruteforce"},
    "string", {"category": "ssh_bruteforce"},
]


def test_parse_remote_batch_validates_everything():
    now = int(time.time())
    recs, bad = sensor.parse_remote_batch(GOOD + BAD, now)
    assert len(recs) == 3 and bad == 5
    assert recs[0]["port"] == 2222 or recs[0]["port"] == 22
    assert recs[2] == {"ip": "185.220.101.1", "category": "blocked_connection", "port": 3389, "proto": "tcp", "ts": now}
    # timestamps: far future / far past are clamped to now, sane ones kept
    r, _ = sensor.parse_remote_batch([{"ip": "8.8.8.8", "category": "ssh_bruteforce", "ts": now + 10**6},
                                      {"ip": "8.8.4.4", "category": "ssh_bruteforce", "ts": now - 60}], now)
    assert r[0]["ts"] == now and r[1]["ts"] == now - 60
    assert sensor.parse_remote_batch("nope", now) == ([], 0)
    big, bad = sensor.parse_remote_batch(GOOD * 400, now)
    assert len(big) == sensor.REMOTE_MAX_EVENTS and bad == 1200 - 500


def mk(authed, **kw):
    r = authed.post("/api/sensors", json={"name": "Garage Pi", **kw})
    assert r.status_code == 200, r.text
    return r.json()


def push(client, token, body, **kw):
    return client.post("/api/sensors/ingest", json=body, headers={"authorization": f"Bearer {token}", "x-csrf-token": ""}, **kw)


def test_sensor_lifecycle_and_ingest(authed, app):
    s = mk(authed, lat=51.5, lon=-0.1)
    assert s["status"] == "never" and "." in s["token"] and s["lat"] == 51.5
    listed = authed.get("/api/sensors").json()
    assert [x["id"] for x in listed["sensors"]] == [s["id"]] and "token" not in json.dumps(listed)
    with app.state.db.conn() as c:     # only a hash is stored
        assert s["token"].split(".")[1] not in json.dumps([tuple(r) for r in c.execute("SELECT * FROM sensors")])
    anon = TestClient(app, base_url="http://testserver")     # no cookie: the bearer token alone is the credential
    r = push(anon, s["token"], {"version": "1.6.0", "events": GOOD + BAD})
    assert r.status_code == 200 and r.json()["accepted"] == 3 and r.json()["rejected"] == 5
    d = authed.get("/api/sensors").json()["sensors"][0]
    assert d["status"] == "online" and d["events_total"] == 3 and d["last_version"] == "1.6.0"
    ev = authed.get("/api/events?source=remote_sensors").json()["events"]
    assert ev and all(e["sensor_id"] == s["id"] and e["observation_type"] == "direct_observation" for e in ev)
    assert "one of your sensors" in ev[0]["doing"]
    det = authed.get("/api/ip/185.220.101.1").json()
    assert det["observed"] is True and "remote sensor" in det["activity"][0]["what"]
    src = {x["id"]: x for x in authed.get("/api/sources").json()["sources"]}["remote_sensors"]
    assert src["status"] == "ok" and src["next_run"] is None and src["observation_type"] == "direct_observation"
    # heartbeat (no events) still updates last_seen
    assert push(anon, s["token"], {"events": []}).json()["accepted"] == 0


def test_ingest_auth_and_limits(authed, app):
    s = mk(authed)
    anon = TestClient(app, base_url="http://testserver")
    assert push(anon, "nope", {}).status_code == 401
    assert push(anon, s["id"] + ".wrongsecret", {}).status_code == 401
    assert anon.post("/api/sensors/ingest", json={}).status_code == 401
    # other sensor's id with this sensor's secret fails
    other = mk(authed, name="Other")
    assert push(anon, other["id"] + "." + s["token"].split(".")[1], {}).status_code == 401
    # 5 failures lock the client address
    for _ in range(5):
        push(anon, "bad.token", {})
    assert push(anon, s["token"], {"events": []}).status_code == 429


def test_disable_rotate_delete(authed, app):
    s = mk(authed)
    anon = TestClient(app, base_url="http://testserver")
    assert push(anon, s["token"], {"events": GOOD}).status_code == 200
    assert authed.put(f"/api/sensors/{s['id']}", json={"enabled": False}).json()["status"] == "disabled"
    assert push(anon, s["token"], {"events": GOOD}).status_code == 403
    authed.put(f"/api/sensors/{s['id']}", json={"enabled": True})
    new = authed.post(f"/api/sensors/{s['id']}/rotate").json()["token"]
    assert new != s["token"] and new.split(".")[0] == s["id"]
    assert push(anon, s["token"], {"events": []}).status_code == 401
    assert push(anon, new, {"events": []}).status_code == 200
    # rename + move + clear location
    u = authed.put(f"/api/sensors/{s['id']}", json={"name": "Renamed", "lat": 1, "lon": 2}).json()
    assert u["name"] == "Renamed" and (u["lat"], u["lon"]) == (1, 2)
    assert authed.put(f"/api/sensors/{s['id']}", json={"lat": None, "lon": None}).json()["lat"] is None
    assert authed.delete(f"/api/sensors/{s['id']}").status_code == 200
    assert push(anon, new, {"events": []}).status_code == 401
    assert authed.delete(f"/api/sensors/{s['id']}").status_code == 404


def test_sensor_input_validation_and_auth_required(authed, app):
    for bad in ({}, {"name": ""}, {"name": "x" * 41}, {"name": "ok", "lat": 91, "lon": 0}, {"name": "ok", "lat": 5},
                {"name": "ok", "lat": True, "lon": 1}):
        assert authed.post("/api/sensors", json=bad).status_code == 422, bad
    anon = TestClient(app, base_url="http://testserver")
    assert anon.get("/api/sensors").status_code == 401
    assert anon.post("/api/sensors", json={"name": "x"}).status_code in (401, 403)
    for i in range(20):
        authed.post("/api/sensors", json={"name": f"s{i}"})
    assert authed.post("/api/sensors", json={"name": "one too many"}).status_code == 409


def test_source_disabled_rejects_ingest(authed, app):
    s = mk(authed)
    authed.put("/api/sources/remote_sensors", json={"enabled": False})
    anon = TestClient(app, base_url="http://testserver")
    assert push(anon, s["token"], {"events": GOOD}).status_code == 409


def test_body_limits(authed, app):
    s = mk(authed)
    anon = TestClient(app, base_url="http://testserver")
    h = {"authorization": f"Bearer {s['token']}"}
    assert anon.post("/api/sensors/ingest", content=b"{not json", headers=h).status_code == 400
    assert anon.post("/api/sensors/ingest", content=b"[1,2]", headers=h).status_code == 400
    assert anon.post("/api/sensors/ingest", content=b"x" * 1_000_001, headers=h).status_code == 413


def test_migration_v5_to_v6(tmp_path):
    import sqlite3
    p = str(tmp_path / "old.db")
    con = sqlite3.connect(p)
    con.execute("CREATE TABLE schema_version(v INTEGER NOT NULL)")
    for i, m in enumerate(MIGRATIONS[:5], 1):
        con.executescript(m)
        con.execute("INSERT INTO schema_version(v) VALUES(?)", (i,))
    con.execute("INSERT INTO events(ts,ip,source,category,observation_type) VALUES(1,'8.8.8.8','feodo','botnet_c2','third_party_report')")
    con.commit(); con.close()
    db = Database(p)
    assert db.schema_version() == 6
    with db.conn() as c:
        assert c.execute("SELECT sensor_id FROM events").fetchone()[0] is None
        assert c.execute("SELECT COUNT(*) FROM sensors").fetchone()[0] == 0


def _agent():
    import importlib.util, os
    p = os.path.join(os.path.dirname(__file__), "..", "..", "frontend", "gti-sensor-agent.py")
    spec = importlib.util.spec_from_file_location("gti_sensor_agent", p)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def test_agent_parses_exactly_like_the_dashboard_sensor():
    from test_sensor import LINES
    agent = _agent()
    for ident, msg in LINES:
        assert agent.parse_line(ident, msg) == sensor.parse_line(ident, msg), msg
    assert agent.trusted({"_UID": "0"}) and agent.trusted({"_TRANSPORT": "kernel"})
    assert not agent.trusted({"_UID": "1000"}) and not agent.trusted({})


def test_agent_follows_cowrie_log(tmp_path):
    agent = _agent()
    log = tmp_path / "cowrie.json"
    log.write_text(json.dumps({"eventid": "cowrie.login.failed", "src_ip": "45.33.32.156", "timestamp": "2020-01-01T00:00:00.000000Z"}) + "\n")
    tail = agent.CowrieTail(str(log))
    assert tail.read() == []                       # first start: existing history is not re-sent
    with open(log, "a") as f:
        f.write(json.dumps({"eventid": "cowrie.login.failed", "src_ip": "45.33.32.156", "dst_port": 2222}) + "\n")
        f.write(json.dumps({"eventid": "cowrie.command.input", "src_ip": "8.8.8.8"}) + "\n")      # not an attack event
        f.write(json.dumps({"eventid": "cowrie.session.connect", "src_ip": "10.0.0.1"}) + "\n")    # private
        f.write('{"eventid": "cowrie.login.failed", "src_ip": "8.8.4.4"')                          # partial line: wait
    r = tail.read()
    assert len(r) == 1 and r[0]["ip"] == "45.33.32.156" and r[0]["port"] == 2222 and r[0]["category"] == "ssh_bruteforce"
    with open(log, "a") as f:
        f.write("}\n")
    assert [x["ip"] for x in tail.read()] == ["8.8.4.4"]
    log.write_text("")                              # rotation/truncation: start again from the top
    with open(log, "a") as f:
        f.write(json.dumps({"eventid": "cowrie.login.success", "src_ip": "1.1.1.1"}) + "\n")
    assert [x["ip"] for x in tail.read()] == ["1.1.1.1"]


def test_agent_warns_once_about_a_missing_cowrie_log_and_recovers(tmp_path, capsys):
    # a wrong --cowrie-log path used to be silent: the agent looked healthy but never sent anything
    agent = _agent()
    log = tmp_path / "cowrie.json"
    tail = agent.CowrieTail(str(log))
    assert tail.read() == [] and tail.read() == []
    out = capsys.readouterr().out
    assert out.count("WARNING: Cowrie log") == 1 and "not found" in out       # once, not every cycle
    log.write_text(json.dumps({"eventid": "cowrie.login.failed", "src_ip": "45.33.32.156"}) + "\n")
    assert tail.read() == []                                                     # appears: follow from its end
    out = capsys.readouterr().out
    assert "readable again" in out and "following Cowrie log" in out
    with open(log, "a") as f:
        f.write(json.dumps({"eventid": "cowrie.login.failed", "src_ip": "45.33.32.156"}) + "\n")
    assert [x["ip"] for x in tail.read()] == ["45.33.32.156"]


def test_agent_reports_a_missing_cowrie_folder(tmp_path, capsys):
    agent = _agent()
    agent.CowrieTail(str(tmp_path / "nope" / "cowrie.json")).read()
    assert "folder" in capsys.readouterr().out


def test_agent_counts_private_sources(tmp_path):
    agent = _agent()
    log = tmp_path / "cowrie.json"
    log.write_text("")
    tail = agent.CowrieTail(str(log))
    tail.read()
    with open(log, "a") as f:
        for ip in ("192.168.0.1", "172.17.0.1", "45.33.32.156"):
            f.write(json.dumps({"eventid": "cowrie.session.connect", "src_ip": ip}) + "\n")
        f.write(json.dumps({"eventid": "cowrie.command.input", "src_ip": "10.0.0.9"}) + "\n")   # not an attack event
    assert [x["ip"] for x in tail.read()] == ["45.33.32.156"]
    assert tail.take_private() == (2, "172.17.0.1")
    assert tail.take_private() == (0, None)


def test_agent_permission_problem_is_reported(tmp_path, capsys):
    import os
    import pytest
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        pytest.skip("root can read anything")
    agent = _agent()
    d = tmp_path / "locked"
    d.mkdir()
    (d / "cowrie.json").write_text("")
    d.chmod(0)
    try:
        agent.CowrieTail(str(d / "cowrie.json")).read()
    finally:
        d.chmod(0o755)
    assert "permission denied" in capsys.readouterr().out
