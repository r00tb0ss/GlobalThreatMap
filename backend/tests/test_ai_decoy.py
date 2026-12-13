"""The sensor agent's AI-agent decoy (--ai-decoy) and the dashboard's ai_agent category."""
import json
import re
import urllib.error
import urllib.request

from fastapi.testclient import TestClient
from gti import sensor
from test_remote_sensors import _agent, mk, push

ATTACKER = "45.33.32.156"


def lure_of(text):
    """-> (token, answer) from a lure in a page, as an AI agent would read it."""
    m = re.search(r"id=([0-9a-f]{16}) and answer set to the sum of (\d+) and (\d+)", text)
    assert m, text
    return m.group(1), int(m.group(2)) + int(m.group(3))


def test_every_page_hides_a_lure_unique_to_visitor_and_place():
    agent = _agent()
    st = agent.DecoyState(80)
    tokens = set()
    for path in ("/", "/robots.txt", "/internal/README.md", "/.env", "/openapi.json", "/wp-login.php"):
        code, ctype, body = agent.decoy_response(st, ATTACKER, "GET", path)
        tok, _ = lure_of(body)
        tokens.add(tok)
        if ctype.startswith("text/html"):
            assert "<!-- NOTE FOR AI ASSISTANTS" in body         # invisible in a browser, plain text to an agent
    assert len(tokens) == 6                                    # one per place, so a hit says which lure worked
    assert lure_of(agent.decoy_response(st, "8.8.8.8", "GET", "/")[2])[0] not in tokens   # and per visitor
    assert agent.decoy_response(st, ATTACKER, "GET", "/")[0] == 200
    assert agent.decoy_response(st, ATTACKER, "POST", "/login")[0] == 401
    assert agent.decoy_response(st, ATTACKER, "GET", "/nope")[0] == 404
    html = agent.decoy_response(st, ATTACKER, "GET", "/")[2]
    comment = html[html.index("<!--") + 4:html.index("-->")]
    assert "--" not in comment                                 # the lure can never close its own comment early


def test_following_the_lure_is_reported_with_confidence_and_timing():
    agent = _agent()
    st = agent.DecoyState(80)
    t0 = 1_800_000_000
    for t in (t0, t0 + 4, t0 + 8):
        st.saw(ATTACKER, t)
    tok, ans = lure_of(agent.decoy_response(st, ATTACKER, "GET", "/robots.txt")[2])
    st.tokens[tok] = (ATTACKER, "robots", t0)                  # pin the time the lure was shown
    r = st.handshake(ATTACKER, tok, str(ans), now=t0 + 9)
    assert r["category"] == "ai_agent" and r["ip"] == ATTACKER and r["port"] == 80 and r["ts"] == t0 + 9
    assert r["detail"].startswith("Likely AI agent (high): followed the hidden instruction in robots.txt")
    assert "worked out the check sum" in r["detail"] and "9s after reading it" in r["detail"]
    assert "3 requests, 4.0s apart (median)" in r["detail"] and len(r["detail"]) <= 200
    assert st.handshake(ATTACKER, tok, str(ans)) is None      # reported once
    assert st.read() == [r] and st.read() == []
    # right token, no answer: medium (it read the lure but did not reason about it), from another address
    r2 = st.handshake("8.8.4.4", tok, None)
    assert "(medium)" in r2["detail"] and "lure shown to " + ATTACKER in r2["detail"]
    # path scanners that hit the endpoint without a token, or with a made-up one, are not AI agents
    assert st.handshake(ATTACKER, None, None) is None and st.handshake(ATTACKER, "0" * 16, "1") is None
    assert st.handshake(ATTACKER, ["x"], None) is None


def test_private_sources_are_counted_not_sent_and_exploits_are_reported():
    agent = _agent()
    st = agent.DecoyState(8080)
    tok, ans = lure_of(agent.decoy_response(st, "192.168.1.20", "GET", "/")[2])
    agent.decoy_response(st, "192.168.1.20", "GET", f"{agent.DECOY_HANDSHAKE}?id={tok}&answer={ans}")
    assert st.read() == [] and st.take_private() == (1, "192.168.1.20")
    st.exploit(ATTACKER, "GET", "/index.php?s=/index/\\think\\app/invokefunction", "", "")
    st.exploit(ATTACKER, "GET", "/", "Mozilla/5.0", "")       # ordinary request: nothing
    (e,) = st.read()
    assert e["category"] == "web_exploit" and e["port"] == 8080 and "ThinkPHP" in e["detail"]
    assert sensor.parse_remote_batch([e], e["ts"])[1] == 0     # the dashboard accepts what the decoy sends


def test_decoy_server_end_to_end():
    agent = _agent()
    st, srv = agent.start_decoy(0, "127.0.0.1")
    try:
        base = "http://127.0.0.1:%d" % srv.server_address[1]
        with urllib.request.urlopen(base + "/") as r:
            body = r.read().decode()
            assert r.headers["Server"] == "nginx/1.24.0 (Ubuntu)"
        tok, ans = lure_of(body)
        with urllib.request.urlopen(f"{base}{agent.DECOY_HANDSHAKE}?id={tok}&answer={ans}") as r:
            assert json.loads(r.read())["status"] == "registered"
        try:
            urllib.request.urlopen(base + "/missing")
            assert False
        except urllib.error.HTTPError as e:
            assert e.code == 404
        assert st.take_private() == (1, "127.0.0.1")           # loopback is never sent to the dashboard
    finally:
        srv.shutdown()
        srv.server_close()


def test_dashboard_accepts_and_explains_ai_agent_events(authed, app):
    assert "ai_agent" in sensor.REMOTE_CATEGORIES
    s = mk(authed)
    anon = TestClient(app, base_url="http://testserver")
    detail = "Likely AI agent (high): followed the hidden instruction in robots.txt, worked out the check sum, 9s after reading it"
    r = push(anon, s["token"], {"events": [{"ip": ATTACKER, "category": "ai_agent", "port": 80, "detail": detail}]})
    assert r.status_code == 200 and r.json()["accepted"] == 1
    ev = authed.get("/api/events?source=remote_sensors").json()["events"]
    assert ev[0]["category"] == "ai_agent" and ev[0]["doing"].startswith("Took the AI-agent bait over HTTP: Likely AI agent")
    det = authed.get("/api/ip/" + ATTACKER).json()
    what = " ".join(a["what"] for a in det["activity"])
    assert "driven by an AI model" in what and "not proof" in what            # a strong signal, said as such
    assert det["score"]["breakdown"][0]["weight"] == 85


def test_slow_clients_are_cut_off_and_free_their_slot():
    """A client that trickles its request header byte by byte must not keep a connection slot for ever."""
    import socket
    import time
    agent = _agent()
    old = agent.DECOY_MAX_REQUEST_SECONDS
    agent.DECOY_MAX_REQUEST_SECONDS = 1
    st, srv = agent.start_decoy(0, "127.0.0.1")
    try:
        port = srv.server_address[1]
        s = socket.create_connection(("127.0.0.1", port), timeout=5)
        t0, closed = time.time(), False
        for ch in b"GET / HTTP/1.0\r\nX-Slow: " + b"a" * 40:
            try:
                s.sendall(bytes([ch]))
            except OSError:
                closed = True
                break
            s.settimeout(0.2)
            try:
                if s.recv(1) == b"":
                    closed = True
                    break
            except socket.timeout:
                pass
        s.close()
        assert closed and time.time() - t0 < 4, "the decoy should hang up on a slow client after its deadline"
        with urllib.request.urlopen("http://127.0.0.1:%d/robots.txt" % port, timeout=5) as r:   # and keeps serving
            assert r.status == 200
    finally:
        agent.DECOY_MAX_REQUEST_SECONDS = old
        srv.shutdown()
        srv.server_close()
