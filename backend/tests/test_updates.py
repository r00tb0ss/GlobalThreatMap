"""Update status / request endpoints. The privileged work is done by scripts/auto-update.sh (tested on Linux)."""
import json
import os

from fastapi.testclient import TestClient

from gti import __version__
from conftest import do_setup


def client_for(make_app, monkeypatch, tmp_path, supported=True):
    st_dir = tmp_path / "updater"
    if supported:
        st_dir.mkdir()
    monkeypatch.setenv("GTI_UPDATER_STATUS", str(st_dir / "status.json"))
    app = make_app()
    return app, st_dir


def test_update_status_and_requests(make_app, monkeypatch, tmp_path):
    app, st_dir = client_for(make_app, monkeypatch, tmp_path)
    req = os.path.join(app.state.cfg.data_dir, "update-request")
    with TestClient(app, base_url="http://testserver") as cl:
        assert cl.get("/api/update").status_code == 401                       # login required
        csrf = do_setup(cl, app)
        u = cl.get("/api/update").json()
        assert u["installed"] == __version__ and u["supported"] and u["status"] is None and u["mode"] == 1
        # requests need the CSRF token, and only "check" / "install" exist
        assert cl.post("/api/update/check").status_code == 403
        cl.headers["x-csrf-token"] = csrf
        assert cl.post("/api/update/rm-rf").status_code == 404 and not os.path.exists(req)
        u = cl.post("/api/update/check").json()
        assert u["request_pending"] and open(req).read() == "check\n"
        cl.post("/api/update/install")
        assert open(req).read() == "install\n"
        # status written by the root updater is validated before it is shown
        (st_dir / "status.json").write_text(json.dumps({
            "state": "available", "message": "Update available: v1.3.0 -> v9.9.9.", "latest": "9.9.9",
            "release_url": "https://github.com/r00tb0ss/GlobalThreatMap/releases/tag/v9.9.9", "checked_at": 123}))
        st = cl.get("/api/update").json()["status"]
        assert st["state"] == "available" and st["latest"] == "9.9.9" and st["release_url"].startswith("https://github.com/")
        (st_dir / "status.json").write_text(json.dumps({"state": "available", "latest": "<script>", "release_url": "javascript:x"}))
        st = cl.get("/api/update").json()["status"]
        assert st["latest"] is None and st["release_url"] is None
        (st_dir / "status.json").write_text(json.dumps({"state": "pwned"}))
        assert cl.get("/api/update").json()["status"] is None
        (st_dir / "status.json").write_text("not json")
        assert cl.get("/api/update").json()["status"] is None
        # mode is a normal, validated setting
        assert cl.put("/api/settings", json={"auto_update": 2}).json()["auto_update"] == 2
        assert cl.get("/api/update").json()["mode"] == 2
        assert cl.put("/api/settings", json={"auto_update": 3}).status_code == 422


def test_update_requests_refused_when_not_installed(make_app, monkeypatch, tmp_path):
    app, _ = client_for(make_app, monkeypatch, tmp_path, supported=False)
    with TestClient(app, base_url="http://testserver") as cl:
        cl.headers["x-csrf-token"] = do_setup(cl, app)
        u = cl.get("/api/update").json()
        assert u["supported"] is False and "installed service" in u["note"]
        assert cl.post("/api/update/install").status_code == 409
        assert not os.path.exists(os.path.join(app.state.cfg.data_dir, "update-request"))
