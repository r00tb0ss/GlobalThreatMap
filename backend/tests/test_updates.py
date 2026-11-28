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
    monkeypatch.setenv("GTI_UPDATER_UNIT", str(tmp_path / "no-such.path"))   # only the status dir decides here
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


def test_update_upload_and_log(make_app, monkeypatch, tmp_path):
    app, st_dir = client_for(make_app, monkeypatch, tmp_path)
    up = os.path.join(app.state.cfg.data_dir, "update-upload")
    with TestClient(app, base_url="http://testserver") as cl:
        csrf = do_setup(cl, app)
        body = b"\x1f\x8b fake archive bytes"
        name = "global-threat-intel-9.9.9.tar.gz"
        assert cl.put("/api/update/upload/" + name, content=body).status_code == 403          # CSRF needed
        cl.headers["x-csrf-token"] = csrf
        # "upload" before any package was staged is refused
        assert cl.post("/api/update/upload").status_code == 409
        for bad in ("evil.sh", "global-threat-intel-9.9.tar.gz", "..%2Fgti.db", "global-threat-intel-9.9.9.zip"):
            assert cl.put("/api/update/upload/" + bad, content=body).status_code in (404, 405, 422), bad
        assert not os.path.exists(up) or not os.listdir(up)          # nothing was written
        assert cl.put("/api/update/upload/" + name, content=b"").status_code == 422
        r = cl.put("/api/update/upload/" + name, content=body)
        assert r.status_code == 200 and r.json()["upload"] == {"name": name, "size": len(body), "checksum": False}
        assert open(os.path.join(up, "package.tar.gz"), "rb").read() == body
        # checksum file: must look like a SHA-256 line
        assert cl.put("/api/update/upload/" + name + ".sha256", content=b"not a checksum").status_code == 422
        good = ("a" * 64 + "  " + name + "\n").encode()
        assert cl.put("/api/update/upload/" + name + ".sha256", content=good).json()["upload"]["checksum"] is True
        # a new package upload discards a checksum from an earlier upload
        cl.put("/api/update/upload/global-threat-intel-9.9.9-offline.tar.gz", content=body)
        assert not os.path.exists(os.path.join(up, "package.sha256"))
        # size limit (checksum files are tiny)
        assert cl.put("/api/update/upload/" + name + ".sha256", content=b"a" * 5000).status_code == 413
        # hand-over to the root updater
        assert cl.post("/api/update/upload").json()["request_pending"]
        assert open(os.path.join(app.state.cfg.data_dir, "update-request")).read() == "upload\n"
        # log written by the root updater, last 400 lines
        assert cl.get("/api/update/log").json()["log"] == ""
        (st_dir / "last.log").write_text("\n".join(f"line {i}" for i in range(500)))
        log = cl.get("/api/update/log").json()["log"].splitlines()
        assert len(log) == 400 and log[-1] == "line 499"


def test_check_works_before_the_updater_ever_ran(make_app, monkeypatch, tmp_path):
    """Regression (1.5.0): the status directory appears only after the updater's first run, so "Check again" was
    disabled right after an update. The installed .path unit must be enough."""
    monkeypatch.setenv("GTI_UPDATER_STATUS", str(tmp_path / "not-yet" / "status.json"))
    unit = tmp_path / "global-threat-intel-autoupdate.path"
    unit.write_text("[Path]\n")
    monkeypatch.setenv("GTI_UPDATER_UNIT", str(unit))
    app = make_app()
    with TestClient(app, base_url="http://testserver") as cl:
        cl.headers["x-csrf-token"] = do_setup(cl, app)
        u = cl.get("/api/update").json()
        assert u["supported"] is True and u["status"] is None
        assert cl.post("/api/update/check").status_code == 200
        assert open(os.path.join(app.state.cfg.data_dir, "update-request")).read() == "check\n"
