"""Packaging consistency: every Python version the installer accepts must be locked and bundled offline,
and the shell scripts must not use df options that the uutils df of Ubuntu 25.10+ rejects."""
import os
import re

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))


def read(*p):
    with open(os.path.join(ROOT, *p), encoding="utf-8") as f:
        return f.read()


def accepted_minors():
    lib = read("scripts", "lib.sh")
    lo = int(re.search(r"^MIN_PY_MINOR=(\d+)", lib, re.M).group(1))
    hi = int(re.search(r"^MAX_PY_MINOR=(\d+)", lib, re.M).group(1))
    return {f"3{m}" for m in range(lo, hi + 1)}


def test_python_versions_in_step():
    want = accepted_minors()
    lock_py = set(re.search(r"^PYTHONS = \[(.*)\]", read("scripts", "lock_requirements.py"), re.M).group(1)
                  .replace('"', "").replace(" ", "").split(","))
    bundle_py = set(re.search(r"^for py in ([\d ]+);", read("scripts", "build-release.sh"), re.M).group(1).split())
    assert lock_py == want, "lock_requirements.py PYTHONS must match MIN_PY_MINOR..MAX_PY_MINOR"
    assert bundle_py == want, "build-release.sh offline wheels must match MIN_PY_MINOR..MAX_PY_MINOR"
    lib = read("scripts", "lib.sh")
    for m in want:                                     # python_bin() also looks for python3.N by name
        assert f"python{m[0]}.{m[1:]}" in lib


def test_lock_has_native_wheels_for_every_accepted_python():
    lock = read("requirements", "requirements.lock")
    n = len(accepted_minors())
    # native packages need one wheel per (python, arch); 2 archs (x86_64, aarch64)
    for pkg in ("pydantic-core", "websockets", "maxminddb"):
        block = re.search(rf"^{pkg}==.*?(?=^\S)", lock + "\nend", re.M | re.S).group(0)
        assert block.count("--hash=sha256:") >= 2 * n, f"{pkg}: expected wheels for {n} Python versions x 2 archs"


def test_scripts_use_portable_df():
    for f in ("install.sh", "update.sh", "backup.sh", "health-check.sh", "uninstall.sh", "restore.sh",
              os.path.join("scripts", "lib.sh"), os.path.join("scripts", "gti"), os.path.join("scripts", "update-geoip.sh"),
              os.path.join("scripts", "auto-update.sh")):
        for line in read(f).splitlines():
            if re.search(r"\bdf\b", line) and not line.lstrip().startswith("#"):
                assert "df -Pk" in line, f"{f}: use free_mb_of / 'df -Pk' (uutils df rejects -m): {line.strip()}"


def test_https_unit_does_not_read_the_closed_config_dir():
    # 1.7.0 regression: Caddy runs as a DynamicUser and /etc/global-threat-intel is 0750 root:gti, so
    # "--config /etc/global-threat-intel/Caddyfile" failed with "permission denied" on every server.
    unit = open(os.path.join(ROOT, "services", "global-threat-intel-https.service"), encoding="utf-8").read()
    assert "DynamicUser=yes" in unit
    assert "LoadCredential=Caddyfile:/etc/global-threat-intel/Caddyfile" in unit
    exec_lines = [l for l in unit.splitlines() if l.startswith("Exec")]
    assert exec_lines and all("/etc/global-threat-intel" not in l for l in exec_lines)
    assert any("${CREDENTIALS_DIRECTORY}/Caddyfile" in l for l in exec_lines)


def test_update_refreshes_https_only_after_the_dashboard_is_healthy():
    # 1.7.2 regression: refresh_https_config checks /api/health through Caddy, but update.sh ran it while the
    # dashboard was stopped, so the check always failed and every update kept the old Caddyfile.
    src = open(os.path.join(ROOT, "update.sh"), encoding="utf-8").read()
    refresh = src.index("refresh_https_config")
    assert src.index('wait_healthy "$PORT"') < refresh
    assert src.index("run start_service start") < refresh
