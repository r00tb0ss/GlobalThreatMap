#!/usr/bin/env bash
# Automatic updates from the project's GitHub releases. Runs as root from systemd:
#   global-threat-intel-autoupdate.timer   daily check
#   global-threat-intel-autoupdate.path    "Check now" / "Update now" pressed in the dashboard
# or by hand:  sudo gti auto-update [--check | --install]
#
# Mode (Settings -> Updates, stored in the database): 0 = off, 1 = check and notify (default), 2 = install.
# Safety:
#   - only https://api.github.com and https://github.com/<GTI_UPDATE_REPO>/releases/download/... are contacted
#   - the release archive must match the SHA-256 in its .sha256 asset (and update.sh checks it again)
#   - only newer versions are installed; update.sh backs up first and rolls back automatically on failure
#   - the dashboard's request file is written by the unprivileged service: only the words "check"/"install"
#     are honoured, it is never followed as a link, and it is deleted before anything else happens
#   - status is written to a root-owned directory that the service can only read
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib.sh
. "$HERE/lib.sh"
require_root

STATUS_DIR="/var/lib/${APP_NAME}-updater"
STATUS="$STATUS_DIR/status.json"
REQ="$DATA_DIR/update-request"
MAX_ARCHIVE_BYTES=$((200 * 1024 * 1024))

[[ -L "$CURRENT" ]] || { echo "Not installed." >&2; exit 1; }
PY="$CURRENT/venv/bin/python"
INSTALLED="$(pkg_version "$CURRENT")"
install -d -m 0755 -o root -g root "$STATUS_DIR"
install -d -m 0750 "$LOG_DIR"

write_status() {   # write_status STATE MESSAGE [LATEST] [RELEASE_URL] [LOG]
  local tmp; tmp="$(mktemp "$STATUS_DIR/.status.XXXX")"
  ST_STATE="$1" ST_MSG="$2" ST_LATEST="${3:-}" ST_URL="${4:-}" ST_LOG="${5:-}" ST_INSTALLED="$(pkg_version "$CURRENT")" \
  ST_MODE="${MODE:-}" ST_REPO="${REPO:-}" "$PY" -I -c '
import json, os, time
e = os.environ
print(json.dumps({"state": e["ST_STATE"], "message": e["ST_MSG"], "latest": e["ST_LATEST"] or None,
                  "release_url": e["ST_URL"] or None, "log": e["ST_LOG"] or None, "installed": e["ST_INSTALLED"],
                  "mode": int(e["ST_MODE"]) if e["ST_MODE"].isdigit() else None, "repo": e["ST_REPO"] or None,
                  "checked_at": int(time.time())}))' >"$tmp" && chmod 0644 "$tmp" && mv -f "$tmp" "$STATUS"
}

db_setting() {   # db_setting KEY DEFAULT  (read-only)
  "$PY" -I -c '
import sqlite3, sys
try:
    c = sqlite3.connect("file:%s?mode=ro" % sys.argv[1], uri=True, timeout=10)
    r = c.execute("SELECT value FROM settings WHERE key=?", (sys.argv[2],)).fetchone()
    print(r[0] if r else sys.argv[3])
except Exception:
    print(sys.argv[3])' "$DATA_DIR/gti.db" "$1" "$2"
}

newer() { [[ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | tail -1)" == "$1" && "$1" != "$2" ]]; }

# ---- what was asked ------------------------------------------------------------------------------------------
ACTION=scheduled
if [[ -e "$REQ" || -L "$REQ" ]]; then
  word=""
  if [[ -f "$REQ" && ! -L "$REQ" ]]; then word="$(head -c 16 -- "$REQ" | tr -cd 'a-z')"; fi
  rm -f -- "$REQ"
  [[ "$word" == install ]] && ACTION=install || ACTION=check
fi
case "${1:-}" in
  --check) ACTION=check ;;
  --install) ACTION=install ;;
  "") ;;
  *) echo "usage: sudo gti auto-update [--check | --install]" >&2; exit 2 ;;
esac

MODE="$(db_setting auto_update 1)"; [[ "$MODE" =~ ^[012]$ ]] || MODE=1
REPO="$(conf_get GTI_UPDATE_REPO r00tb0ss/GlobalThreatMap)"
if [[ ! "$REPO" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9_.-]+$ ]]; then
  write_status error "GTI_UPDATE_REPO in $CONF_FILE is not a valid owner/repository: $REPO"; exit 1
fi
if [[ "$ACTION" == scheduled && "$MODE" == 0 ]]; then
  write_status off "Automatic update checks are off (Settings -> Updates)."; exit 0
fi

WORK="$(mktemp -d /var/tmp/gti-autoupdate.XXXX)"; trap 'rm -rf "$WORK"' EXIT
LOG="$LOG_DIR/auto-update-$(date +%Y%m%d-%H%M%S).log"; : >"$LOG"; chmod 0640 "$LOG"
echo "auto-update: action=$ACTION mode=$MODE repo=$REPO installed=$INSTALLED" >>"$LOG"

# ---- latest release on GitHub ---------------------------------------------------------------------------------
if ! curl -fsS --proto =https --tlsv1.2 --max-time 30 -H "Accept: application/vnd.github+json" \
     -H "User-Agent: GlobalThreatIntel-updater/$INSTALLED" -o "$WORK/latest.json" \
     "https://api.github.com/repos/$REPO/releases/latest" 2>>"$LOG"; then
  write_status error "Could not reach GitHub to check for updates (network, or no published release in $REPO)." "" "" "$LOG"
  exit 1
fi
if ! read -r VER TAR_URL SHA_URL PAGE < <("$PY" -I -c '
import json, re, sys
repo = sys.argv[2]
d = json.load(open(sys.argv[1]))
m = re.fullmatch(r"v?(\d+\.\d+\.\d+)", d.get("tag_name") or "")
assert m and not d.get("draft") and not d.get("prerelease")
v = m.group(1)
base = "https://github.com/%s/releases/download/" % repo
urls = {a.get("name"): (a.get("browser_download_url") or "", a.get("size") or 0) for a in d.get("assets") or []}
tar, sha = urls.get("global-threat-intel-%s.tar.gz" % v), urls.get("global-threat-intel-%s.tar.gz.sha256" % v)
assert tar and sha and tar[0].startswith(base) and sha[0].startswith(base) and 0 < tar[1] <= int(sys.argv[3])
page = d.get("html_url") or ""
assert page.startswith("https://github.com/%s/releases/" % repo)
print(v, tar[0], sha[0], page)' "$WORK/latest.json" "$REPO" "$MAX_ARCHIVE_BYTES" 2>>"$LOG"); then
  write_status error "The latest GitHub release of $REPO has no valid installer package and checksum." "" "" "$LOG"
  exit 1
fi
echo "latest=$VER" >>"$LOG"

if ! newer "$VER" "$INSTALLED"; then
  write_status up_to_date "Up to date: v$INSTALLED is the latest release." "$VER" "$PAGE"; exit 0
fi
if [[ "$ACTION" != install && ! ( "$ACTION" == scheduled && "$MODE" == 2 ) ]]; then
  write_status available "Update available: v$INSTALLED -> v$VER." "$VER" "$PAGE"; exit 0
fi

# ---- download, verify, install ----------------------------------------------------------------------------------
write_status installing "Downloading and verifying v$VER..." "$VER" "$PAGE" "$LOG"
ARCH="$WORK/global-threat-intel-$VER.tar.gz"
if ! curl -fsSL --proto =https --proto-redir =https --tlsv1.2 --max-time 900 --max-filesize "$MAX_ARCHIVE_BYTES" \
       -o "$ARCH" "$TAR_URL" 2>>"$LOG" ||
   ! curl -fsSL --proto =https --proto-redir =https --tlsv1.2 --max-time 60 --max-filesize 4096 \
       -o "$ARCH.sha256" "$SHA_URL" 2>>"$LOG"; then
  write_status failed "Download of v$VER failed. Nothing was changed." "$VER" "$PAGE" "$LOG"; exit 1
fi
want="$(awk 'NR==1{print $1}' "$ARCH.sha256")"; name="$(awk 'NR==1{print $2}' "$ARCH.sha256")"
got="$(sha256sum "$ARCH" | awk '{print $1}')"
if [[ ! "$want" =~ ^[0-9a-f]{64}$ || "${name#\*}" != "global-threat-intel-$VER.tar.gz" || "$got" != "$want" ]]; then
  echo "checksum FAILED: want=$want got=$got name=$name" >>"$LOG"
  write_status failed "Checksum verification of v$VER FAILED. The download was discarded; nothing was changed." "$VER" "$PAGE" "$LOG"
  exit 1
fi
echo "checksum ok $got" >>"$LOG"
write_status installing "Installing v$VER (backup first; automatic rollback on failure)..." "$VER" "$PAGE" "$LOG"
if "$CURRENT/update.sh" "$ARCH" --yes >>"$LOG" 2>&1; then
  write_status installed "Updated v$INSTALLED -> v$(pkg_version "$CURRENT")." "$VER" "$PAGE" "$LOG"
else
  write_status failed "Installing v$VER failed; the previous version was restored (see log)." "$VER" "$PAGE" "$LOG"
  exit 1
fi
