#!/usr/bin/env bash
# Updates from the project's GitHub releases, or from a release package uploaded in the dashboard. Runs as root:
#   global-threat-intel-autoupdate.timer   daily check
#   global-threat-intel-autoupdate.path    "Check again" / "Update now" / an uploaded package in the dashboard
# or by hand:  sudo gti auto-update [--check | --install]
#
# Mode (Settings -> Update, stored in the database): 0 = off, 1 = check and notify (default), 2 = install.
# Safety:
#   - only https://api.github.com and https://github.com/<GTI_UPDATE_REPO>/releases/download/... are contacted
#   - a downloaded archive must match the SHA-256 in its release's .sha256 asset (update.sh checks it again)
#   - an uploaded archive is first copied (no symlinks, size-limited) into a root-owned directory, so it cannot be
#     swapped after it is checked. If its version is published on GitHub it must match GitHub's checksum (an
#     uploaded .sha256 is then ignored); otherwise it must match the uploaded .sha256; with neither it is refused
#   - only newer versions are installed; update.sh backs up first and rolls back automatically on failure
#   - the dashboard's request file is written by the unprivileged service: only the words check/install/upload
#     are honoured, it is never followed as a link, and it is deleted before anything else happens
#   - status and the last log are written to a root-owned directory that the service can only read
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib.sh
. "$HERE/lib.sh"
require_root

STATUS_DIR="/var/lib/${APP_NAME}-updater"
STATUS="$STATUS_DIR/status.json"
REQ="$DATA_DIR/update-request"
UP="$DATA_DIR/update-upload"
MAX_ARCHIVE_BYTES=$((200 * 1024 * 1024))

[[ -L "$CURRENT" ]] || { echo "Not installed." >&2; exit 1; }
PY="$CURRENT/venv/bin/python"
INSTALLED="$(pkg_version "$CURRENT")"
install -d -m 0755 -o root -g root "$STATUS_DIR"
install -d -m 0750 "$LOG_DIR"

write_status() {   # write_status STATE MESSAGE [LATEST] [RELEASE_URL]
  local tmp; tmp="$(mktemp "$STATUS_DIR/.status.XXXX")"
  ST_STATE="$1" ST_MSG="$2" ST_LATEST="${3:-}" ST_URL="${4:-}" ST_INSTALLED="$(pkg_version "$CURRENT")" \
  ST_MODE="${MODE:-}" ST_REPO="${REPO:-}" "$PY" -I -c '
import json, os, time
e = os.environ
print(json.dumps({"state": e["ST_STATE"], "message": e["ST_MSG"], "latest": e["ST_LATEST"] or None,
                  "release_url": e["ST_URL"] or None, "installed": e["ST_INSTALLED"],
                  "mode": int(e["ST_MODE"]) if e["ST_MODE"].isdigit() else None, "repo": e["ST_REPO"] or None,
                  "checked_at": int(time.time())}))' >"$tmp" && chmod 0644 "$tmp" && mv -f "$tmp" "$STATUS"
  echo "status: $1: $2" >>"${LOG:-/dev/null}"
}

publish_log() {   # last 400 lines of this run's log, readable by the dashboard ("Update log")
  [[ -n "${LOG:-}" && -f "$LOG" ]] || return 0
  local tmp; tmp="$(mktemp "$STATUS_DIR/.log.XXXX")"
  tail -n 400 "$LOG" >"$tmp" && chmod 0644 "$tmp" && mv -f "$tmp" "$STATUS_DIR/last.log"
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

safe_copy() {   # safe_copy SRC DEST MAXBYTES: regular file only, never through a symlink, size-limited
  "$PY" -I -c '
import os, stat, sys
src, dst, limit = sys.argv[1], sys.argv[2], int(sys.argv[3])
fd = os.open(src, os.O_RDONLY | os.O_NOFOLLOW)
st = os.fstat(fd)
if not stat.S_ISREG(st.st_mode) or st.st_size > limit or st.st_size == 0:
    raise SystemExit("not a regular file of acceptable size")
out = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
n = 0
while True:
    b = os.read(fd, 1 << 20)
    if not b:
        break
    n += len(b)
    if n > limit:
        raise SystemExit("file grew beyond the size limit")
    os.write(out, b)
os.close(out); os.close(fd)' "$1" "$2" "$3"
}

newer() { [[ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | tail -1)" == "$1" && "$1" != "$2" ]]; }
gh_api() { curl -fsS --proto =https --tlsv1.2 --max-time 30 -H "Accept: application/vnd.github+json" \
             -H "User-Agent: GlobalThreatIntel-updater/$INSTALLED" "$@"; }

# ---- what was asked ------------------------------------------------------------------------------------------
ACTION=scheduled
if [[ -e "$REQ" || -L "$REQ" ]]; then
  word=""
  if [[ -f "$REQ" && ! -L "$REQ" ]]; then word="$(head -c 16 -- "$REQ" | tr -cd 'a-z')"; fi
  rm -f -- "$REQ"
  case "$word" in install|upload) ACTION="$word" ;; *) ACTION=check ;; esac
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
  write_status off "Automatic update checks are off."; exit 0
fi

WORK="$(mktemp -d /var/tmp/gti-autoupdate.XXXX)"
LOG="$LOG_DIR/auto-update-$(date +%Y%m%d-%H%M%S).log"; : >"$LOG"; chmod 0640 "$LOG"
trap 'publish_log; rm -rf "$WORK"' EXIT
echo "== Global Threat Intel update $(date) ==" >>"$LOG"
echo "-- action=$ACTION mode=$MODE repo=$REPO installed=v$INSTALLED" >>"$LOG"

install_archive() {   # install_archive ARCHIVE VERSION SHA256 HOW  (archive already verified)
  local arch="$1" ver="$2" sha="$3" how="$4" page="${5:-}"
  local final="$WORK/global-threat-intel-$ver.tar.gz"
  [[ "$arch" == "$final" ]] || mv -f "$arch" "$final"
  printf '%s  %s\n' "$sha" "global-threat-intel-$ver.tar.gz" >"$final.sha256"
  write_status installing "Installing v$ver ($how). The database is backed up first and the previous version is restored automatically on failure." "$ver" "$page"
  echo "-- installing (update.sh)" >>"$LOG"
  if "$CURRENT/update.sh" "$final" --yes >>"$LOG" 2>&1; then
    write_status installed "Updated v$INSTALLED -> v$(pkg_version "$CURRENT")." "$ver" "$page"
  else
    write_status failed "Installing v$ver failed; the previous version was restored (see the update log)." "$ver" "$page"
    return 1
  fi
}

# ---- an uploaded package ------------------------------------------------------------------------------------------
if [[ "$ACTION" == upload ]]; then
  write_status checking "Verifying the uploaded package..."
  fail_up() { rm -f -- "$UP/package.tar.gz" "$UP/package.sha256" "$UP/package.json"; write_status failed "$1"; exit 1; }
  [[ -d "$UP" && ! -L "$UP" ]] || fail_up "No uploaded package found."
  echo "-- copying the uploaded package to a root-only directory" >>"$LOG"
  safe_copy "$UP/package.tar.gz" "$WORK/upload.tar.gz" "$MAX_ARCHIVE_BYTES" 2>>"$LOG" || fail_up "The uploaded package could not be read safely."
  has_sum=0
  if [[ -e "$UP/package.sha256" || -L "$UP/package.sha256" ]]; then
    safe_copy "$UP/package.sha256" "$WORK/upload.sha256" 4096 2>>"$LOG" && has_sum=1
  fi
  rm -f -- "$UP/package.tar.gz" "$UP/package.sha256" "$UP/package.json"
  # the version comes from inside the archive, not from the uploaded file name
  VER="$(tar -xzOf "$WORK/upload.tar.gz" --wildcards '*/VERSION' 2>/dev/null | head -1 | tr -d ' \r\n')"
  [[ "$VER" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { write_status failed "The uploaded file is not a Global Threat Intel release package."; exit 1; }
  got="$(sha256sum "$WORK/upload.tar.gz" | awk '{print $1}')"
  echo "-- uploaded package: v$VER sha256 $got" >>"$LOG"
  newer "$VER" "$INSTALLED" || { write_status failed "The uploaded v$VER is not newer than the installed v$INSTALLED. Nothing was changed."; exit 1; }
  echo "-- looking up the checksum published on GitHub for v$VER" >>"$LOG"
  how=""
  if gh_api -o "$WORK/tag.json" "https://api.github.com/repos/$REPO/releases/tags/v$VER" 2>>"$LOG"; then
    sums="$("$PY" -I -c '
import json, sys
d = json.load(open(sys.argv[1]))
base = "https://github.com/%s/releases/download/" % sys.argv[2]
for a in d.get("assets") or []:
    n, u = a.get("name") or "", a.get("browser_download_url") or ""
    if n in ("global-threat-intel-%s.tar.gz.sha256" % sys.argv[3], "global-threat-intel-%s-offline.tar.gz.sha256" % sys.argv[3]) and u.startswith(base):
        print(u)' "$WORK/tag.json" "$REPO" "$VER" 2>>"$LOG")"
    published=""
    for u in $sums; do
      curl -fsSL --proto =https --proto-redir =https --tlsv1.2 --max-time 60 --max-filesize 4096 "$u" 2>>"$LOG" \
        | awk 'NR==1{print $1}' >>"$WORK/published.txt"
    done
    [[ -s "$WORK/published.txt" ]] && published="$(cat "$WORK/published.txt")"
    if [[ -z "$published" ]]; then
      write_status failed "v$VER is published on GitHub but its checksum could not be downloaded. Nothing was changed."; exit 1
    fi
    if grep -qxF "$got" <<<"$published"; then
      how="checksum verified against the GitHub release"
    else
      echo "-- CHECKSUM MISMATCH: not one of the checksums published for v$VER" >>"$LOG"
      write_status failed "The uploaded package does NOT match the checksum published on GitHub for v$VER. It was discarded; nothing was changed."
      exit 1
    fi
  elif ((has_sum)); then
    want="$(awk 'NR==1{print $1}' "$WORK/upload.sha256")"
    if [[ "$want" =~ ^[0-9a-f]{64}$ && "$want" == "$got" ]]; then
      how="v$VER is not published on GitHub (or GitHub is unreachable): checksum verified against the uploaded .sha256 file only, so trust depends on where you got the files"
    else
      echo "-- CHECKSUM MISMATCH with the uploaded .sha256" >>"$LOG"
      write_status failed "The uploaded package does NOT match the uploaded .sha256 file. It was discarded; nothing was changed."; exit 1
    fi
  else
    write_status failed "v$VER is not published on GitHub (or GitHub is unreachable), and no .sha256 file was uploaded with it. Upload the matching .sha256 too. Nothing was changed."
    exit 1
  fi
  echo "-- $how" >>"$LOG"
  install_archive "$WORK/upload.tar.gz" "$VER" "$got" "$how" || exit 1
  exit 0
fi

# ---- latest release on GitHub ---------------------------------------------------------------------------------
write_status checking "Checking GitHub for a newer release..."
echo "-- checking https://github.com/$REPO/releases" >>"$LOG"
if ! gh_api -o "$WORK/latest.json" "https://api.github.com/repos/$REPO/releases/latest" 2>>"$LOG"; then
  write_status error "Could not reach GitHub to check for updates (network, or no published release in $REPO)."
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
  write_status error "The latest GitHub release of $REPO has no valid installer package and checksum."
  exit 1
fi
echo "-- latest release: v$VER" >>"$LOG"

if ! newer "$VER" "$INSTALLED"; then
  write_status up_to_date "v$INSTALLED is the newest release." "$VER" "$PAGE"; exit 0
fi
if [[ "$ACTION" != install && ! ( "$ACTION" == scheduled && "$MODE" == 2 ) ]]; then
  write_status available "v$VER is available (you have v$INSTALLED)." "$VER" "$PAGE"; exit 0
fi

# ---- download, verify, install ----------------------------------------------------------------------------------
write_status installing "Downloading and verifying v$VER..." "$VER" "$PAGE"
ARCH="$WORK/global-threat-intel-$VER.tar.gz"
echo "-- downloading $TAR_URL" >>"$LOG"
if ! curl -fsSL --proto =https --proto-redir =https --tlsv1.2 --max-time 900 --max-filesize "$MAX_ARCHIVE_BYTES" \
       -o "$ARCH" "$TAR_URL" 2>>"$LOG" ||
   ! curl -fsSL --proto =https --proto-redir =https --tlsv1.2 --max-time 60 --max-filesize 4096 \
       -o "$ARCH.sha256" "$SHA_URL" 2>>"$LOG"; then
  write_status failed "Download of v$VER failed. Nothing was changed." "$VER" "$PAGE"; exit 1
fi
echo "-- verifying the SHA-256 checksum" >>"$LOG"
want="$(awk 'NR==1{print $1}' "$ARCH.sha256")"; name="$(awk 'NR==1{print $2}' "$ARCH.sha256")"
got="$(sha256sum "$ARCH" | awk '{print $1}')"
if [[ ! "$want" =~ ^[0-9a-f]{64}$ || "${name#\*}" != "global-threat-intel-$VER.tar.gz" || "$got" != "$want" ]]; then
  echo "-- CHECKSUM FAILED: want=$want got=$got name=$name" >>"$LOG"
  write_status failed "Checksum verification of v$VER FAILED. The download was discarded; nothing was changed." "$VER" "$PAGE"
  exit 1
fi
echo "-- checksum ok $got" >>"$LOG"
install_archive "$ARCH" "$VER" "$got" "checksum verified against the GitHub release" "$PAGE" || exit 1
