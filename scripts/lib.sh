# shellcheck shell=bash
# shellcheck disable=SC2034  # variables here are used by the scripts that source this file
# Shared helpers for install.sh / update.sh / uninstall.sh / backup.sh / restore.sh / health-check.sh
# Sourced, never executed directly.

APP_NAME="global-threat-intel"
APP_TITLE="Global Threat Intelligence Platform"
PREFIX="/opt/${APP_NAME}"
RELEASES="${PREFIX}/releases"
CURRENT="${PREFIX}/current"
CONF_DIR="/etc/${APP_NAME}"
CONF_FILE="${CONF_DIR}/gti.env"
DATA_DIR="/var/lib/${APP_NAME}"
GEOIP_DIR="${DATA_DIR}/geoip"
BACKUP_DIR="/var/backups/${APP_NAME}"
LOG_DIR="/var/log/${APP_NAME}"
SVC_USER="gti"
SERVICE="${APP_NAME}.service"
UNITS=("${APP_NAME}.service" "${APP_NAME}-backup.service" "${APP_NAME}-backup.timer"
       "${APP_NAME}-geoip.service" "${APP_NAME}-geoip.timer"
       "${APP_NAME}-autoupdate.service" "${APP_NAME}-autoupdate.timer" "${APP_NAME}-autoupdate.path"
       "${APP_NAME}-https.service")
# timers/paths that are enabled and started at install and on every update (idempotent)
ACTIVATE_UNITS=("${APP_NAME}-backup.timer" "${APP_NAME}-geoip.timer" "${APP_NAME}-autoupdate.timer" "${APP_NAME}-autoupdate.path")
CLI="/usr/local/sbin/gti"
HTTPS_SERVICE="${APP_NAME}-https.service"
CADDYFILE="${CONF_DIR}/Caddyfile"
HTTPS_STATE="/var/lib/${APP_NAME}-https"
HTTPS_ROOT_CA="${HTTPS_STATE}/pki/authorities/local/root.crt"
MIN_PY_MINOR=11
MAX_PY_MINOR=14

if [[ -t 1 ]]; then C_OK=$'\e[32m'; C_ERR=$'\e[31m'; C_WARN=$'\e[33m'; C_DIM=$'\e[2m'; C_B=$'\e[1m'; C_0=$'\e[0m'
else C_OK=; C_ERR=; C_WARN=; C_DIM=; C_B=; C_0=; fi

LOG_FILE="${LOG_FILE:-/dev/null}"
STEP_NO=0
STEP_TOTAL=0
STEP_NAME=""
WARNINGS=()

log()  { printf '%s %s\n' "$(date '+%F %T')" "$*" >>"$LOG_FILE"; }
info() { printf '%s\n' "$*"; log "INFO $*"; }
warn() { printf '%s  ! %s%s\n' "$C_WARN" "$*" "$C_0" >&2; log "WARN $*"; WARNINGS+=("$*"); }
# die: print, log, run the caller's rollback hook (top-level shell only, never inside $(...)), exit 1.
# Needed because `exit` does not fire the ERR trap, so plain die would skip rollback.
DIE_HOOK=""
die()  {
  printf '%sERROR: %s%s\n' "$C_ERR" "$*" "$C_0" >&2; log "ERROR $*"
  if [[ -n "$DIE_HOOK" ]] && ((BASH_SUBSHELL == 0)); then local h="$DIE_HOOK"; DIE_HOOK=""; "$h"; fi
  exit 1
}

# run a command, sending its output to the log file only
run() { log "RUN $*"; "$@" >>"$LOG_FILE" 2>&1; }

step() {   # step "Name" ; work happens ; step_ok
  STEP_NO=$((STEP_NO + 1)); STEP_NAME="$1"
  local label="[${STEP_NO}/${STEP_TOTAL}] $1"
  printf '%s' "$label"; printf '%*s' $((44 - ${#label} > 1 ? 44 - ${#label} : 1)) '' | tr ' ' '.'
  log "STEP ${STEP_NO}/${STEP_TOTAL} $1"
}
step_ok()   { printf ' %sOK%s%s\n' "$C_OK" "$C_0" "${1:+ ${C_DIM}($1)${C_0}}"; }
step_warn() { printf ' %sWARN%s %s\n' "$C_WARN" "$C_0" "$1"; WARNINGS+=("$1"); log "WARN $1"; }

require_root() { [[ $EUID -eq 0 ]] || die "Run with sudo: sudo $0 $*"; }

# Free space in MB on the filesystem holding $1. Uses only "df -P -k" (POSIX): GNU df and the uutils df of
# Ubuntu 25.10+ both accept it; uutils rejects "-m" ("unexpected argument -m"). Prints 0 if df fails.
free_mb_of() { df -Pk "$1" 2>/dev/null | awk 'NR==2{print int($4/1024); ok=1} END{if(!ok)print 0}'; }

acquire_lock() {
  exec 9>/run/${APP_NAME}.lock
  flock -n 9 || die "Another install/update/uninstall is already running."
}

# ---- platform detection -------------------------------------------------------
detect_platform() {
  [[ -r /etc/os-release ]] || die "Cannot read /etc/os-release; unsupported operating system."
  # read in a subshell: os-release defines VERSION, NAME, ID ... which must not clobber our variables
  # (regression: the installer printed the OS version as the application version)
  local osr
  mapfile -t osr < <( # shellcheck disable=SC1091
    . /etc/os-release; printf '%s\n' "${ID:-unknown}" "${VERSION_ID:-0}" "${PRETTY_NAME:-${ID:-unknown}}" "${ID_LIKE:-}")
  OS_ID="${osr[0]}"; OS_VER="${osr[1]}"; OS_NAME="${osr[2]}"; OS_LIKE="${osr[3]}"
  KARCH="$(uname -m)"
  DPKG_ARCH="$(dpkg --print-architecture 2>/dev/null || echo unknown)"
  PI_MODEL=""
  if [[ -r /proc/device-tree/model ]]; then PI_MODEL="$(tr -d '\0' </proc/device-tree/model)"; fi
  [[ "$PI_MODEL" == Raspberry\ Pi* ]] || PI_MODEL=""
  MEM_MB=$(( $(awk '/^MemTotal:/{print $2}' /proc/meminfo) / 1024 ))
  ROOT_DEV="$(findmnt -no SOURCE / 2>/dev/null || true)"
}

check_platform() {   # dies with a clear reason on unsupported platforms
  case "$DPKG_ARCH" in
    amd64|arm64) ;;
    armhf|armel|i386) die "32-bit userland ($DPKG_ARCH) is not supported. Install a 64-bit OS (Raspberry Pi OS 64-bit or Ubuntu Server ARM64)." ;;
    *) die "Unsupported CPU architecture: $KARCH / $DPKG_ARCH (supported: x86_64/amd64, aarch64/arm64)." ;;
  esac
  case "$OS_ID" in
    ubuntu)
      if dpkg --compare-versions "$OS_VER" lt 24.04; then die "Ubuntu $OS_VER is not supported (need 24.04 LTS or newer)."; fi ;;
    debian|raspbian)
      if dpkg --compare-versions "$OS_VER" lt 12; then die "Debian/Raspberry Pi OS $OS_VER is not supported (need 12 'bookworm' or newer, 64-bit)."; fi ;;
    *)
      if [[ " $OS_LIKE " == *" debian "* || " $OS_LIKE " == *" ubuntu "* ]]; then
        warn "$OS_NAME is Debian-like but untested. Continuing because --force was given." ; [[ ${FORCE:-0} == 1 ]] || die "Untested OS $OS_NAME. Re-run with --force to try anyway."
      else
        die "Unsupported operating system: $OS_NAME (supported: Ubuntu Server 24.04+, Raspberry Pi OS 64-bit bookworm+)."
      fi ;;
  esac
  command -v systemctl >/dev/null && [[ -d /run/systemd/system ]] || die "systemd is not running; it is required to manage the services."
}

# memory profile -> sets PROFILE, CAP, MEMMAX, EVENTS
choose_profile() {
  if   (( MEM_MB < 1800 )); then
    [[ ${FORCE:-0} == 1 ]] || die "Only ${MEM_MB} MB RAM. At least 2 GB is required (4 GB recommended). Use --force to override."
    PROFILE="tiny";  CAP=5000;   MEMMAX="300M"; EVENTS=100
  elif (( MEM_MB < 3500 )); then PROFILE="2gb";  CAP=10000;  MEMMAX="400M"; EVENTS=100
  elif (( MEM_MB < 7000 )); then PROFILE="4gb";  CAP=20000;  MEMMAX="512M"; EVENTS=200
  elif (( MEM_MB < 14000 )); then PROFILE="8gb"; CAP=50000;  MEMMAX="1G";   EVENTS=300
  else                            PROFILE="16gb"; CAP=100000; MEMMAX="1536M"; EVENTS=500
  fi
}

python_bin() {   # prints path of a supported python3, or nothing
  local p
  for p in python3 python3.14 python3.13 python3.12 python3.11; do
    if command -v "$p" >/dev/null 2>&1; then
      local minor; minor="$("$p" -c 'import sys;print(sys.version_info[1] if sys.version_info[0]==3 else 0)' 2>/dev/null || echo 0)"
      if (( minor >= MIN_PY_MINOR && minor <= MAX_PY_MINOR )); then command -v "$p"; return 0; fi
    fi
  done
  return 1
}

lan_ips() { hostname -I 2>/dev/null | tr ' ' '\n' | grep -E '^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.)' || true; }

conf_get() {   # conf_get KEY [default]
  local v=""
  [[ -r "$CONF_FILE" ]] && v="$(grep -E "^$1=" "$CONF_FILE" | tail -1 | cut -d= -f2- || true)"
  printf '%s' "${v:-${2:-}}"
}

conf_set() {   # conf_set KEY VALUE : replace the KEY= line in gti.env, or append it (keeps owner and mode)
  local k="$1" v="$2"
  if grep -qE "^$k=" "$CONF_FILE"; then sed -i "s|^$k=.*|$k=$v|" "$CONF_FILE"; else printf '%s=%s\n' "$k" "$v" >>"$CONF_FILE"; fi
}

# ---- optional HTTPS front end (Caddy with its own local CA) --------------------------------
# The dashboard itself always speaks plain HTTP. With HTTPS on, it listens on 127.0.0.1 only and Caddy
# terminates TLS on GTI_HTTPS_PORT, so nothing on the LAN can reach the unencrypted port any more.
https_enabled() { [[ "$(conf_get GTI_HTTPS 0)" == 1 ]]; }

https_names() {   # every address the certificate must cover: loopback, LAN IPs, hostname, GTI_HTTPS_NAMES
  { printf '%s\n' 127.0.0.1 localhost; lan_ips; hostname 2>/dev/null || true; hostname -f 2>/dev/null || true
    conf_get GTI_HTTPS_NAMES | tr ',' '\n'; } | tr -s ' \r\t' '\n' | grep -E '^[A-Za-z0-9._-]+$' | awk '!seen[$0]++'
}

write_caddyfile() {   # write_caddyfile HTTPS_PORT APP_PORT
  local hp="$1" ap="$2" sites="" n tmp
  for n in $(https_names); do sites+="${sites:+, }https://${n}:${hp}"; done
  tmp="$(mktemp "$CONF_DIR/.Caddyfile.XXXX")"
  cat >"$tmp" <<CADDY
# Written by "sudo gti https enable" / install.sh --https. Regenerated by "sudo gti https refresh".
{
	admin off
	skip_install_trust
	auto_https disable_redirects
	storage file_system ${HTTPS_STATE}
}

${sites} {
	tls internal
	# the CA certificate (public part only) for installing on phones, PCs and sensor machines
	handle /gti-ca.crt {
		rewrite * /pki/authorities/local/root.crt
		root * ${HTTPS_STATE}
		header Content-Type application/x-x509-ca-cert
		header Content-Disposition "attachment; filename=\"global-threat-intel-ca.crt\""
		file_server
	}
	handle {
		reverse_proxy 127.0.0.1:${ap}
	}
}
CADDY
  chown root:root "$tmp"; chmod 0644 "$tmp"; mv "$tmp" "$CADDYFILE"
}

# refresh_https_config : regenerate the Caddyfile (e.g. after an update changed its template) and restart Caddy.
# Keeps the old file and returns non-zero if the new one does not validate or Caddy does not come back.
refresh_https_config() {
  local hp ap old; hp="$(conf_get GTI_HTTPS_PORT 443)"; ap="$(conf_get GTI_PORT 8080)"
  old="$(mktemp)"; cp -p "$CADDYFILE" "$old" 2>/dev/null || : >"$old"
  write_caddyfile "$hp" "$ap"
  if ! caddy validate --config "$CADDYFILE" --adapter caddyfile >>"$LOG_FILE" 2>&1; then
    cp -p "$old" "$CADDYFILE"; rm -f "$old"; warn "new Caddyfile did not validate; kept the previous one"; return 1
  fi
  if systemctl restart "$HTTPS_SERVICE" >>"$LOG_FILE" 2>&1 && https_check "$hp" 30; then rm -f "$old"; return 0; fi
  cp -p "$old" "$CADDYFILE"; rm -f "$old"; systemctl restart "$HTTPS_SERVICE" >>"$LOG_FILE" 2>&1 || true
  warn "HTTPS did not come back with the new Caddyfile; restored the previous one"; return 1
}

https_check() {   # https_check PORT TIMEOUT_S : the dashboard answers over TLS and the cert verifies against our CA
  local hp="$1" t="${2:-40}" i
  for ((i = 0; i < t; i++)); do
    if [[ -r "$HTTPS_ROOT_CA" ]] && curl -fsS --max-time 3 --cacert "$HTTPS_ROOT_CA" "https://127.0.0.1:${hp}/api/health" 2>/dev/null | grep -q '"status":"ok"'; then return 0; fi
    sleep 1
  done
  return 1
}

# enable_https [PORT] : returns non-zero (and leaves plain HTTP exactly as it was) if anything fails.
enable_https() {
  local hp="${1:-$(conf_get GTI_HTTPS_PORT 443)}" ap host
  ap="$(conf_get GTI_PORT 8080)"; host="$(conf_get GTI_HOST 0.0.0.0)"
  [[ "$hp" =~ ^[0-9]+$ ]] && ((hp >= 1 && hp <= 65535)) || { warn "invalid HTTPS port: $hp"; return 1; }
  [[ "$hp" != "$ap" ]] || { warn "the HTTPS port must differ from the dashboard port ($ap)"; return 1; }
  if ! https_enabled && [[ "$host" == 127.0.0.1 ]]; then
    warn "the dashboard is set to local-only (GTI_HOST=127.0.0.1); HTTPS is for LAN access, so nothing was changed"; return 1
  fi
  if ! command -v caddy >/dev/null 2>&1; then
    if [[ "${OFFLINE:-0}" == 1 ]]; then warn "HTTPS needs the 'caddy' package, which is not installed (offline install)"; return 1; fi
    export DEBIAN_FRONTEND=noninteractive
    run apt-get update || { warn "apt-get update failed; HTTPS not enabled (see $LOG_FILE)"; return 1; }
    run apt-get install -y --no-install-recommends caddy || { warn "could not install the 'caddy' package; HTTPS not enabled (see $LOG_FILE)"; return 1; }
    [[ -d "$DATA_DIR" ]] && echo caddy >>"$DATA_DIR/.installer-added-packages"
    # the package starts its own stock web server on port 80; we run a dedicated unit instead
    systemctl disable --now caddy.service >>"$LOG_FILE" 2>&1 || true
  fi
  if ss -Hltn "( sport = :$hp )" 2>/dev/null | grep -q . && ! systemctl is-active --quiet "$HTTPS_SERVICE" 2>/dev/null; then
    warn "port $hp is already in use; HTTPS not enabled (choose another with --https-port N)"; return 1
  fi
  install -d -m 0750 -o root -g "$SVC_USER" "$CONF_DIR"
  conf_set GTI_HTTPS_PORT "$hp"; grep -q '^GTI_HTTPS_NAMES=' "$CONF_FILE" || conf_set GTI_HTTPS_NAMES ""
  write_caddyfile "$hp" "$ap"
  caddy validate --config "$CADDYFILE" --adapter caddyfile >>"$LOG_FILE" 2>&1 || { warn "generated Caddyfile is invalid (see $LOG_FILE)"; return 1; }
  install -m 0644 "$CURRENT/services/$HTTPS_SERVICE" "/etc/systemd/system/$HTTPS_SERVICE"
  run systemctl daemon-reload
  run systemctl enable "$HTTPS_SERVICE" || return 1
  run systemctl restart "$HTTPS_SERVICE" || { warn "the HTTPS service failed to start (journalctl -u $HTTPS_SERVICE)"; return 1; }
  # prove TLS works against the still-open HTTP port BEFORE closing that port
  if ! https_check "$hp" 40; then
    systemctl disable --now "$HTTPS_SERVICE" >>"$LOG_FILE" 2>&1 || true
    warn "HTTPS did not come up (journalctl -u $HTTPS_SERVICE); the dashboard keeps using plain HTTP"; return 1
  fi
  conf_set GTI_HTTPS 1; conf_set GTI_HOST 127.0.0.1; conf_set GTI_COOKIE_SECURE 1
  run start_service restart || return 1
  wait_healthy "$ap" 60 || { warn "the dashboard did not restart cleanly; run: sudo gti https disable"; return 1; }
  return 0
}

disable_https() {
  conf_set GTI_HTTPS 0; conf_set GTI_HOST 0.0.0.0; conf_set GTI_COOKIE_SECURE 0
  systemctl disable --now "$HTTPS_SERVICE" >>"$LOG_FILE" 2>&1 || true
  run start_service restart || return 1
  wait_healthy "$(conf_get GTI_PORT 8080)" 60
}

https_urls() {   # prints the https:// URLs that work from the LAN
  local hp n; hp="$(conf_get GTI_HTTPS_PORT 443)"
  for n in $(lan_ips) 127.0.0.1; do
    if [[ "$hp" == 443 ]]; then printf 'https://%s\n' "$n"; else printf 'https://%s:%s\n' "$n" "$hp"; fi
  done
}

wait_healthy() {   # wait_healthy PORT TIMEOUT_S ; fails fast if the service crash-loops
  local port="$1" t="${2:-60}" i r0 r
  r0="$(systemctl show "$SERVICE" -p NRestarts --value 2>/dev/null || echo 0)"
  for ((i = 0; i < t; i++)); do
    if curl -fsS --max-time 3 "http://127.0.0.1:${port}/api/health" 2>/dev/null | grep -q '"status":"ok"'; then return 0; fi
    r="$(systemctl show "$SERVICE" -p NRestarts --value 2>/dev/null || echo 0)"
    if systemctl is-failed --quiet "$SERVICE" || (( ${r:-0} - ${r0:-0} >= 3 )); then
      log "service is crash-looping (restarts: $r0 -> $r)"; return 1
    fi
    sleep 1
  done
  return 1
}

# start (or restart) the service after clearing a previous failed/start-limit state
start_service() {
  systemctl reset-failed "$SERVICE" >/dev/null 2>&1 || true
  systemctl "${1:-start}" "$SERVICE"
}

_ADMIN_PY='import sys; sys.path.insert(0, sys.argv.pop(1)); from gti.admin import main; main(sys.argv[1:])'

admin() {   # run gti.admin as the service user (files it creates are owned by gti)
  local rel="${ADMIN_RELEASE:-$CURRENT}"
  runuser -u "$SVC_USER" -- env GTI_DATA_DIR="$DATA_DIR" "$rel/venv/bin/python" -I -c "$_ADMIN_PY" "$rel/backend" "$@"
}

admin_root() {  # same, as root (backup needs to read the root-owned config file)
  local rel="${ADMIN_RELEASE:-$CURRENT}"
  env GTI_DATA_DIR="$DATA_DIR" "$rel/venv/bin/python" -I -c "$_ADMIN_PY" "$rel/backend" "$@"
}

make_backup() {  # make_backup LABEL -> prints archive path
  local label="$1" ts out
  ts="$(date +%Y%m%d-%H%M%S)"
  install -d -m 0750 -o root -g root "$BACKUP_DIR"
  out="${BACKUP_DIR}/gti-${label}-${ts}.tar.gz"
  admin_root backup "$out" --config "$CONF_FILE" >>"$LOG_FILE" 2>&1 || return 1
  printf '%s' "$out"
}

prune_backups() {  # keep newest N automatic backups
  local keep="${1:-7}"
  # shellcheck disable=SC2012
  ls -1t "$BACKUP_DIR"/gti-auto-*.tar.gz 2>/dev/null | tail -n +$((keep + 1)) | xargs -r rm -f --
}

# ---- release installation (shared by install.sh and update.sh) ---------------------
pkg_version() { tr -d ' \n\r' <"$1/VERSION"; }

# install_release PKG_DIR -> creates $RELEASES/<version> atomically (staging dir + rename)
install_release() {
  local pkg="$1" ver py pyminor wh stage dest
  ver="$(pkg_version "$pkg")"
  dest="$RELEASES/$ver"
  stage="$RELEASES/.${ver}.staging"
  py="$(python_bin)" || die "Python 3.${MIN_PY_MINOR}-3.${MAX_PY_MINOR} not found."
  pyminor="$("$py" -c 'import sys;print(sys.version_info[1])')"
  install -d -m 0755 "$RELEASES"
  rm -rf "$stage"
  install -d -m 0755 "$stage"
  local item
  for item in VERSION backend frontend requirements services config scripts docs install.sh update.sh uninstall.sh backup.sh restore.sh health-check.sh README.md; do
    [[ -e "$pkg/$item" ]] && cp -a "$pkg/$item" "$stage/"
  done
  rm -rf "$stage/backend/tests"
  find "$stage" -name '__pycache__' -type d -prune -exec rm -rf {} +
  run "$py" -m venv "$stage/venv" || die "Could not create Python virtual environment (is python3-venv installed?)"
  local pipargs=(--disable-pip-version-check --no-input --require-hashes --only-binary=:all: --no-cache-dir
                 -r "$stage/requirements/requirements.lock")
  wh="$pkg/wheels/cp3${pyminor}-$(uname -m)"
  if [[ -d "$wh" ]]; then
    pipargs+=(--no-index --find-links "$wh")
    log "installing Python packages from bundled wheelhouse $wh"
  elif [[ ${OFFLINE:-0} == 1 ]]; then
    die "Offline install requested but no bundled wheels for CPython 3.${pyminor} on $(uname -m) in $pkg/wheels."
  fi
  run "$stage/venv/bin/python" -m pip install "${pipargs[@]}" \
    || die "Python dependency installation failed (see $LOG_FILE). Check internet access to pypi.org."
  run "$stage/venv/bin/python" -I -c "import sys; sys.path.insert(0, '$stage/backend'); import gti.app, maxminddb, pydantic_core, websockets" \
    || die "Installed application failed its import self-test (see $LOG_FILE)."
  chown -R root:root "$stage"
  chmod -R u=rwX,go=rX "$stage"
  rm -rf "$dest"
  mv "$stage" "$dest"
  printf '%s' "$dest"
}

# switch the 'current' symlink atomically
switch_current() {
  ln -sfn "$1" "$PREFIX/.current.new"
  mv -T "$PREFIX/.current.new" "$CURRENT"
}

install_units() {   # install_units RELEASE_DIR MEMMAX
  local rel="$1" memmax="$2" u
  for u in "${UNITS[@]}"; do install -m 0644 "$rel/services/$u" "/etc/systemd/system/$u"; done
  install -d -m 0755 "/etc/systemd/system/${SERVICE}.d"
  [[ -f "/etc/systemd/system/${SERVICE}.d/10-resources.conf" ]] || cat >"/etc/systemd/system/${SERVICE}.d/10-resources.conf" <<EOF
# Written by install.sh for hardware profile ${PROFILE:-custom}. Safe to edit; preserved by updates.
[Service]
MemoryHigh=$(( $(numfmt --from=iec "$memmax") * 85 / 100 ))
MemoryMax=${memmax}
EOF
  install -m 0755 "$rel/scripts/gti" "$CLI"
  # status directory of the root updater (the dashboard reads it; it must exist before the first update check)
  install -d -m 0755 -o root -g root "/var/lib/${APP_NAME}-updater"
  run systemctl daemon-reload
}

print_warnings() {
  if ((${#WARNINGS[@]})); then
    printf '\n%sWarnings:%s\n' "$C_WARN" "$C_0"
    local w; for w in "${WARNINGS[@]}"; do printf '  - %s\n' "$w"; done
  fi
}
