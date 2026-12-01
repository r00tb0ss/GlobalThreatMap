#!/usr/bin/env bash
# Re-size Global Threat Intel for this machine's RAM after you add (or remove) memory:  sudo gti resize [--check] [--yes]
# Applies the same hardware profile the installer would choose today: the service memory limit (MemoryMax/MemoryHigh)
# and the per-source IP cap and events per fetch in gti.env. Both files are backed up first; if the dashboard does not
# come back healthy, the previous files are restored.
set -Eeuo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=scripts/lib.sh
. "$HERE/scripts/lib.sh"
require_root
CHECK=0; YES=0
while (($#)); do
  case "$1" in
    --check) CHECK=1 ;;
    --yes|-y) YES=1 ;;
    -h|--help) sed -n '2,5p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "Unknown option $1 (use --check or --yes)" ;;
  esac
  shift
done
[[ -f "$CONF_FILE" ]] || die "Not installed (no $CONF_FILE)."
DROPIN="/etc/systemd/system/${SERVICE}.d/10-resources.conf"

MEM_MB=$(( $(awk '/^MemTotal:/{print $2}' /proc/meminfo) / 1024 ))
FORCE=1 choose_profile            # below 2 GB the installer refuses; here we still size for what is there
if (( MEM_MB < 1800 )); then
  printf '%s  ! Only %s MB RAM: the smallest profile is applied, but 2 GB is the supported minimum.%s\n' "$C_WARN" "$MEM_MB" "$C_0" >&2
fi
new_high=$(( $(numfmt --from=iec "$MEMMAX") * 85 / 100 ))

dropin_get() { [[ -r "$DROPIN" ]] && grep -E "^$1=" "$DROPIN" | tail -1 | cut -d= -f2- || true; }
cur_max="$(dropin_get MemoryMax)"; cur_high="$(dropin_get MemoryHigh)"
cur_cap="$(conf_get GTI_MAX_INDICATORS_PER_SOURCE)"; cur_ev="$(conf_get GTI_MAX_EVENTS_PER_RUN)"
cur_prof="$(sed -nE 's/^# Hardware profile[^:]*: ([a-z0-9]+).*/\1/p' "$CONF_FILE" | head -1)"
human() { [[ "$1" =~ ^[0-9]+$ ]] && numfmt --to=iec "$1" || printf '%s' "${1:-not set}"; }

echo "This machine has ${MEM_MB} MB RAM: profile ${PROFILE}."
printf '  %-36s %-14s -> %s\n' "Setting" "now" "new"
printf '  %-36s %-14s -> %s\n' "Memory limit (MemoryMax)" "$(human "${cur_max:-}")" "$MEMMAX"
printf '  %-36s %-14s -> %s\n' "Soft limit (MemoryHigh, 85%)" "$(human "${cur_high:-}")" "$(numfmt --to=iec "$new_high")"
printf '  %-36s %-14s -> %s\n' "IPs kept per source" "${cur_cap:-not set}" "$CAP"
printf '  %-36s %-14s -> %s\n' "Live events per fetch" "${cur_ev:-not set}" "$EVENTS"
[[ -n "$cur_prof" ]] && echo "  (installed with profile ${cur_prof})"

same_max=0
[[ -n "${cur_max:-}" ]] && [[ "$(numfmt --from=iec "$cur_max" 2>/dev/null || echo x)" == "$(numfmt --from=iec "$MEMMAX")" ]] && same_max=1
if (( same_max )) && [[ "$cur_cap" == "$CAP" && "$cur_ev" == "$EVENTS" ]]; then
  echo "Already sized for this machine. Nothing to change."; exit 0
fi
known=0
for p in "300M 5000 100" "400M 10000 100" "512M 20000 200" "1G 50000 300" "1536M 100000 500"; do
  read -r m c e <<<"$p"
  [[ "${cur_max:-}" == "$m" && "$cur_cap" == "$c" && "$cur_ev" == "$e" ]] && known=1
done
(( known )) || echo "Note: the current values do not match any standard profile (edited by hand?). They would be replaced."
if (( CHECK )); then echo "Check only: nothing changed. Apply with: sudo gti resize"; exit 0; fi
if (( ! YES )); then
  [[ -t 0 ]] || die "Not a terminal: re-run with --yes to apply."
  read -r -p "Apply the new values and restart the dashboard (a few seconds of downtime)? [y/N] " a
  [[ "$a" =~ ^[Yy] ]] || { echo "Nothing changed."; exit 0; }
fi

install -d -m 0750 "$LOG_DIR"
LOG_FILE="$LOG_DIR/resize-$(date +%Y%m%d-%H%M%S).log"; : >"$LOG_FILE"; chmod 0640 "$LOG_FILE"
acquire_lock
stamp="$(date +%Y%m%d-%H%M%S)"
cp -p "$CONF_FILE" "$CONF_FILE.bak-$stamp"
had_dropin=0; [[ -f "$DROPIN" ]] && { cp -p "$DROPIN" "$DROPIN.bak-$stamp"; had_dropin=1; }
log "resize: ${MEM_MB} MB -> profile $PROFILE (MemoryMax $MEMMAX, cap $CAP, events $EVENTS); backups *.bak-$stamp"

restore_previous() {
  cp -p "$CONF_FILE.bak-$stamp" "$CONF_FILE"
  if (( had_dropin )); then cp -p "$DROPIN.bak-$stamp" "$DROPIN"; else rm -f "$DROPIN"; fi
  systemctl daemon-reload; start_service restart || true
}

conf_set GTI_MAX_INDICATORS_PER_SOURCE "$CAP"
conf_set GTI_MAX_EVENTS_PER_RUN "$EVENTS"
sed -i "s|^# Hardware profile.*|# Hardware profile: ${PROFILE} (${MEM_MB} MB RAM), set by 'gti resize' on $(date +%F)|" "$CONF_FILE"
install -d -m 0755 "$(dirname "$DROPIN")"
cat >"$DROPIN" <<EOF
# Written by 'gti resize' for hardware profile ${PROFILE} (${MEM_MB} MB RAM). Safe to edit; preserved by updates.
[Service]
MemoryHigh=${new_high}
MemoryMax=${MEMMAX}
EOF
chmod 0644 "$DROPIN"
systemctl daemon-reload
port="$(conf_get GTI_PORT 8080)"
if ! start_service restart || ! wait_healthy "$port" 90; then
  log "dashboard not healthy after resize: restoring the previous settings"
  restore_previous
  die "The dashboard did not come back healthy with the new limits, so the previous settings were restored. Log: $LOG_FILE"
fi
echo "Done. The dashboard runs with MemoryMax=$(systemctl show "$SERVICE" -p MemoryMax --value | numfmt --to=iec 2>/dev/null || echo "$MEMMAX")."
echo "Larger lists fill in at each source's next download (Sources page: Refresh to do it now)."
echo "Previous files kept: $CONF_FILE.bak-$stamp$([[ $had_dropin == 1 ]] && echo " and $DROPIN.bak-$stamp")"
