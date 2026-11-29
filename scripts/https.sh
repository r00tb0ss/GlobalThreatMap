#!/usr/bin/env bash
# Manage the optional HTTPS front end:  sudo gti https <enable [--port N] | disable | status | cert | refresh>
set -Eeuo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=scripts/lib.sh
. "$HERE/scripts/lib.sh"
require_root
install -d -m 0750 "$LOG_DIR"
LOG_FILE="$LOG_DIR/https-$(date +%Y%m%d-%H%M%S).log"; : >"$LOG_FILE"; chmod 0640 "$LOG_FILE"
[[ -f "$CONF_FILE" ]] || die "Not installed (no $CONF_FILE)."
acquire_lock
cmd="${1:-status}"; shift || true
case "$cmd" in
  enable)
    port=""; while (($#)); do case "$1" in --port) port="${2:?}"; shift ;; *) die "Unknown option $1" ;; esac; shift; done
    if enable_https ${port:+"$port"}; then
      echo "HTTPS is on. Open:"; https_urls | sed 's/^/  /'
      echo "The dashboard's own port ($(conf_get GTI_PORT 8080)) is now local-only. Update bookmarks and any firewall rule."
      echo "Browsers warn about the self-signed certificate until you trust it: sudo gti https cert"
    else
      print_warnings; die "HTTPS was not enabled; plain HTTP is unchanged. Log: $LOG_FILE"
    fi ;;
  disable)
    disable_https || die "The dashboard did not restart cleanly (journalctl -u $SERVICE)."
    echo "HTTPS is off. The dashboard is on plain HTTP again, port $(conf_get GTI_PORT 8080), on all interfaces." ;;
  refresh)   # LAN IP or GTI_HTTPS_NAMES changed: regenerate the certificate list
    https_enabled || die "HTTPS is not enabled (sudo gti https enable)."
    write_caddyfile "$(conf_get GTI_HTTPS_PORT 443)" "$(conf_get GTI_PORT 8080)"
    caddy validate --config "$CADDYFILE" --adapter caddyfile >>"$LOG_FILE" 2>&1 || die "Generated Caddyfile is invalid (see $LOG_FILE)."
    systemctl restart "$HTTPS_SERVICE"
    https_check "$(conf_get GTI_HTTPS_PORT 443)" 40 || die "HTTPS did not come back (journalctl -u $HTTPS_SERVICE)."
    echo "Certificate names refreshed:"; https_names | sed 's/^/  /' ;;
  cert)      # the CA to trust on client devices
    [[ -r "$HTTPS_ROOT_CA" ]] || die "No CA yet. Enable HTTPS first: sudo gti https enable"
    if [[ "${1:-}" == --pem ]]; then cat "$HTTPS_ROOT_CA"; exit 0; fi
    out="/root/global-threat-intel-ca.crt"; install -m 0644 "$HTTPS_ROOT_CA" "$out"
    echo "Root CA certificate: $out"
    echo "Copy it to each device (e.g. scp root@<this-host>:$out .) and add it to the OS/browser trust store,"
    echo "or just click through the browser warning once. SHA-256 fingerprint to compare:"
    openssl x509 -in "$out" -noout -fingerprint -sha256 2>/dev/null | sed 's/^/  /' || true ;;
  status)
    if https_enabled; then
      echo "HTTPS: on (port $(conf_get GTI_HTTPS_PORT 443)), dashboard bound to $(conf_get GTI_HOST)"
      systemctl is-active --quiet "$HTTPS_SERVICE" && echo "service: running" || echo "service: NOT running (journalctl -u $HTTPS_SERVICE)"
      https_urls | sed 's/^/  /'
    else echo "HTTPS: off (plain HTTP on port $(conf_get GTI_PORT 8080)). Enable: sudo gti https enable"; fi ;;
  *) echo "usage: sudo gti https <enable [--port N] | disable | status | cert [--pem] | refresh>" >&2; exit 2 ;;
esac
