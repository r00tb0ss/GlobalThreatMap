# Security model

- **No default credentials.** The first administrator is created in the browser with a random one-time
  setup token that only root can read (`/var/lib/global-threat-intel/setup_token`, mode 0600). The token is
  deleted once setup completes and the setup endpoint is permanently closed. Token guessing is throttled.
- **Passwords**: scrypt (N=2^14, r=8, p=1, 16-byte salt), minimum 12 characters, must not contain the
  username. Login is throttled per client+username (5 failures, then a 5-minute lock). Changing a password
  signs out all other sessions. `sudo gti reset-password` works from the console.
- **Sessions**: random 256-bit tokens stored only as SHA-256 hashes; cookie `HttpOnly`, `SameSite=Strict`,
  12 h lifetime, `Secure` when `GTI_COOKIE_SECURE=1`.
- **CSRF**: every state-changing request needs the per-session `X-CSRF-Token` header, and cross-origin
  `Origin` headers are rejected (HTTP and WebSocket).
- **API keys** (AbuseIPDB) are stored in the database (file mode 0600, owned by `gti`) and are **never**
  returned to the browser: the API only reports `has_key: true/false`. Errors are scrubbed of the key
  before being stored or shown.
- **XSS**: the frontend inserts all data with `textContent` (a test enforces no `innerHTML`). The
  Content-Security-Policy allows only same-origin scripts, styles, images and connections, so the browser
  makes **no third-party requests**.
- **SQL**: all queries are parameterised.
- **Input validation**: every API parameter is type- and range-checked; feed data is parsed defensively
  (IPs normalised, non-global addresses dropped, coordinates/tactics/counts validated).
- **Service sandbox** (systemd): runs as unprivileged `gti`, `NoNewPrivileges`, `ProtectSystem=strict`
  (write access only to `/var/lib/global-threat-intel`), `ProtectHome`, `PrivateTmp`, `PrivateDevices`,
  empty capability set, syscall filter, memory limit.
- **Exposure**: one TCP port. No database or cache port exists. `/api/health` is the only unauthenticated
  data endpoint and reveals only status, app version and whether setup is pending. API docs/OpenAPI
  endpoints are disabled. No server header.
- **Supply chain**: Python dependencies are pinned with SHA-256 hashes for every wheel and installed with
  `--require-hashes --only-binary`. Leaflet is vendored and checked against its published SRI hashes.
  Update archives must match their `.sha256` (or the manifest's hash) before anything is extracted.
- **Backups** are root-only (0600) and include `gti.env` and the database (which contains API keys and
  password hashes). Treat backup files as secrets.

HTTPS is optional (`sudo gti https enable`): Caddy terminates TLS with a locally generated CA, runs as a sandboxed
throw-away user, and the dashboard then listens on 127.0.0.1 only. The CA's private key is stored in
`/var/lib/global-threat-intel-https` (root-only); treat it like any other secret. It is not used for anything else.

Remote sensors authenticate with a per-sensor bearer token (random, 192 bits; only its SHA-256 is stored, shown once).
The ingest endpoint takes no cookies, accepts at most 500 events / 1 MB per request and 120 requests per minute per
sensor, re-validates every field (global IPs only, fixed categories), and locks an address for 5 minutes after 5
bad tokens. A sensor can only add observations; it cannot read anything from the dashboard.

Not provided: publicly trusted certificates, multi-user roles (single administrator), 2FA.

## Automatic updates

The dashboard service never gets root. **Check now** / **Update now** only write a one-word file
(`/var/lib/global-threat-intel/update-request`) that a root systemd `.path` unit reacts to. The root updater
reads at most the word `check` or `install` from it, never follows it as a link, and deletes it first. Status
goes to a root-owned directory (`/var/lib/global-threat-intel-updater`) that the service can only read, and the
dashboard validates what it shows (state names, version format, `https://github.com/` links only).

**Uploaded update files** (Settings → Update) are stored by the service in its own data directory. The root updater
opens them without following symlinks (`O_NOFOLLOW`, regular files only, size-limited) and copies them into a
root-only directory **before** checking them. It takes the version from inside the archive. If that version is
published on GitHub, the file must match GitHub's checksum, whatever checksum was uploaded with it; otherwise it must
match the uploaded `.sha256`; with neither it is refused. Only newer versions are installed. The last run's log is
copied to the root-owned status directory for the **Update log**.

Downloads come only from the configured GitHub repository over HTTPS (`curl --proto =https`), with size limits.
The package must match the SHA-256 from its release; the updater checks it, and the updater script checks it again.
This guards against corrupted or substituted downloads, but **not** against a compromised GitHub account publishing a
malicious release with its own checksum. Automatic *installation* is therefore off by default (the default is check
and notify). See OPERATIONS.md.
