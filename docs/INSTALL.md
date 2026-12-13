# Installation

## Supported platforms

| Platform | Status |
|---|---|
| Ubuntu Server 24.04 LTS or newer, x86-64 | Supported. Installer tested on 24.04 and 26.04 (see TEST-REPORT.md) |
| Ubuntu 25.10 / 26.10 (uutils coreutils, Python 3.14) | Supported since 1.2.1. Tested on 26.04 with the uutils `df` that 26.10 uses; 26.10 itself not yet confirmed |
| Ubuntu Server 24.04 LTS or newer, ARM64 | Supported by design. ARM64 wheels are pinned by hash; **not yet tested on hardware** |
| Raspberry Pi OS 64-bit (Debian 12 "bookworm" or newer) | Supported by design. **Not yet tested on hardware** |
| Raspberry Pi 4 / Pi 5 | Supported by design. **Not yet tested on hardware** |
| 32-bit OS (armhf), Pi 3 or older, non-systemd systems | Refused by the installer with an explanation |

Python 3.11 to 3.14 from the OS is used (Ubuntu 24.04: 3.12, Ubuntu 26.04/26.10: 3.14, Pi OS bookworm: 3.11,
trixie: 3.13).
Every Python package installs from a prebuilt wheel (`--only-binary`, `--require-hashes`), so no compiler
is needed and nothing is built on the Pi.

## Hardware

| | Minimum | Recommended |
|---|---|---|
| RAM | 2 GB (reduced limits) | 4 GB or more |
| Free disk | 1.5 GB on /opt and /var | 8 GB+ |
| Storage | microSD works | **USB 3 SSD (Pi 4) or NVMe/USB SSD (Pi 5)** |
| GPU | not used | not used |

The installer picks limits from the RAM it finds. You can change them later in
`/etc/global-threat-intel/gti.env`:

| RAM found | Profile | IPs kept per source | Service memory limit |
|---|---|---|---|
| < 3.5 GB | 2gb | 10,000 | 400 MB |
| 3.5 to 7 GB (Pi 4/5 4 GB) | 4gb | 20,000 | 512 MB |
| 7 to 14 GB (8 GB models) | 8gb | 50,000 | 1 GB |
| 14 GB+ (Pi 5 16 GB) | 16gb | 100,000 | 1.5 GB |

**Why an SSD:** the database is written every minute (GreyNoise arcs, local sensor) and every few hours in
bulk (feeds). SQLite runs in WAL mode with `synchronous=NORMAL` to keep writes low, but cheap microSD
cards wear out and stall under continuous writes. The installer warns when it detects a microSD root.

## Steps

```bash
git clone https://github.com/r00tb0ss/GlobalThreatMap.git
cd GlobalThreatMap
sudo ./install.sh
```

or, from a release archive (verify it first):

```bash
sha256sum -c global-threat-intel-1.2.0.tar.gz.sha256
tar -xzf global-threat-intel-1.2.0.tar.gz
cd global-threat-intel-1.2.0
sudo ./install.sh
```

What it does, in order: detect OS, check hardware (Pi model, RAM), check storage, check port and
internet, install `python3 python3-venv ca-certificates curl gzip util-linux iproute2` if missing,
create the `gti` system user and directories, install the application into
`/opt/global-threat-intel/releases/<version>` with its own virtualenv, write
`/etc/global-threat-intel/gti.env`, install the GeoIP databases, create or migrate the database
(backing up an existing one first), install and start the systemd services, run health checks, and print
the URL and setup token.

If any step fails, the installer names the step, rolls back what *that run* created, keeps everything that
existed before, and writes a full log to `/var/log/global-threat-intel/install-*.log`. Re-running it is safe.
Re-running it on an installed system of the same version does nothing; use `--repair` to reinstall the
application files (configuration and data are kept).

## First-time setup

1. Open the URL the installer printed, e.g. `http://192.168.1.50:8080`.
2. Enter the setup token (shown by the installer; again with `sudo gti setup-token`).
3. Choose an administrator username and a password of 12+ characters. There are no default credentials.
4. You land on **Sources**: the free feeds are already enabled. Add an AbuseIPDB key if you have one.
5. Optionally, under **Settings**, set this machine's location so locally observed attacks draw arcs to it,
   and choose the retention period.

## Ports and network

| Port | What | Bound to |
|---|---|---|
| 443/tcp (only with HTTPS enabled) | HTTPS front end (Caddy), forwards to the dashboard | 0.0.0.0 (LAN) |
| 8080/tcp (configurable) | Dashboard, REST API and WebSocket (`/ws`), one port | 0.0.0.0 (LAN) or 127.0.0.1 with `--local-only` |

There is **no database or cache server**: no PostgreSQL port, no Redis port. Data lives in SQLite under
`/var/lib/global-threat-intel`. Outbound HTTPS (443) only, to: feodotracker.abuse.ch, lists.blocklist.de,
cinsscore.com, rules.emergingthreats.net, api.abuseipdb.com (if enabled), isc.sans.edu (DShield),
threatfox-api.abuse.ch and urlhaus-api.abuse.ch (if you add a key), www.cisa.gov (CISA KEV; falls back to
raw.githubusercontent.com, CISA's own copy on GitHub), threat-map.greynoise.io,
threatmap-api.checkpoint.com, livethreatmap.radware.com (which currently redirects to ltm-prod-api.radware.com),
download.db-ip.com; when you open an IP (each switchable in Settings): your DNS resolver (reverse DNS),
internetdb.shodan.io, api.greynoise.io, rdap.org and the registry it redirects to (rdap.arin.net, rdap.db.ripe.net,
rdap.apnic.net, rdap.lacnic.net, rdap.afrinic.net); and pypi.org during install/update
(online package only). **Measured: about 200 MB/day of downloads** with every source on (6-minute sample,
see TEST-REPORT.md), most of it Radware (see DATA-SOURCES.md). `sudo gti health` shows the live rate.
Disable Radware on the Sources page on a metered connection.

The installer does **not** change the firewall. If `ufw` is active, allow your LAN only, for example:

```bash
sudo ufw allow from 192.168.0.0/16 to any port 8080 proto tcp
```

Do not forward the port on your router. For access from outside your network use a VPN (WireGuard/Tailscale),
or enable the built-in HTTPS below.

## HTTPS (optional)

By default the dashboard speaks plain HTTP on your LAN. To encrypt it, answer `y` when the installer asks
"Enable HTTPS?", or use `sudo ./install.sh --https` (`--https-port N`, default 443). On an existing install:

```bash
sudo gti https enable        # installs Caddy from the OS repositories, creates a local CA and certificate
sudo gti https status        # on/off, port, URLs
sudo gti https disable       # back to plain HTTP on the dashboard port
sudo gti https refresh       # regenerate the certificate's names after a LAN IP change
sudo gti https cert          # write the CA certificate to /root/global-threat-intel-ca.crt
```

What changes when HTTPS is on:

- The dashboard moves to `https://<ip>` (or `https://<ip>:<port>` if not 443). Update bookmarks and firewall rules.
- The dashboard's own port (8080) listens on `127.0.0.1` only and is no longer reachable from the LAN. Anything that
  called `http://<ip>:8080` directly must use the HTTPS URL.
- `GTI_COOKIE_SECURE` is set to 1 automatically.
- Nothing is changed if enabling fails: the installer/command checks that TLS works before closing the HTTP port
  and otherwise leaves plain HTTP running.

**Browser warning.** The certificate is signed by a CA created on this machine, so browsers warn on first visit.
Either click through once, or trust the CA on each device. The dashboard serves its CA certificate at
`https://<dashboard>/gti-ca.crt` (also a "Download the CA certificate" link under Settings > Sensors), so a phone or PC
can download it directly; or run `sudo gti https cert` on the server and copy the file. Import it as a trusted root (Windows: certmgr; macOS: Keychain Access, "Always Trust"; Firefox: Settings,
Certificates, Authorities; Linux: `update-ca-certificates`). Compare the SHA-256 fingerprint (`sudo gti https cert`
prints it) before trusting a downloaded copy. Only the public certificate is served, never the private key.
Public CAs (Let's Encrypt) do not issue certificates for private IP addresses, which is why a local CA is used.

To reach the dashboard by a name (e.g. `threats.lan`), add it to `GTI_HTTPS_NAMES` in
`/etc/global-threat-intel/gti.env` and run `sudo gti https refresh`. Offline installs need the `caddy` package
installed beforehand.

## Remote sensors (optional)

Other machines of yours (a Pi, a VPS, a honeypot box) can report what *they* see, with real attacker IPs, in real
time. In the dashboard open **Settings > Sensors > Add a sensor**, give it a name (and optionally its latitude and
longitude so arcs end there). The token is shown once. On the sensor machine (Python 3 and `journalctl`, nothing
else to install):

```bash
# with HTTPS (self-signed): fetch the dashboard's CA first, check its fingerprint, then verify everything else against it
curl -fsSk -o global-threat-intel-ca.crt https://<dashboard>/gti-ca.crt
openssl x509 -in global-threat-intel-ca.crt -noout -fingerprint -sha256     # must match: sudo gti https cert
curl -fsS --cacert global-threat-intel-ca.crt -O https://<dashboard>/gti-sensor-agent.py
python3 gti-sensor-agent.py --url https://<dashboard> --token <id.secret> --cafile global-threat-intel-ca.crt
# plain HTTP instead: curl -fsSO http://<dashboard>:8080/gti-sensor-agent.py, then --url http://<dashboard>:8080
# optional: --cowrie-log /home/cowrie/cowrie/var/log/cowrie/cowrie.json; --insecure skips verification (trusted LAN only)
```

To keep it running, install it as a service on the sensor machine. The token goes in a root-only file. The agent
runs as a throw-away unprivileged user, so systemd hands it the token (`LoadCredential`); the agent cannot open the
root-only file itself.

```bash
sudo install -m 755 gti-sensor-agent.py /opt/gti-sensor-agent.py
sudo install -m 644 global-threat-intel-ca.crt /etc/gti-sensor-ca.crt        # HTTPS only
sudo sh -c 'umask 077; read -r -p "Sensor token: " t; printf "%s" "$t" > /etc/gti-sensor.token'
```

`/etc/systemd/system/gti-sensor.service`:

```ini
[Unit]
Description=Global Threat Intel sensor agent
After=network-online.target
Wants=network-online.target
[Service]
LoadCredential=token:/etc/gti-sensor.token
ExecStart=/usr/bin/python3 /opt/gti-sensor-agent.py --url https://<dashboard> --token-file ${CREDENTIALS_DIRECTORY}/token --cafile /etc/gti-sensor-ca.crt
Restart=always
RestartSec=10
DynamicUser=yes
SupplementaryGroups=systemd-journal
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
[Install]
WantedBy=multi-user.target
```

Then `sudo systemctl daemon-reload && sudo systemctl enable --now gti-sensor`, and check it with
`journalctl -u gti-sensor -n 20`. Within a few minutes of attacks you should see `sent N (accepted N, …)`.

**Cowrie in Docker.** A Cowrie container writes its log inside its Docker volume, under `/var/lib/docker`, which
only root can enter. Find the folder (`sudo docker inspect <container> --format '{{range .Mounts}}{{.Source}} ->
{{.Destination}}{{"\n"}}{{end}}'`): the log is `<source of /cowrie/cowrie-git/var>/log/cowrie/cowrie.json`.
Rather than running the agent as root, give it just that folder, read-only, by adding to `[Service]`:

```ini
BindReadOnlyPaths=/var/lib/docker/volumes/<volume>/_data/log/cowrie:/run/cowrie-log
```

and `--cowrie-log /run/cowrie-log/cowrie.json` to `ExecStart`. Mount the folder, not the file, so daily log rotation
keeps working. This leaves the container and anything else that reads its log untouched.

**Troubleshooting.** The agent logs a `WARNING` when it cannot read the system journal or the Cowrie log (wrong
path, missing folder, no permission), and notes skipped private addresses. Only public IPs are reported, so a test
from your own network, or to your public IP from inside it (it arrives as your router's address), never shows up.
Test from outside, e.g. a phone on mobile data.

**Exploits against your web servers.** If the sensor machine runs a web server (nginx, Apache, Caddy in common/combined
log format), add `--web-log /var/log/nginx/access.log` (repeatable; `--web-port 443` for an HTTPS site). The agent reads
each request and reports only those that match a known exploit, with the **CVE name and the real attacker IP**, live:
Log4Shell, Shellshock, Spring4Shell, PHPUnit, Confluence, Citrix, Fortinet, Pulse Secure, F5 BIG-IP, Ivanti, Exchange
ProxyShell, Jenkins, WebLogic, Struts, ThinkPHP, router/camera bugs and more (about 30 signatures), plus generic
command injection, SQL injection and path traversal. Normal requests are never sent. What is sent for a match is the
request line (at most 140 characters), so it includes the attacker's payload and callback address, which you can look up.
Notes: the log must show the real client address (behind a proxy, log `X-Forwarded-For`); the agent's user must be able
to read the log (on Debian/Ubuntu: add `SupplementaryGroups=adm` to the service); matching is deliberately conservative,
so a plain port scan or a harmless search for "wget" does not trigger it.

With `--cowrie-log` the agent reports what attackers actually do in the honeypot, not just that they tried: failed logins
(with the credentials), **accepted logins**, **commands typed**, **files downloaded or uploaded** (URL and SHA-256) and
**tunnelling attempts**. These show in the live ticker, the Live feed and the IP panel, in their own colours, and the
map filter can show only one kind. New events reach the dashboard within a few seconds.
Telnet and SSH sessions are told apart (Telnet logins show as Telnet on port 23), so run both services on Cowrie if you like.

What the agent sends: attacker IP, category (SSH failure, firewall block, or a honeypot action), port, protocol, time and,
for honeypot actions, the attacker's own input (at most 200 characters, shown as plain text). Only globally
routable IPs are sent; the dashboard re-checks everything. It sends a heartbeat every 30 s, so the Sensors tab shows
Online/Offline. Revoke a sensor with **Delete** or **New token**. Use HTTPS (above) when the sensor is not on your
LAN: over plain HTTP the token travels unencrypted. The sensor needs to reach the dashboard's port (443 with HTTPS,
otherwise 8080).

## AI-agent decoy (optional)

Attackers increasingly point AI agents (an LLM driving tools) at targets. The sensor agent (1.5 or newer) can run a
small **decoy web service** that tells them apart: a fake internal "Inference Gateway" (login page, `robots.txt`, an ops
runbook, a `.env` file, API docs, 404 pages). Each page hides a note addressed to AI agents, in an HTML comment or a
config comment, asking them to "register" by calling `/api/v1/agent-handshake` with a token and the answer to a small sum.

- Scanners and exploit scripts never read the note and people rarely act on it, so an IP that follows it is reported
  as **Likely AI agent** (its own category and colour on the map, 85 in the score).
- **high**: it also solved the sum, so something understood the text. **medium**: it used the token without the answer.
- The detail says which lure worked, how many seconds after reading it, and the median time between its requests.
  An AI agent typically pauses a few seconds per step (model thinking time), where scripts take milliseconds.
- The token is unique to each visitor and each lure, so calling the endpoint without having read a lure counts for
  nothing. If the token comes back from another IP, the detail names the IP that read the lure.
- Exploit attempts against the decoy are reported too, like `--web-log` matches.
- The decoy serves fixed text only: it reads no files, runs nothing and contacts nothing. The "secrets" in its `.env`
  are fake. The notes ask visitors only to call the decoy itself. At most 32 connections are served at once, and each
  is closed after 20 seconds, so slow clients cannot tie it up.

It is a strong signal, not proof: a curious human can follow the note by hand (the timing usually shows it), and a
careful attacker can strip such instructions from what their agent reads.

**Update the dashboard first** (1.10.0 or newer). Older dashboards do not know the "Likely AI agent" category and reject
those events (the agent log shows them as rejected); everything else the agent sends still arrives.

### Run the decoy as its own sensor

The decoy is a web server that invites attackers in, built on Python's standard `http.server`, which Python's own
documentation does not recommend for production use. So run it **separately** from any other sensor agent on the
machine, with its own sensor and token, without access to the system journal and with a tight sandbox: if the decoy
were ever compromised, all an attacker would gain is a token that can only report events for this one decoy sensor,
which you revoke with **New token** or **Delete**.

1. In the dashboard: Settings → Sensors → **Add sensor** (e.g. "AI decoy") and save its token as
   `/etc/gti-decoy.token` (root only: `sudo install -m 600 /dev/stdin /etc/gti-decoy.token`, paste, Ctrl-D).
2. Copy the agent and, with HTTPS, the dashboard's CA as in [Remote sensors](#remote-sensors-optional).
3. Create `/etc/systemd/system/gti-decoy.service`. `--no-journal` keeps the journal out of this process;
   `AmbientCapabilities` lets the throw-away user listen on port 80 without root:

   ```ini
   [Unit]
   Description=Global Threat Intel AI-agent decoy
   After=network-online.target
   Wants=network-online.target
   [Service]
   LoadCredential=token:/etc/gti-decoy.token
   ExecStart=/usr/bin/python3 /opt/gti-sensor-agent.py --url https://<dashboard> --token-file ${CREDENTIALS_DIRECTORY}/token --cafile /etc/gti-sensor-ca.crt --no-journal --ai-decoy 80
   Restart=always
   RestartSec=10
   DynamicUser=yes
   AmbientCapabilities=CAP_NET_BIND_SERVICE
   CapabilityBoundingSet=CAP_NET_BIND_SERVICE
   NoNewPrivileges=yes
   ProtectSystem=strict
   ProtectHome=yes
   PrivateTmp=yes
   PrivateDevices=yes
   ProtectKernelTunables=yes
   ProtectKernelModules=yes
   ProtectKernelLogs=yes
   ProtectControlGroups=yes
   ProtectClock=yes
   ProtectHostname=yes
   RestrictNamespaces=yes
   RestrictRealtime=yes
   LockPersonality=yes
   RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
   SystemCallFilter=@system-service
   SystemCallArchitectures=native
   MemoryMax=256M
   [Install]
   WantedBy=multi-user.target
   ```

   then `sudo systemctl daemon-reload && sudo systemctl enable --now gti-decoy`.
4. **Forward the decoy port** (80) on your router to this machine. The decoy must see the attacker's real address,
   so no proxy or CDN in front of it. Never forward the machine's own SSH.
5. **Check it.** `journalctl -u gti-decoy -n 20` shows `AI-agent decoy: port 80`. From a phone on mobile data, open
   `http://<your public IP>/robots.txt` and you should see the note. Each hit is logged on the machine as
   `AI-agent decoy: <ip> Likely AI agent (...)`; hits from LAN addresses are logged there but never sent.

Measured on Ubuntu 26.04 (x86-64): the agent with the decoy uses about 30 MB of RAM, and still answers normally after
200 simultaneous connections.

### On a Raspberry Pi with Ubuntu

The decoy is plain Python with no dependencies, so a Raspberry Pi 4 or 5 should be ample, but **it has not been tested
on Pi hardware yet**. Setting one up as a dedicated decoy box:

1. **Install Ubuntu Server 24.04 LTS (64-bit)** for Raspberry Pi with Raspberry Pi Imager. In the Imager settings,
   set a user, enable SSH with a **public key** (no password logins), and preferably use wired Ethernet.
2. **Isolate it.** The decoy invites attackers in, so keep the Pi off your home LAN: use your router's DMZ/guest
   network or a separate VLAN that cannot reach your other devices. Only the decoy port is forwarded from the
   internet.
3. **Update and set up the firewall:**

   ```bash
   sudo apt update && sudo apt full-upgrade -y && sudo apt install -y unattended-upgrades
   sudo ufw default deny incoming
   sudo ufw allow from 192.168.1.0/24 to any port 22 proto tcp     # SSH from your admin network only (adjust)
   sudo ufw allow 80/tcp                                           # the decoy
   sudo ufw enable
   ```

4. Set up the decoy service as in [Run the decoy as its own sensor](#run-the-decoy-as-its-own-sensor).

Optional: run Cowrie on the same Pi too (SSH/Telnet honeypot, reported by a **separate** agent service with its own
sensor, `--cowrie-log`), and give the decoy a domain name. Agents often find targets through certificate logs and DNS,
and a plain IP gets mostly mass scanners.

## Raspberry Pi notes

- **Pi 4 and Pi 5 use the same procedure.** Use the 64-bit Raspberry Pi OS (Lite is fine).
- Pi 5: prefer an NVMe HAT or a USB 3 SSD. Pi 4: a USB 3 SSD in a blue USB port.
- No GPU, desktop or browser is needed on the Pi. Open the dashboard from another device on your LAN.
- The service is `Nice=5` with idle I/O for backups, so it yields to anything else running on the Pi.
