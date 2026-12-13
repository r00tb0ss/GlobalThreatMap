<p align="center">
  <img src="docs/images/banner.png" alt="Global Threat Intel: self-hosted live threat map and IP intelligence" width="820">
</p>

<p align="center">
  <b>A self-hosted, live cyber-threat map and IP-intelligence dashboard for your own server or Raspberry Pi.</b><br>
  <a href="https://r00tb0ss.github.io/GlobalThreatMap/">Website</a> ·
  <a href="https://github.com/r00tb0ss/GlobalThreatMap/releases/latest">Latest release</a> ·
  <a href="docs/INSTALL.md">Install guide</a> ·
  <a href="docs/TEST-REPORT.md">Test report</a>
</p>

Global Threat Intel draws attacks around the world as they happen, plots about 40,000 known-malicious IPs from free
feeds, explains what any of them is doing in one click, and turns your own honeypots and web servers into sensors that
report attacks with the real attacker's IP. You install it with one command, it needs no API keys, and every item on
screen says where it came from.

![Live threat map with attack arcs, legend, top activity and live ticker](docs/images/map.png)

## What it does

- **Live attack map.** Animated arcs from attacker area to target, coloured by type:
  - GreyNoise's global sensor network, by MITRE ATT&CK tactic
  - Check Point ThreatCloud's live stream, with attack name and CVE
  - Radware's live threat map, by attack type (a labelled playback)
  - attacks seen by **your own sensors** and by the dashboard machine itself, with the attacker's real IP
- **IP intelligence.** About 40,000 malicious IPs from free reputation feeds, drawn as dots coloured by what they are:
  botnet C2, reported attacker, compromised host, and what your sensors saw them do. When the map is full, every
  source still gets its share of the dots.
- **Your honeypots and servers as sensors.** A one-file agent (Python, no dependencies) on a honeypot, VPS, Pi or web
  server pushes what it sees within seconds:
  - **Cowrie honeypots:** failed logins with the credentials tried (SSH or Telnet told apart), accepted logins, every
    command typed, files downloaded (URL and SHA-256) and tunnelling attempts
  - **Web servers** (`--web-log`): requests matching about 30 known exploits, with the CVE (Log4Shell including
    obfuscated forms, Shellshock, Spring4Shell, PHPUnit, Confluence, Citrix, Fortinet, F5, Ivanti, Exchange
    ProxyShell, ...) and generic SQL injection, command injection and path traversal. Normal traffic is never sent.
  - **AI-agent decoy** (`--ai-decoy 80`): a fake internal LLM-gateway site whose pages hide an instruction that only
    an AI agent acts on. Attackers that follow it are flagged as **likely AI agents**, with how sure the flag is, which
    lure they took and how fast they work. A strong signal, not proof. Run it as its own sandboxed sensor
    ([setup](docs/INSTALL.md#ai-agent-decoy-optional)).
  - **Any Linux machine:** SSH login failures and firewall blocks from the system journal
- **Click any dot to investigate.** The panel shows:
  - **Host:** reverse DNS name (verified or not), region, network block, operator and network type, and how many
    other listed IPs share its /24 and its ASN
  - **What this IP is doing:** botnet C2 for a named malware family, which services it was reported attacking,
    what it did to your sensors (credentials, commands, downloads, exploits)
  - **Exposed services** (Shodan InternetDB): open ports, software and versions, known CVEs, hostnames
  - **Internet scanning** (GreyNoise): mass scanner or not, benign or malicious, actor, last seen
  - **Registry record** (RDAP/WHOIS): network owner, range, country, dates and the abuse contact to report to
  - **AbuseIPDB reports** (optional, with your free key)
  - **The score, explained:** each source's weight, the repeat bonus, and which overlapping lists counted at 25%

  Where dots overlap, a click lists every IP at that spot.
- **Live feed** in two views:
  - **IP listings:** every new malicious IP with what it is doing. Click a row to investigate.
  - **Attacks:** the last hour of attacks from the threat maps and your sensors. One attacker's burst on a sensor is
    **one session row** ("Telnet session: logged in as admin / admin, ran 13 commands, 1 download") that expands to
    every step.
- **Exploits and attacks on AI software.** The most-detected exploits with their CVEs, the exploits hitting your own
  sensors, and a separate list of exploits aimed at AI/ML software (LangChain, Langflow, Flowise, MLflow, Ollama, MCP
  servers, ...).
- **Layers panel.** Switch each source, each kind of event, your sensors' arcs, each vendor map, pulses and panels on
  or off. "Exact IPs only" hides everything that has no attacker IP. Saved per browser.
- **Updates from GitHub:** the version is shown in the top bar; **Settings → Updates** checks daily and notifies you,
  or installs automatically if you choose. Each update is SHA-256 verified, backed up first and rolled back on failure.
- **Honest data.** Each item is marked *observed* (seen by a machine of yours) or *reported* (a third party's claim).
  Stale or failing sources are flagged and never shown as live. A blocklist entry is never presented as proof that an
  IP performed a specific attack.
- **Light enough for a Raspberry Pi.** One Python process and SQLite: no PostgreSQL, Redis or Node.js, no GPU.
  It measured 46 MB of RAM at steady state on the 4 GB profile.

## Screenshots

| A honeypot session, command by command (Live feed → Attacks) | Investigating an IP |
|---|---|
| ![Live feed with an expanded Telnet honeypot session](docs/images/live-attacks.png) | ![IP detail panel](docs/images/ip-detail.png) |

| Layers panel | Remote sensors |
|---|---|
| ![Layers panel](docs/images/layers.png) | ![Settings, Sensors](docs/images/sensors.png) |

| Live feed: IP listings | Data sources |
|---|---|
| ![Live IP feed](docs/images/live-feed.png) | ![Sources page](docs/images/sources.png) |

| Analytics | Settings → Updates |
|---|---|
| ![Analytics](docs/images/analytics.png) | ![Update settings](docs/images/update.png) |

Honeypot and web-server rows in these screenshots are example data on reserved documentation addresses (RFC 5737);
everything else is live public data.

## Data sources

| Source | What it adds | Key needed |
|---|---|---|
| abuse.ch Feodo Tracker | Botnet command-and-control servers, malware family, C2 port | no |
| abuse.ch ThreatFox | Malware command-and-control and payload servers with malware family | **yes** (free abuse.ch Auth-Key) |
| abuse.ch URLhaus | Malware download sites (servers handing out bot binaries and loaders), with malware family; only URLs on a bare IP are plotted | **yes** (the same abuse.ch Auth-Key as ThreatFox; a key saved there is used here too) |
| CISA Known Exploited Vulnerabilities | Not a map layer: marks CVEs in the exploit lists, attack details and Shodan results as "exploited in the wild", with a ransomware flag | no |
| blocklist.de | IPs reported by fail2ban users, with the service attacked (SSH, mail, web, FTP, SIP, ...) | no |
| CINS Army | Poorly rated IPs from the CINS sensor network | no |
| Emerging Threats | Compromised hosts | no |
| DShield (SANS ISC) | Top attackers of the last days, reported by firewalls worldwide (CC BY-NC-SA: non-commercial use) | no |
| AbuseIPDB | High-confidence blacklist and per-IP report details | **yes** (free account) |
| GreyNoise threat map | Live sessions against GreyNoise honeypots, by MITRE tactic | no |
| Check Point threat map | Live stream of detections with attack name/CVE | no |
| Radware threat map | Attacks by type and country (a pre-scheduled playback, labelled as such) | no |
| Local sensor | SSH failures and UFW blocks against the dashboard machine (systemd journal) | no |
| Remote sensors | Your honeypots, servers and Pis: logins, commands, downloads, exploits, with real attacker IPs | no |
| DB-IP Lite | IP geolocation and ASN, refreshed monthly (CC BY 4.0) | no |

The GreyNoise, Check Point and Radware sources are the data behind those vendors' public threat-map pages, not
documented APIs. They carry no attacker IPs and can change without notice; if one breaks, it shows *error* and the
rest keeps working. See [docs/DATA-SOURCES.md](docs/DATA-SOURCES.md) for exactly what each source means and
[docs/SCORING.md](docs/SCORING.md) for how scores are calculated.

## Requirements

| | Minimum | Recommended |
|---|---|---|
| OS | Ubuntu Server 24.04+ (x86-64 / ARM64) or Raspberry Pi OS 64-bit (bookworm or newer), with systemd | |
| Hardware | 2 GB RAM, 1.5 GB free disk | Raspberry Pi 5 / 4 with 4 GB+, or any small server; SSD rather than microSD |
| Python | 3.11 to 3.14 from the OS (the installer adds `python3-venv` if needed) | |
| Network | Outbound HTTPS to the feeds; about 200 MB/day download with every source on | |

**Tested status:** the installer, updates, rollback, backup/restore and uninstall were tested end to end on Ubuntu
24.04 and 26.04 (x86-64). **Raspberry Pi and ARM64 are supported by design but have not been tested on hardware yet.**
The installer refuses 32-bit systems and systems without systemd. See [docs/TEST-REPORT.md](docs/TEST-REPORT.md).

## Install

### From this repository

```bash
git clone https://github.com/r00tb0ss/GlobalThreatMap.git
cd GlobalThreatMap
sudo ./install.sh
```

### From a release archive

Download `global-threat-intel-<version>.tar.gz` and its `.sha256` file from the
[latest release](https://github.com/r00tb0ss/GlobalThreatMap/releases/latest), then:

```bash
sha256sum -c global-threat-intel-*.tar.gz.sha256
tar -xzf global-threat-intel-*.tar.gz
cd global-threat-intel-*/
sudo ./install.sh
```

The installer checks the OS, CPU, Pi model, RAM, disk, port and internet connection. It then installs anything
missing, creates the `gti` service account, sets memory limits for your RAM, downloads the GeoIP databases,
starts the hardened systemd service and runs health checks. Finally it prints:

```
Dashboard:   http://192.168.1.50:8080
Setup token: (one-time token)
```

A failed step is named and rolled back, and the full log is kept in `/var/log/global-threat-intel/`.

Installer options:

| Option | Effect |
|---|---|
| `--port N` | Dashboard port (default 8080) |
| `--local-only` | Listen on 127.0.0.1 only (no LAN access) |
| `--https` / `--https-port N` | Serve over HTTPS through Caddy with a local certificate authority; asked interactively if omitted |
| `--offline` | Install only from files in the package (use the `-offline` release archive) |
| `--yes` | Non-interactive |
| `--repair` | Reinstall the application files of an existing install (config and data are kept) |
| `--force` | Continue on an untested OS or low memory |

### Offline install

No internet on the target machine? Download `global-threat-intel-<version>-offline.tar.gz`, which bundles the Python
wheels for x86-64 and ARM64 and the GeoIP data, then run `sudo ./install.sh --offline`. To build the archives yourself
on Linux: `scripts/build-release.sh`. They are written to `dist/`, with SHA-256 checksums.

## First-time setup

1. Open the dashboard URL from another device on your network.
2. Enter the **setup token** printed by the installer. You can show it again with `sudo gti setup-token`.
3. Create your administrator account: choose a username and a password of 12 characters or more. There are no
   default credentials.
4. You land on **Sources**. The free sources are already on and fill the map within a few minutes.
5. Optional: paste a free [AbuseIPDB](https://www.abuseipdb.com/register) API key or an
   [abuse.ch Auth-Key](https://auth.abuse.ch/) (ThreatFox; URLhaus uses the same key) into its card. Keys are stored on the server only and never
   sent to the browser.
6. Optional: under **Settings → General**, set this machine's location so attacks it observes draw arcs to it, and
   choose how long history is kept.

## Remote sensors

Add a sensor under **Settings → Sensors** and copy its token. On the sensor machine, download the agent from your own
dashboard and run it:

```bash
curl -fsS -o /opt/gti-sensor-agent.py http://DASHBOARD:8080/gti-sensor-agent.py
sudo python3 /opt/gti-sensor-agent.py --url http://DASHBOARD:8080 --token-file /etc/gti-sensor.token \
     --cowrie-log /path/to/cowrie.json --web-log /var/log/nginx/access.log
```

Every option is optional except the URL and token: without `--cowrie-log` or `--web-log` it reports SSH failures and
firewall blocks from the journal. [docs/INSTALL.md](docs/INSTALL.md) has a hardened systemd service for it (dynamic
user, the token as a credential, read-only log access), HTTPS with your dashboard's CA, Cowrie in Docker, and
troubleshooting for a sensor that sends nothing. Only public IP addresses are reported, so tests from your own network
are skipped by design.

## Using the map

- **Click a dot** to open its IP details. If several dots overlap, choose from the list. You can also click a row in
  the ticker or the live feed.
- **Search** an IP or filter by source, category and minimum score above the map.
- **Layers (top left):** what the map shows. **Legend (bottom left):** colours for every dot category and attack type,
  with counts for the last hour.
- **Top activity (top right):** top attack origins and targets, top exploits with CVEs, exploits on your sensors, and
  attacks on AI software in the last hour.
- **Ticker (bottom right):** live arrivals. **Replay** loops recent recorded data and says so while it runs.

## Everyday commands

| Task | Command |
|---|---|
| Health check | `sudo gti health` |
| Backup now | `sudo gti backup` (daily automatic backups, 7 kept) |
| Restore | `sudo gti restore /var/backups/global-threat-intel/<file>.tar.gz` |
| Installed version | `sudo gti version` (also shown in the dashboard top bar) |
| Check GitHub for an update | `sudo gti auto-update --check`, or **Settings → Updates → Check now** |
| Update to the latest release | `sudo gti auto-update --install`, or **Update now** in Settings (checksum-verified, backs up first, rolls back on failure) |
| Update from a downloaded file | `sudo gti update <release.tar.gz>` |
| Added or removed RAM (e.g. a Proxmox VM) | `sudo gti resize` (`--check` to preview): memory limit and list sizes for the new RAM |
| HTTPS on / off / status | `sudo gti https enable`, `disable`, `status`; `sudo gti https cert` prints the CA for sensors and browsers |
| Logs | `sudo gti logs` |
| Forgot password | `sudo gti reset-password <user>` |
| Uninstall, keep data | `sudo gti uninstall` |
| Uninstall everything | `sudo gti uninstall --complete` (a final backup is kept) |

## Security

- **No default credentials:** the administrator is created with a one-time setup token.
- **Passwords and sessions:** scrypt password hashing, HttpOnly SameSite=Strict session cookies, CSRF tokens and
  origin checks, and login throttling.
- **Sensors:** each has its own token (stored hashed, revocable), a rate limit, and only public IPs are accepted.
  Attacker-supplied text (commands, URLs) is cleaned of control characters, capped at 200 characters and only ever
  shown as plain text.
- **Database:** no exposed database ports. SQLite lives under `/var/lib/global-threat-intel`.
- **Service sandbox:** runs as an unprivileged user under systemd with a read-only system, no capabilities and a
  syscall filter.
- **Strict content security policy:** the browser makes no third-party requests, and the map and libraries are
  bundled.
- **Network exposure:** the installer does not open firewall ports. Allow your LAN only, and use a VPN for remote
  access. HTTPS is optional and built in: `sudo gti https enable` (Caddy with a local certificate authority; see
  [docs/INSTALL.md](docs/INSTALL.md)). Don't forward the port on your router.

Details: [docs/SECURITY.md](docs/SECURITY.md).

## How it works

```
 feeds / vendor maps / journald ──► collector (scheduled, sequential) ──► SQLite (WAL)
 your sensors (agent, HTTPS push) ──► ingest API ─────────────────────────┘     │
                                                │                                │
                                                └── WebSocket push ──► browser ◄── REST API (FastAPI)
```

- **Backend:** Python, FastAPI and Uvicorn. Dependencies are hash-pinned and installed from wheels only, so
  nothing is compiled on the Pi.
- **Frontend:** plain JavaScript with Leaflet 1.9.4 and a bundled Natural Earth basemap. No build step, CDN or
  tile server.
- **Layout:**
  - `/opt/global-threat-intel/releases/<version>`, with a `current` link for atomic updates
  - `/etc/global-threat-intel/gti.env`
  - `/var/lib/global-threat-intel`
  - `/var/backups/global-threat-intel`

## Development

```bash
python3 -m venv .venv && .venv/bin/pip install --require-hashes -r requirements/requirements.lock
.venv/bin/pip install pytest httpx
cd backend && ../.venv/bin/python -m pytest -q        # 183 tests
python scripts/dev-run.py                              # dashboard on http://127.0.0.1:8088, data in .devdata/
```

The dev server reads the GeoIP databases from `geoip/` (not in the repository: about 190 MB). Download them with
`scripts/update-geoip.sh --python .venv/bin/python --dest geoip`.

The project website is `docs/index.html` (GitHub Pages, served from the `docs/` folder).

## Documentation

- [docs/INSTALL.md](docs/INSTALL.md): requirements, Raspberry Pi notes, ports, firewall, LAN access, HTTPS, remote sensors
- [docs/DATA-SOURCES.md](docs/DATA-SOURCES.md): every source, the IP panel fields, exploits and AI-software attacks
- [docs/SCORING.md](docs/SCORING.md): how scores and confidence are calculated
- [docs/OPERATIONS.md](docs/OPERATIONS.md): updates, backup/restore, uninstall, configuration
- [docs/SECURITY.md](docs/SECURITY.md): security model
- [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md)
- [docs/TEST-REPORT.md](docs/TEST-REPORT.md): what was tested, on what, and what was not
- [docs/release-notes/](docs/release-notes/): what changed in each release

## Licence and attributions

Licensed under the GNU General Public License v2.0 (see [LICENSE](LICENSE)).

Bundled and used data and code: [Leaflet](https://leafletjs.com) (BSD-2-Clause),
[Natural Earth](https://www.naturalearthdata.com) (public domain; also the source of the globe in the logo), and IP
geolocation by [DB-IP](https://db-ip.com) (CC BY 4.0). Threat data belongs to its providers: abuse.ch (Feodo Tracker,
ThreatFox, URLhaus), CISA (Known Exploited Vulnerabilities catalog), blocklist.de, CINS, Proofpoint Emerging Threats, AbuseIPDB, the SANS Internet Storm Center (DShield,
CC BY-NC-SA 4.0), GreyNoise, Check Point and Radware. Follow each provider's terms of use.
