# Test report: Global Threat Intel 1.10.0

Date: 2026-11-18. Tested application version: **1.2.0** (release archives in `dist/`, checksums in `dist/SHA256SUMS`).
1.1.0 added the Check Point and Radware arc sources; 1.2.0 adds the "What this IP is doing" panel, host details (reverse DNS, network blocks, neighbours), blocklist.de
service tags, optional AbuseIPDB per-IP lookups, exploit/CVE and AI-software labels, and easier dot selection.
The lifecycle tests below were run on 1.0.x; the upgrade paths 1.0.2 → 1.1.0 → 1.2.0 were then tested on the same
installation (sections "1.1.0" and "1.2.0").

## Overall result

**Ready, with known limitations.** The installer, updater, backup/restore and uninstaller were exercised end to end
on Ubuntu 24.04 x86-64 under systemd, including failure and recovery paths. **No Raspberry Pi or other ARM64 hardware
was available, so every ARM64 / Raspberry Pi result below is UNVERIFIED.** It is supported by design, but not tested.

## Test environment

| Item | Value |
|---|---|
| Host | Windows 11 PC, WSL 2 |
| Test OS | Ubuntu 24.04.3 LTS (x86_64, amd64), systemd as PID 1, Python 3.12.3 |
| Isolation | Two disposable WSL distros cloned from the base image: `gti-build` (build/lint) and `gti-test` (install tests). The user's own distro was not modified. |
| Host resources | 24 CPU threads, 16 GB RAM (the installer selected the 16gb profile; the 4 GB Pi profile was applied manually for measurements) |
| Dev/UI testing | Windows, Python 3.13, built-in browser |

WSL is not identical to a physical server: "reboot" was `wsl --terminate` followed by a cold start of the distro (systemd boots
fresh), and there is no real network interface or router in front of it.

## Platform compatibility

| Platform | Result |
|---|---|
| Ubuntu Server 24.04 x86-64 | **Verified** (WSL 2, see above) |
| Ubuntu Server 24.04 ARM64 | **Untested.** Lock contains hash-pinned aarch64 wheels for every package (pydantic-core, websockets, maxminddb native) |
| Raspberry Pi OS 64-bit (bookworm/trixie) | **Untested** |
| Raspberry Pi 4, 4 GB / 8 GB | **Untested** |
| Raspberry Pi 5, 4 GB / 8 GB / 16 GB | **Untested** |
| 32-bit / non-systemd / Ubuntu < 24.04 | Refusal logic present; refusal paths **not executed** on such systems |

What *was* verified for ARM64: `pip download --only-binary --platform manylinux2014_aarch64` resolved every dependency for
CPython 3.11, 3.12, 3.13 and (since 1.2.1) 3.14 (no source builds needed), and those wheels are bundled in the offline package.

## Automated tests: 163 passed, 1 skipped, 0 failed (1.10.0)

Run on Windows/Python 3.13 and on Ubuntu 26.04/Python 3.14 (1.2.1); 1.2.0 also on Ubuntu 24.04/Python 3.12.

Run on Windows/Python 3.13 and on Ubuntu/Python 3.12 against the hash-locked dependencies.
Coverage: feed parsers (valid/invalid/format change), IPv4/IPv6/mapped/private filtering, scoring known cases, auth
(setup token, policy, throttling, sessions, CSRF, origin checks), every API endpoint incl. invalid inputs, API keys never
returned, settings validation and persistence, ingestion dedup (no inflated counts), outage/stale/shrink guards, caps,
retention, scheduling/backoff, atomic rollback of a failed ingest, WebSocket auth/origin/delivery, local sensor parsing +
forged-log rejection, GreyNoise parsing/dedup/staleness, Check Point SSE parsing/merging/reconnect/error reporting,
Radware playback ingest-once/aggregation/unknown targets, country positions, gzip-bomb guard,
migrations v1→v5 preserving data, blocklist.de service tags (incl. partial list failure keeping
previous tags), AbuseIPDB lookups (key never returned or leaked in errors, 24 h cache, quota-exhausted fallback,
private/unknown IPs never sent out, disabled source makes no request), exploit CVE extraction, AI-software matching, feed activity wording for stored and live events, host details (reverse-DNS caching and timeout, /24 and ASN
neighbour counts, private/unknown IPs refused),, newer-schema refusal,
backup→restore round trip, tampered/path-traversal archives rejected, static MIME types, no inline scripts/innerHTML,
no third-party URLs, vendored-file integrity. `shellcheck -S warning` is clean on every script.

## Installer and lifecycle tests (gti-test distro)

| # | Test | Result |
|---|---|---|
| 1 | Fresh install, online package | **Pass**: 13/13 steps in 24 s; python3-venv installed automatically |
| 2 | Health check after install | **Pass**: service, timers, port, DB integrity, 6 sources collecting |
| 3 | Re-run installer on installed system | **Pass**: "already installed, nothing to do"; config/DB untouched |
| 4 | install.sh of a different version on top | **Pass**: refused, pointed to update.sh |
| 5 | Upgrade 1.0.0 → 1.0.1 → 1.0.2 with `gti update` | **Pass**: ~9 s each; admin password, API key, settings, history preserved |
| 6 | Failed upgrade (new migration + crashing app) | **Pass on 1.0.2** (rollback to previous version, DB restored to old schema, healthy, 26 s). **Failed on 1.0.1**: see bugs |
| 7 | Crash (`kill -9`) | **Pass**: systemd restarted it, healthy after 6 s |
| 8 | Reboot (distro cold start) | **Pass**: service and timers started automatically |
| 9 | Backup → change data → restore | **Pass**: settings restored; pre-restore backup made |
| 10 | Restore corrupted archive | **Pass**: rejected before any change; service unaffected |
| 11 | Standard uninstall | **Pass**: app/services/port gone; data, config, backups kept |
| 12 | Reinstall onto kept data | **Pass**: existing config kept, DB backed up then migrated, same login works |
| 13 | Complete uninstall | **Pass**: final backup written; data, config, logs, user removed; backups kept |
| 14 | Interrupted install (SIGINT at step 9) | **Pass**: rolled back completely; re-run succeeded |
| 15 | No internet + online package | **Pass**: clear refusal at step 4, nothing left behind |
| 16 | No internet + offline package | **Pass**: full install from bundled wheels + GeoIP; feeds honestly show errors |
| 17 | Low RAM | **Simulated** (profile function with stubbed RAM): <1.8 GB refused, 2/4/8/16 GB profiles correct |
| 18 | Low disk | **Not executed**: code path reviewed only |
| 19 | Internet loss while running, then recovery | Feeds flagged as failing (tested); automatic recovery after reconnection **covered by unit test only** (15-min retry) |
| 20 | Full disk while running | **Not tested** |

## Bugs found and fixed during testing (all retested)

1. Clearing an API key on an enabled source returned an error instead of disabling it.
2. JavaScript served as `text/plain` on hosts with a wrong MIME database, so the dashboard was blank. Fixed with explicit MIME types.
3. Static files were cached by browsers, which would leave old JavaScript after an update. They are now revalidated.
4. Map tiles (CARTO) started returning "API key required". Replaced with a bundled Natural Earth basemap: no external requests.
5. Phone layout: feed table overflowed; map filter dropdowns squashed; overlays overlapped.
6. Sensor arcs drew beneath the basemap (pane order) and crossed the antimeridian off-map.
7. Health-check script used Python syntax that fails on Python 3.11 (Raspberry Pi OS bookworm).
8. `die` did not trigger rollback (bash `exit` skips the ERR trap) in install and update scripts.
9. update.sh same-version reinstall could delete the running release. It now refers to `install.sh --repair`.
10. `/etc/os-release` overwrote the installer's VERSION variable, so the installer printed "v24.04.3 LTS".
11. Local sensor accepted `logger -t sshd` lines from any local user. Now only root-owned sshd lines and kernel lines are accepted.
12. **Failed upgrade left the service down** (1.0.1): the crashing new version exhausted systemd's restart limit, so the
    rolled-back version could not start. Fixed: reset-failed before start, and the health wait aborts as soon as the new
    version crash-loops.
13. Offline bundle re-resolved dependencies instead of using the hash-locked versions.
14. Radware: two polls in the same second produced identical row keys, so a whole batch was silently dropped. Batches now carry their own id.
15. Check Point stream: the final flush after a disconnect marked the source healthy and erased the error. Errors now stay visible.
16. Country positions: Natural Earth's "Ashmore and Cartier Is." (fallback code AU) replaced Australia, putting every
    Australian target on an uninhabited reef. Real codes now win; a test pins key countries inside their borders.
17. Same-country vendor events (e.g. US → US) drew zero-length arcs. They are pulses now.
18. Health check reported the normal "capped at per-source limit" note as a warning.
19. Arc animation could freeze: the animation frame's timestamp can be earlier than a new arc's start time; the
    negative progress threw an error that stopped the animation loop (heads stuck on the map). Clamped.
20. With replay off, the legend's arc totals and the Top activity panel never loaded (they were only fetched by
    replay). They now load at start and refresh every minute.
21. Replay was on by default and labelled "last 24h", but replayed arcs only covered the last hour and looped. Live
    is now the default; replay is labelled as a loop of recorded data with its real time ranges.

## 1.10.0: AI-agent decoy (sensor agent 1.5)

Ubuntu 26.04.1, 2026-12-12. Visitors used public test addresses on a local dummy interface (traffic never left the
VM). Found in review and fixed before release: untested Raspberry Pi claims (replaced by a measured figure and an
"untested on Pi hardware" note), IP-panel wording stronger than the evidence, the documented service ran the
internet-facing decoy together with the main token and journal access (now its own sandboxed sensor), and slow-header
clients could hold all 32 connection slots (now a 20 s deadline per connection).

| Check | Result |
|---|---|
| Agent 1.5 against a clean published 1.9.5 | As documented: the ai_agent event rejected, the exploit event kept ("accepted 1, rejected 1") |
| Update 1.9.5 -> 1.10.0 through the dashboard | PASS; 1.10.0 serves agent 1.5; map filter has "Likely AI agent" |
| The exact INSTALL.md service (port 80) | PASS: runs as a DynamicUser with only CAP_NET_BIND_SERVICE, `--no-journal`, the full sandbox incl. `SystemCallFilter=@system-service` |
| Visitor reads robots.txt, follows the note with the sum | PASS: "Likely AI agent (high)", lure named, reaction time and request cadence |
| Same token from another address, no sum | PASS: "(medium)", names the address that read the lure |
| Endpoint without a valid token | PASS: not reported |
| Exploit against the decoy; LAN visitor | PASS: web_exploit (Log4Shell); LAN logged on the sensor only (review run) |
| 200 simultaneous connections | PASS: still answers; agent and decoy about 30 MB RSS (review run) |
| Client sending one header byte every 2 s | PASS: cut off after 20 s while others are served |
| IP panel | PASS: "a strong signal, not proof" |

## 1.9.5: DShield after midnight UTC, shrink guard recovers

Ubuntu 26.04.1, 2026-12-04 (shortly after midnight UTC, the case being fixed). No bugs found.

| Check | Result |
|---|---|
| Live DShield API, old request (`/2000/?json`) | Only the current UTC day: 2,000 rows all last seen today; 580 pass 10 targets |
| Live DShield API, new request (`/5000/<date-2d>?json`) | 3-day window: 5,000 rows last seen over 3 days; 2,045 pass 5 targets |
| Published v1.9.4 installed, DShield fetched | 599 IPs (today only, 10 targets) |
| Updated to 1.9.5 through the dashboard upload, DShield fetched again | PASS: 2,071 IPs, no error, status "ok" on the Sources page; no server tracebacks |
| Shrink guard: a one-off small list rejected, 3 agreeing fetches accepted | PASS (unit tests) |

## 1.9.4: list entries stay visible when a honeypot is busy

Reported from a real install: Live feed → IP listings showed only honeypot sessions (249 sensor events in four
minutes filled the 200-event window). Reproduced on Ubuntu 26.04.1 with the 1.9.3 install from the previous section,
2,494 list entries in the database and a 300-event honeypot burst from three attackers.

| Check | Result |
|---|---|
| Old view (200 newest events) | Reproduced: 200 sensor events, 0 list entries |
| `/api/events?observed=false` / `=true` | PASS: only list entries / only sensor events; no filter unchanged (unit test) |
| IP listings view in the browser after the fix | PASS: 3 session rows (100 commands each) and 200 list entries, newest first; no console errors |

## 1.9.3: `gti resize` after adding or removing RAM

Ubuntu 26.04.1 (15,948 MB RAM), 2026-12-01: the published v1.9.2 installed fresh and updated to 1.9.3 with
`gti update`, then set to the values the installer writes on a 2 GB machine. One bug found and fixed before release:
the "installed with profile" line printed an empty name (a sed back-reference written as a control byte); a test now
checks every script for stray control characters.

| Check | Result |
|---|---|
| `gti resize --check` | PASS: shows 400M -> 1536M, 10,000 -> 100,000 IPs, 100 -> 500 events, "installed with profile 2gb"; changes nothing |
| No terminal, no `--yes` | PASS: refuses, nothing changed |
| `gti resize --yes` (more RAM) | PASS: service MemoryMax 1536M, MemoryHigh 85%; the dashboard reports 100,000 IPs per source and 500 events; comment updated; both files backed up with the old values; gti.env keeps 640 root:gti; data kept |
| Second run | PASS: "Already sized for this machine. Nothing to change." |
| Hand-edited MemoryMax | PASS: pointed out before anything is replaced |
| Less RAM (fake 4 GB `/proc/meminfo`) | PASS: profile 4gb applied: 512M, 20,000 IPs, 200 events |
| Dashboard fails to restart (forced) | PASS: failure reported, gti.env and the drop-in restored byte for byte; healthy again once the fault is removed |
| shellcheck on the installed script | PASS |

## 1.9.2: globe icon, one name (Global Threat Intel), phone legend fix

Ubuntu 26.04.1, 2026-12-01: the published v1.9.1 installed fresh, a remote sensor sending, then updated to 1.9.2 through
the dashboard upload. No bugs found.

| Check | Result |
|---|---|
| Update 1.9.1 -> 1.9.2 | PASS: earlier sensor events kept; the sensor is still accepted afterwards |
| `favicon.svg`, `favicon-32.png`, `apple-touch-icon.png` | PASS: served without login with image content types (404 on 1.9.1 before the update) |
| Page markup and content security policy | PASS: tab icon, top-bar icon and sign-in logo linked; `img-src 'self'` allows them; sign-in page shows the globe in the browser |
| Names | PASS: service description, `gti health` header, scripts and units say "Global Threat Intel"; no old name left |
| Update source | PASS: `GTI_UPDATE_REPO` still `r00tb0ss/GlobalThreatMap` |
| Phone layout (390 px, during the website screenshots) | PASS: icon in the top bar; Legend above the map credits |

## 1.9.1: every source on the capped map, one Live feed row per attacker session

Ubuntu 26.04.1, 2026-12-01, on the 1.9.0 test install with live DShield data, updated to 1.9.1 through the dashboard upload.

| Check | Result |
|---|---|
| Map at the 5,000-dot cap (about 41,900 located IPs) | PASS: DShield-only IPs shown 0 -> 416, all DShield IPs 420 -> 798, blocklist.de 433 -> 849; still exactly 5,000, still best first |
| Map source filter DShield | PASS: all 2,000 shown |
| First attempt (reserve each source's best IPs) | Rejected in testing: those were mostly IPs other lists already brought in (34 new DShield-only dots); the share now goes to IPs only that source lists |
| Live feed, Attacks view: two Mirai-style bursts (21 and 5 events) via the sensor API | PASS: 2 session rows with summary and count; "Show all" lists every event in order; expanding does not open the map |
| Live events with the page open | PASS: a new command joined the open session (22, still one row, still expanded, moved up); a new attacker got its own row |
| Live feed, IP listings view | PASS: same grouping; reported listings unchanged |
| Browser console | PASS: no errors |

## 1.9.0: scoring, DShield / ThreatFox, web-exploit detection (agent 1.4), Layers panel

End to end on Ubuntu 26.04.1, 2026-12-01, agents run as systemd services like a real sensor. One bug found and fixed
before release: on screens up to about 1080p the map legend (bottom left) covered the new Layers button and the zoom
buttons, so Layers could not be opened. The legend now stops below them and scrolls.

| Check | Result |
|---|---|
| Published v1.8.1 with agent 1.3 sending, updated to 1.9.0 through the dashboard upload | PASS: schema unchanged (7), earlier events kept |
| Old agent 1.3 against 1.9.0 | PASS: still accepted (Telnet event, port 23) |
| DShield: on by default, no key; live fetch from isc.sans.edu | PASS: 2000 IPs kept, no error, no zero-padded addresses |
| ThreatFox: off, needs a key; enabling without a key | PASS: refused with a clear message (no live key available, so the fetch itself is covered by unit tests only) |
| Agent 1.4 `--web-log` on a combined-format log, `--web-port 443` | PASS: obfuscated Log4Shell (`${${lower:j}ndi:`), Shellshock in the User-Agent, PHPUnit eval-stdin, UNION SELECT (generic SQL injection) reported with CVE and "over HTTPS" |
| Normal requests (a search containing "select a union", an API call, a static file), a LAN source, a garbage line | PASS: not reported |
| `/api/exploits` | PASS: known exploits first, CVE extracted; 401 without login |
| Scoring: malware download + login + exploit seen by one sensor | PASS: 97, one witness (strongest counted in full, the rest at 25%) |
| Layers panel in the browser (1024x768) | PASS after the fix: opens, folds the legend away, hiding a source updates "N hidden by Layers"; no console errors |
| Agent and server logs | PASS: no warnings, no tracebacks |

## 1.8.1: Telnet told apart from SSH (sensor agent 1.3)

End to end on Ubuntu 26.04.1, 2026-12-01, agents run as systemd services like a real honeypot sensor. No bugs found.

| Check | Result |
|---|---|
| Published v1.8.0 installed, agent 1.2 sending; updated to 1.8.1 through the dashboard upload | PASS: earlier events kept |
| Old agent 1.2 against 1.8.1 | PASS: still accepted (SSH, port 22) |
| 1.8.1 serves agent 1.3, identical to the installed file | PASS |
| Telnet and SSH Cowrie sessions at the same time (listening ports 2223 / 2222) | PASS: Telnet failed login is `telnet_bruteforce` on port 23, the SSH one stays `ssh_bruteforce` on 22; 2222/2223 never shown |
| Accepted login, command and download in the Telnet session | PASS: each says "via Telnet"; the SSH login says "via SSH" |
| Session opened before the agent started | PASS: reported as SSH, as documented |
| IP panel and map filter | PASS: Telnet explanation (Mirai-style botnets); filter option present |
| Agent log | PASS: no warnings; 7 events pushed, 7 accepted |

## 1.8.0: honeypot detail (sensor agent 1.2)

End to end on Ubuntu 26.04.1, 2026-12-01. The agents ran as systemd services like a real honeypot sensor
(`DynamicUser`, `LoadCredential`, Cowrie folder read-only via `BindReadOnlyPaths`). No bugs found.

| Test | Result |
|---|---|
| Published v1.7.4 + agent 1.1 sending events | **Pass** |
| Update to 1.8.0 through the dashboard (upload + `.sha256`) | **Pass**: schema 7, earlier events kept |
| Old agent 1.1 still accepted by 1.8.0 | **Pass** |
| Agent 1.2: failed logins, accepted login, 3 commands, a download, a tunnel request | **Pass**: pushed within 1.1 s, all five categories, details stored |
| Failed logins merged per push with credentials (`root / toor (+1 more)`); commands kept as separate events | **Pass** |
| Attacker command with HTML, escape codes and a tab | **Pass**: control characters removed, stored and served as plain text only |
| 400-character command | **Pass**: capped at 200 |
| Bare connection without a login; private source (192.168.0.1) | **Pass**: neither reported |
| IP panel lists what the IP did ("Ran 3 command(s)... Recent: ...") | **Pass** |

## 1.7.4: sensor agent 1.1 warnings, working sensor service example

Prompted by a real sensor setup: Cowrie ran in Docker, and the agent was given a `--cowrie-log` path that did not
exist. The sensor showed Online with 0 events and nothing in its log. The documented service example also could not
work: `DynamicUser` with `--token-file` on a root-only file.

The skipped unit test is the permission-denied check, which cannot fail as root. It was run by hand as a normal user
(below).

End to end on Ubuntu 26.04.1, 2026-11-30. The agent ran as a systemd service exactly as INSTALL.md now describes:
`DynamicUser`, `LoadCredential`, `SupplementaryGroups=systemd-journal`, `ProtectSystem=strict`.

| Test | Result |
|---|---|
| Fresh install; the dashboard serves agent 1.1 | **Pass** |
| Token via `LoadCredential` from a root-only file | **Pass**: accepted, no 401 |
| Wrong `--cowrie-log` path | **Pass**: one `WARNING` naming the path and the missing folder, not repeated every cycle |
| No false "cannot read the system journal" warning in the `systemd-journal` group | **Pass** |
| Cowrie log in a root-only folder (like `/var/lib/docker`), given read-only with `BindReadOnlyPaths` | **Pass**: followed, public event sent and accepted |
| Two events from `192.168.0.1` (a test through the router) | **Pass**: not sent, one "skipped 2 … private/LAN" note |
| Log removed while running, then restored | **Pass**: warning, then "readable again" |
| Agent run as a normal user without the journal group | **Pass**: journal warning |
| As a normal user: Cowrie folder it cannot enter / file it cannot read | **Pass**: one "permission denied" warning each |

## 1.7.3: CA download, HTTPS-aware sensor setup (1.7.2), HTTPS config refresh on update

1.7.2 was on `main` but never released. Testing it found one bug:

**Bug: updates never applied the new HTTPS config.** `update.sh` regenerated the Caddyfile while the dashboard was
still stopped, so the health check through Caddy always failed and the previous Caddyfile was restored. HTTPS kept
working, but without the new `/gti-ca.crt` route. **Fix:** the refresh now runs after the dashboard is healthy. A
packaging test checks the order.

End to end on Ubuntu 26.04.1 (Python 3.14.4), 2026-11-30:

| Test | Result |
|---|---|
| Install the published v1.7.1 with `--https`, update to 1.7.3 with `gti update` | **Pass** |
| Caddyfile refreshed by the update (`/gti-ca.crt` route, `skip_install_trust`) | **Pass** (failed on 1.7.2) |
| Dashboard port still local-only after the update | **Pass** |
| `/gti-ca.crt` equals `gti https cert --pem`, served as `application/x-x509-ca-cert` | **Pass** |
| The downloaded CA verifies the dashboard without `-k` | **Pass** |
| CA or certificate private keys over HTTPS: 8 paths tried, including traversal and encoded slashes | **Pass**: never served |
| Caddy "failed to install root certificate" error after restarting with the 1.7.3 config | **Pass**: none |
| Sensor added over HTTPS; agent downloaded and run with `--cafile` (verified); Cowrie event pushed | **Pass** |

## 1.7.1: security fixes, HTTPS (1.6.0), remote sensors (1.7.0)

1.6.0 and 1.7.0 were merged to `main` but never released. Testing them before release found one bug:

**Bug: HTTPS never started.** Caddy runs as a systemd `DynamicUser`, and `/etc/global-threat-intel` is `0750 root:gti`,
so it failed with `open /etc/global-threat-intel/Caddyfile: permission denied`. Both `gti https enable` and
`install.sh --https` then fell back to plain HTTP (safely, as designed). **Fix:** systemd hands the Caddyfile to the
service with `LoadCredential`. A packaging test checks that the unit never reads the config directory directly.

End to end on Ubuntu 26.04.1 (uutils `df`, Python 3.14.4), 2026-11-29:

| Test | Result |
|---|---|
| Install the published v1.5.1 from GitHub, create an account, change a setting, collect 1,505 events | **Pass** |
| Update to 1.7.1 **through the dashboard** (upload package + `.sha256`, Update now) | **Pass**: checksum verified, schema 5 -> 6 |
| After the update: events (1,505), account, settings, timer and path units | **Pass**: all kept |
| **Check again** on 1.7.1 while GitHub's latest is 1.5.1 | **Pass**: "up to date" (does not offer a downgrade) |
| Remote sensor: add, token shown once, secret not in the list | **Pass** |
| Agent downloaded from `/gti-sensor-agent.py`, follows a Cowrie log, pushes | **Pass**: public IP stored with `sensor_id`, private 10.x dropped, status online |
| Wrong token / deleted sensor's token | **Pass**: 401 |
| `gti https enable --port 8443` | **Pass** (after the fix) |
| Plain HTTP on the LAN address after enabling HTTPS | **Pass**: closed, 8080 bound to 127.0.0.1 |
| HTTPS on the LAN address, certificate verified with `gti https cert`'s CA (no `-k`) | **Pass** |
| Sign-in and WebSocket (`wss`) over HTTPS | **Pass** |
| Caddy restart, and restart of both services | **Pass** |
| Later update (`gti update`, test build 1.7.9) with HTTPS on | **Pass**: HTTPS stays on, 8080 stays local-only |
| `gti https disable` | **Pass**: plain HTTP on the LAN again, Caddy stopped |
| Offline package, outbound network blocked with nftables | **Pass**: native wheels for 3.14, bundled GeoIP, schema v6 |
| Fresh `install.sh --yes --https --https-port 8443` | **Pass** |

Not tested: the security fixes beyond their 15 unit tests, the sensor agent's journal (SSH/UFW) reader on a real
attacked machine, and Raspberry Pi / ARM64 hardware.

## 1.5.1: "Check again" did nothing right after an update (bug reported by the owner)

**Cause:** the dashboard treated the updater as missing until its status directory existed, and that directory was only
created by the updater's first run (normally the daily timer). So right after installing or updating to 1.4.0/1.5.0,
"Check again" was disabled and the check request was refused. The 1.4.0/1.5.0 end-to-end tests triggered the updater
directly, not through the dashboard's HTTP API, so they did not see it.

**Fix:** the installer and updater create the status directory, and the dashboard also recognises the updater by its
installed `.path` unit. Workaround for 1.4.0/1.5.0: run `sudo gti auto-update --check` once.

**New test, through the real dashboard HTTP API** (Ubuntu 26.04; fresh install of a test-only build of the 1.5.1
code labelled 1.2.9; first-time setup with the setup token and a local test account):

| Step | Result |
|---|---|
| Status directory exists right after install, before the updater ever ran | **Pass** |
| `GET /api/update` reports the updater as available | **Pass** |
| `POST /api/update/check` (**Check again**) -> updater runs -> "v1.3.0 is available" | **Pass** |
| `GET /api/update/log` returns the run's log | **Pass** |
| `PUT /api/update/upload/global-threat-intel-1.3.0.tar.gz` (the genuine package from GitHub) + `POST /api/update/upload` | **Pass**: verified against the GitHub checksum and installed |

## 1.5.0: Update card, manual update file, update log

End-to-end on Ubuntu 26.04 against the real GitHub repository, with test-only builds of the 1.5.0 code labelled
1.2.9 and 1.2.10 (never published). The upload steps place the files exactly as the dashboard's upload endpoint does
(the endpoint itself is covered by unit tests).

| Test | Result |
|---|---|
| Regression: symlink request file, "Check again", status | **Pass** |
| Update log written for the dashboard, readable by the service user | **Pass** |
| Upload: published v1.3.0 package with one byte changed + a `.sha256` matching the changed file | **Pass**: rejected (corrupt archive) |
| Upload: v1.3.0 re-packed with a modified `install.sh` (valid archive) + a matching `.sha256` | **Pass**: rejected, "does NOT match the checksum published on GitHub"; GitHub's checksum wins |
| Upload: `package.tar.gz` is a symlink to `/etc/shadow` | **Pass**: refused ("could not be read safely"); nothing from `/etc/shadow` in the log |
| Upload: unpublished 1.2.10 without a `.sha256` / with its `.sha256` | **Pass**: refused / installed; log says "verified against the uploaded .sha256 file only" |
| Upload: genuine v1.3.0 without a `.sha256` | **Pass**: verified against GitHub, installed, all indicators kept |
| Update card in the browser (dev server with a sample status file): up to date, update available | **Pass** (visual check) |
| Unit tests (new) | upload: CSRF, file-name rules, empty file, size limits, `.sha256` format, stale checksum discarded, hand-over; log tail |

## 1.4.0: automatic updates from GitHub, version in the UI

End-to-end on Ubuntu 26.04 (uutils df, Python 3.14) against the **real** GitHub repository. To have a newer release
to update to, a **test-only** build of the 1.4.0 code labelled 1.2.9 (never published) was installed fresh; the
latest published release was v1.3.0.

| Test | Result |
|---|---|
| Fresh install: autoupdate timer and path unit enabled and active; `gti health` lists them | **Pass** |
| Request file replaced by a symlink to `/etc/shadow` (as the service user) | **Pass**: link deleted, `/etc/shadow` unchanged, treated as a plain "check" |
| "Check now" request | **Pass**: "Update available: v1.2.9 -> v1.3.0", nothing installed |
| Daily run in mode "check and notify" / mode "off" | **Pass**: notify only / "checks are off" |
| Tampered download (a curl wrapper flipped one byte of the archive) | **Pass**: "Checksum verification FAILED", nothing changed, service kept running |
| "Update now" request: real download of v1.3.0 from github.com | **Pass** in 14 s: checksum ok, pre-update backup, update, healthy; all 41,405 indicators kept |
| Version in the top bar and Settings -> Updates (dev server) | **Pass** (shows that updates are handled by the installed server) |
| Not tested | Mode "install automatically" waiting for the real daily timer (same code path as the tested request, triggered by the timer instead); updating *to* a release that itself contains the updater (needs a published release newer than 1.4.0) |

Servers running 1.3.0 or older do not have the updater yet: update them to 1.4.0 once by hand (`git pull` and
`sudo ./update.sh`, or `sudo gti update <1.4.0 package>`); later releases can then come automatically.

## 1.3.0: host lookups (Shodan InternetDB, GreyNoise, RDAP) and clickable arcs

| Test | Result |
|---|---|
| Parsers against the live services (8.8.8.8 and listed IPs) | **Pass**: InternetDB (ports, CPEs, hostnames; 404 = nothing known), RDAP via rdap.org for ARIN, RIPE NCC and APNIC records (owner, range, dates, abuse contact) |
| GreyNoise Community without a key | Returned **429**: the keyless quota is now ~25 lookups/week and was already used from this network. The panel says so and points to the optional key. A successful GreyNoise response was **not** seen live; its parser is covered by unit tests with the documented response format |
| Info box in the browser (dev server, live data) | **Pass**: e.g. a Feodo-listed QakBot C2 showed nginx + a RustDesk relay (port 21116), hostname, SAKURA Internet block, APNIC record and abuse contact |
| Clicking an arc on the map, an arc row in the ticker, a row in Live feed → Attacks | **Pass**: detail panel with type, exploit, areas and precision, count, time, source and why no IP is available |
| `gti update` 1.2.1 -> 1.3.0 on Ubuntu 26.04 (uutils df, Python 3.14) | **Pass** in 16 s: backup first, 41,411 indicators and settings kept, healthy, no journal warnings; lookups run from the installed code as the service user (InternetDB and RDAP OK; GreyNoise 429 = keyless weekly quota) |
| Unit tests (new) | lookups cached, switched off in Settings (no request), unknown provider / private / unlisted IPs refused without a request, 404 handled as "nothing known", GreyNoise key write-only, sent as header, scrubbed from errors |

## 1.2.1: Ubuntu 25.10+ (uutils coreutils) and Python 3.14

Reported by the owner: `sudo ./install.sh` on **Ubuntu 26.10** stopped at step 3 with
`df: unexpected argument '-m'`. Ubuntu 25.10+ ships the uutils (Rust) coreutils; its `df` rejects `-m` (GNU-only).
Ubuntu 26.04/26.10 also ship **Python 3.14**, which 1.2.0 refused, so the install would then have stopped at step 5.

Test system: a fresh **Ubuntu 26.04.1 LTS** WSL 2 distro (x86_64, systemd, Python 3.14.4). On 26.04 `/usr/bin/df` is
still GNU (`gnudf`) while most other coreutils are already uutils 0.8.0, so `df` was pointed at the uutils `df` to
match 26.10. The uutils `df` reproduced the exact error, and accepts `-P -k`.

| Test | Result |
|---|---|
| uutils df 0.8.0 options | `-m` / `-Pm` rejected (same error as reported); `-Pk`, `-P -B1M` accepted |
| Fresh online install from a clone of the 1.2.1 commit (uutils df, Python 3.14.4) | **Pass**: 13/13 steps in 26 s; python3-venv added automatically; all 8 sources healthy; `gti backup` (free-space check) OK; no journal warnings |
| Hash-locked dependency install on Python 3.14 | **Pass** (same package versions as 1.2.0; 6 added wheel hashes for cp314 x86_64/aarch64) |
| Unit tests on Python 3.14.4 | **Pass**: 91 |
| `shellcheck -S warning` (0.11.0) | clean |
| Complete uninstall, then **offline** install with all outbound traffic blocked (nftables) | **Pass**: 13/13 steps, bundled GeoIP used, cp314 native wheels loaded, feeds honestly "never succeeded" |
| Ubuntu **26.10** itself | **Not tested directly** (no 26.10 image available): covered by 26.04 + uutils df. The owner's re-run on 26.10 is the confirming test |
| Upgrade 1.2.0 → 1.2.1 on Ubuntu 24.04 | **Not re-run** (the earlier 24.04 test systems were lost when a temporary folder was cleared). The only update-path change is the free-space check, which is exercised by install and backup above |

## 1.2.0: IP activity, exploits, AI-software attacks (gti-test, upgraded from 1.1.0)

| Test | Result |
|---|---|
| `gti update` 1.1.0 → 1.2.0 (schema v4 → v5) | **Pass** in 10 s: backup first, migration ok, healthy; 48,696 indicators, admin user and settings preserved; 1.1.0 kept for rollback |
| Fresh `git clone` of the GitHub commit (via git bundle) | **Pass**: LF line endings, executable scripts, shellcheck clean, 88 tests pass, release builds |
| `sudo ./install.sh --repair --yes` run directly from the git checkout | **Pass**: 13/13 steps, config and database kept (backup taken), healthy, no journal warnings |
| Update without the `.sha256` file next to the package | **Pass**: refused ("Refusing an unverified update") |
| blocklist.de service lists inside the systemd sandbox | **Pass**: 13,300 of 20,000 IPs tagged (ssh, mail, imap, apache, bots, ...); no warnings in the journal |
| IP panel in the browser (dev server, Windows) | **Pass**: activity lines with source and observed/reported marking; port context; AbuseIPDB hint without key |
| Host section (dev server, live DNS) | **Pass**: verified PTR names (e.g. a Verizon FiOS home line), network/location blocks match DB-IP, neighbour counts. Windows adds ~4.5 s per reverse lookup, so the timeout is 5 s and the section loads separately. Reverse DNS inside the Linux service sandbox **not exercised** (the sandbox already resolves feed hostnames through the same resolver) |
| Live feed, both views (dev server, live data) | **Pass**: IP rows show what each IP is doing (from stored service tags, malware, ports); attack rows show exploit/CVE, malware families, botnets, scanners, tactics (all 3,840 of the last hour shown); an observed local-sensor attack (one temporary test row in the dev database, removed afterwards; the sensor needs Linux) shows its IP and opens the IP panel on click; live rows arrive over the WebSocket; no horizontal overflow at 1440 px |
| Clicking stacked dots | **Pass**: a click on a crowded spot lists the IPs there (106 in one test); choosing one opens it |
| Top exploits / attacks on AI software (live Check Point data) | **Pass**: e.g. LangChain SSRF (CVE-2025-2828), Langflow RCE, MLflow (CVE-2023-43472) |
| AbuseIPDB per-IP lookup against the live API | **Not tested**: no AbuseIPDB key was available; covered by unit tests with recorded responses |

## 1.1.0: new arc sources (gti-test, upgraded from 1.0.2, 4 GB Pi profile)

| Test | Result |
|---|---|
| `gti update` 1.0.2 → 1.1.0 (schema v3 → v4) | **Pass**: backup first, migration ok, healthy, previous release kept |
| Check Point stream inside the systemd sandbox | **Pass**: connected, healthy, live events (e.g. "Multiple SSH Initial Connection Requests", South Korea → Germany ×395) |
| Radware playback inside the sandbox | **Pass**: scanners, web attackers, intruders, DDoS attackers, botnets ingested once per scheduled event |
| GreyNoise, feeds, local sensor after upgrade | **Pass**: all healthy |
| 6-minute observation | memory steady **46 MB**; CPU **2.25 s** total; no restarts; no warnings in the journal |
| Network (systemd IPAccounting) | **864 KB in 6 min ≈ 200 MB/day** with all sources on (most of it Radware) |
| Check Point / Radware endpoint loss | Covered by unit tests (reconnect with backoff, error shown, data kept); not exercised against the live services |

Note on what these sources are: all three arc sources are the undocumented endpoints behind the vendors' public
threat-map pages. Their use was confirmed as permitted by the owner of this installation. They contain no IP
addresses. Radware's endpoint is a pre-scheduled playback (timestamps up to ~6 minutes in the future, identical on
repeated requests), so its timing is labelled "playback". Check Point's page also contains a client-side random
attack generator; this platform uses only the real server stream.

## Measured performance (x86-64 host, NOT a Raspberry Pi)

Configuration: 4 GB Pi profile (20,000 IPs per source, `MemoryMax=512M`), fresh database, all 6 sources enabled.

| Metric | Value |
|---|---|
| Start to healthy | 1 s |
| Memory right after start | 35 MB |
| Memory during collection (6 min, sampled every 15 s) | 145 to 173 MB |
| Memory after API load test | 275 MB (limit 512 MB) |
| CPU, first 6 minutes incl. initial ingest of ~40,000 IPs | 2.1 s total |
| Ingest of a 20,000-IP feed (download + parse + GeoIP + write) | under 1 s (dev log) |
| API median latency: health / ip / events / flows / stats | 1.9 / 2.4 / 6.5 / 5.2 / 15.9 ms |
| API `/api/map` (5,000 points) | median 116 ms, max 647 ms (uncached), 68 KB gzipped |
| Database size with ~40,000 IPs | 8.3 MB |

Raspberry Pi CPUs are several times slower per core than this host; expect proportionally higher latencies
(for example a first map load of a few seconds on a Pi 4). **These are not Pi measurements.** WebSocket delivery
latency was verified functionally (events arrive) but not timed.

## Still to do before calling Raspberry Pi support verified

1. Run `sudo ./install.sh` on a Pi 4 (4 GB) and a Pi 5 with 64-bit Raspberry Pi OS. Record each step's output.
2. Run `sudo gti health`, leave it 24 h, record `systemctl show global-threat-intel -p MemoryPeak -p CPUUsageNSec`.
3. Repeat test 5 (update) and test 8 (real reboot) on the Pi.
4. Ubuntu Server 24.04 ARM64 on a Pi or ARM VM.
