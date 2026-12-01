# Operations

## Layout

| Path | Contents | Kept by standard uninstall |
|---|---|---|
| `/opt/global-threat-intel/releases/<v>/` | application + its virtualenv (last 2 kept) | no |
| `/opt/global-threat-intel/current` | symlink to the active release | no |
| `/etc/global-threat-intel/gti.env` | configuration (root:gti 0640) | **yes** |
| `/var/lib/global-threat-intel/` | `gti.db` (SQLite), `geoip/` | **yes** |
| `/var/backups/global-threat-intel/` | backups (root 0700, files 0600) | **yes** (also after complete uninstall) |
| `/var/log/global-threat-intel/` | install/update/restore logs | yes |
| `/usr/local/sbin/gti` | management command | no |

Services: `global-threat-intel.service` (dashboard + collectors), `global-threat-intel-backup.timer`
(daily, around 03:30), `global-threat-intel-geoip.timer` (monthly). All start at boot; the main service
restarts automatically after a crash (5 s delay, max 10 restarts per 5 minutes).

## Updating

```bash
tar -xzf global-threat-intel-<new>.tar.gz && cd global-threat-intel-<new>
sudo ./update.sh
```

or `sudo gti update /path/global-threat-intel-<new>.tar.gz` (the `.sha256` file must sit next to the archive).
With `GTI_UPDATE_URL` set to a release manifest (`{"version","url","sha256"}`), `sudo gti update --check` and
`sudo gti update --url <manifest>` work too.

The updater checks compatibility, makes and verifies a backup, installs the new release **next to** the old
one, stops the service, switches the `current` link, runs migrations, restarts and health-checks. On any
failure it switches back, restores the pre-update database, restarts the old version, and tells you.
Configuration, API keys, accounts, settings and all history are preserved. Downgrades are refused; use a
backup instead.

### Which version is installed

The version is shown next to the name in the dashboard's top bar, and in **Settings → Update**. On the server:
`sudo gti version` or the first line of `sudo gti health`.

### The Update card (Settings, since 1.5.0)

At the top of **Settings** the Update card shows:
- the installed version
- a status box: green when up to date, amber when an update is available, blue while checking or installing, red
  when an update failed
- **Check again**, and **Update now** with a link to the release notes
- the automatic-update mode, which saves as soon as you change it
- a drop zone for a manual update file
- the **Update log** of the last run

**Manual update file** (e.g. a server without internet: use the `-offline` package). Choose or drop
`global-threat-intel-<version>.tar.gz`, optionally together with its `.sha256`:
1. The file is uploaded to the server and handed to the root updater.
2. The updater copies it into a root-only directory, so it cannot be swapped after it is checked. It refuses
   symlinks and files over 200 MB.
3. It reads the version from **inside** the archive.
4. It checks the SHA-256:
   - If that version is published on GitHub, the file must match **GitHub's** checksum (an uploaded `.sha256` is
     then ignored).
   - If it is not on GitHub (or GitHub is unreachable), it must match the uploaded `.sha256`, and the log says the
     check was against your file only.
   - With neither, it is refused.
5. Only newer versions are installed, via the same backup and rollback updater.

### Automatic updates from GitHub (since 1.4.0)

**Settings → Update** controls a root updater service that checks this project's GitHub releases
(`GTI_UPDATE_REPO` in `gti.env`, default `r00tb0ss/GlobalThreatMap`):

| Mode | What happens |
|---|---|
| Off | No checks (the **Check now** button still works) |
| Check daily and notify me (default) | Once a day it checks the latest release; when a newer one exists the top bar shows **Update available** and Settings offers **Update now** |
| Check daily and install automatically | The daily check also installs a newer release |

An install, automatic or from **Update now**, works like this:
1. Only the release package `global-threat-intel-<v>.tar.gz` and its `.sha256` are downloaded, over HTTPS, and only
   from `https://github.com/<repo>/releases/download/`.
2. The package must match its SHA-256 checksum, or it is discarded.
3. Only a **newer** version is installed.
4. The normal updater above then runs: backup, side-by-side install, migrations, restart, health check, and
   **automatic rollback** on failure.

The dashboard follows progress and reloads when the new version is running.

From the command line: `sudo gti auto-update --check` checks only, and `sudo gti auto-update --install` installs the
latest release now. The result is shown in Settings and kept in `/var/lib/global-threat-intel-updater/status.json`;
logs are in `/var/log/global-threat-intel/auto-update-*.log`. Units: `global-threat-intel-autoupdate.timer` (daily,
around 04:15 to 05:15) and `global-threat-intel-autoupdate.path` (reacts to the dashboard buttons).

**Security note.** The SHA-256 check proves the package arrived intact and is the one published in the release. It
does not protect against someone who takes over the GitHub account and publishes a malicious release with a matching
checksum. That is why automatic *installation* is off by default. Release signing can be added later for that case.

## Backup and restore

```bash
sudo gti backup                         # writes and verifies /var/backups/global-threat-intel/gti-manual-*.tar.gz
sudo gti restore <file>                 # current data is backed up first; --with-config also restores gti.env
```

Backups use SQLite's online backup API (consistent while running) and contain a manifest with SHA-256
checksums. Restore verifies the archive, checksums, SQLite integrity and schema compatibility **before**
touching anything.

## Uninstalling

```bash
sudo gti uninstall              # removes app + services; keeps data, config, backups
sudo gti uninstall --complete   # also deletes data, config, logs, the gti user (type DELETE; final backup first)
```

Add `--remove-packages` to remove `python3-venv` if the installer added it. Nothing else is removed.

## More or less RAM (`gti resize`)

The installer sizes the service for the RAM the machine has at install time: a memory limit (`MemoryMax`, with
`MemoryHigh` at 85%) and how many IPs each source keeps and how many live events one fetch may add. Updates keep these
values, so after you add RAM (for example to a Proxmox VM) or remove it, run:

```bash
sudo gti resize --check   # show what would change, change nothing
sudo gti resize           # apply (asks first; --yes to skip the question)
```

| RAM | Profile | MemoryMax | IPs per source | Events per fetch |
|---|---|---|---|---|
| under 1.8 GB | tiny | 300M | 5,000 | 100 |
| 1.8 to 3.4 GB | 2gb | 400M | 10,000 | 100 |
| 3.5 to 6.8 GB | 4gb | 512M | 20,000 | 200 |
| 6.9 to 13.6 GB | 8gb | 1G | 50,000 | 300 |
| 13.7 GB and more | 16gb | 1536M | 100,000 | 500 |

It backs up `gti.env` and `/etc/systemd/system/global-threat-intel.service.d/10-resources.conf` (as `*.bak-<time>`),
writes the new values, restarts the dashboard and waits until it is healthy. If it is not, the previous files are put
back. Larger lists fill in at each source's next download; on the Sources page, **Refresh** does it at once. A list cut
short shows "list truncated to configured cap" there. Values you set by hand are shown and replaced only after you
confirm.

## Configuration (`/etc/global-threat-intel/gti.env`)

| Key | Default | Meaning |
|---|---|---|
| `GTI_HOST` / `GTI_PORT` | 0.0.0.0 / 8080 | listen address/port |
| `GTI_MAX_INDICATORS_PER_SOURCE` | by RAM profile | cap per feed |
| `GTI_MAX_EVENTS_PER_RUN` | by profile | live "new listing" events per fetch |
| `GTI_RETENTION_DAYS` | 30 | default retention (also editable in Settings) |
| `GTI_FLOW_RETENTION_DAYS` | 3 | GreyNoise arcs retention (high volume) |
| `GTI_COOKIE_SECURE` | 0 | 1 behind HTTPS (set automatically by `gti https enable`) |
| `GTI_HTTPS` / `GTI_HTTPS_PORT` | 0 / 443 | built-in HTTPS on/off and port; manage with `sudo gti https ...` |
| `GTI_HTTPS_NAMES` | empty | extra DNS names for the certificate (comma separated); then `sudo gti https refresh` |
| `GTI_COLLECTORS` | 1 | 0 stops all collection |
| `GTI_BACKUP_KEEP` | 7 | automatic backups kept |
| `GTI_UPDATE_URL` | empty | release manifest URL for `gti update --check` |

Restart after editing: `sudo systemctl restart global-threat-intel`. Memory limits are in
`/etc/systemd/system/global-threat-intel.service.d/10-resources.conf` (kept across updates).
