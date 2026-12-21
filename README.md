# HA SecureShield

Pre-install vulnerability scanner and update gate for Home Assistant apps (add-ons).
Scans app images with **Grype**, **Trivy** or **both** (results are merged and deduplicated) and checks the
permissions an app requests. Updates are only installed once SecureShield has approved that exact version.

> Status: 0.1.x, early. The core logic is unit-tested with mocked scanners. The container build and the
> Supervisor integration have **not** yet been tested on a real Home Assistant. See "Known gaps".

## Install

Settings > Apps > App store > Repositories, add `https://github.com/darkfriends-hub/ha-secureshield`,
then install **SecureShield** and open it from the sidebar.

## What it does

- **Check before installing:** paste the URL of an app repository (GitHub). SecureShield reads each app's
  `config.yaml`, resolves the image (`{arch}` and version), scans it without running it and lists risky permissions
  (`docker_api`, `full_access`, `privileged`, `host_network`, AppArmor off and more).
- **Gate for updates:** pending app updates are scanned automatically. Each version gets a verdict
  (`approved`, `warn`, `blocked`). Install only through SecureShield (button, or automatically after approval with
  `auto_install`). Turn off auto-update on your apps. `warn` and `blocked` create a notification in Home Assistant.
- **Both scanners or one:** `scanner: grype | trivy | both`. With both, a finding counts once and takes the higher severity.

## Options

Open **Scan settings** in the SecureShield panel. Changes there apply right away. The same options are in the
app's Configuration tab in Home Assistant; changes made there need a restart of the app.

| Option | Default | Meaning |
|---|---|---|
| `scanner` | `grype` | `grype`, `trivy` or `both` |
| `arch` | `auto` | architecture to scan: host, `amd64`, `aarch64` or `all` |
| `fixable_only` | `true` | only vulnerabilities with an available fix count towards the verdict |
| `block_severity` | `critical` | CVE severity that blocks a version (`none` disables) |
| `warn_severity` | `high` | CVE or permission severity that produces a warning |
| `blocked_permissions` | `[]` | permission keys that always block, e.g. `docker_api`, `full_access` |
| `auto_scan` / `scan_interval_minutes` | `true` / `60` | scan pending updates in the background |
| `auto_install` | `false` | install approved updates without asking |
| `notify` | `true` | persistent notification on `warn` and `blocked` |
| `low_resource` | `true` | scan on one core with low priority and limited memory |
| `github_token` | empty | optional, raises the GitHub rate limit for repository scans |

## CLI (outside Home Assistant)

```
cd secureshield
python3 -m scanner scan https://github.com/owner/addon-repo --app myapp --scanner both --block high
```

Needs `grype` and/or `trivy` on the PATH. Exit code 0 approved, 1 warning, 2 blocked.

## Limits you should know

- There is no pre-install hook in Home Assistant. This is a process gate, not an access control: clicking
  "Update" in the Home Assistant UI bypasses it.
- A vulnerability scan finds known CVEs in packages, not malicious code. A clean result is not proof of safety.
- The Supervisor pulls the tag again at install time. If a tag is changed between scan and install, unscanned code
  runs. The scanned digest is recorded in each result; automatic digest verification at install time is not built yet.
- The app uses Supervisor role `manager` so it can update other apps. That is a sensitive permission.

## Known gaps

- HACS integrations are not scanned yet. Use [Barkley](https://github.com/SeriesOfTubez/ha-barkley) for those.
- Images from registries that need credentials are not supported.
- `armv7`/`armhf`/`i386` are accepted by the resolver but untested.
- Not tested: container build, Supervisor API field names for `info` (`image`, `version_latest`, `apparmor`),
  saving the settings via `POST /addons/self/options`, installing via `POST /addons/<slug>/update`.

## Development

```
python3 -m unittest discover -s tests -v
```
