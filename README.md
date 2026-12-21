# HA SecureShield

Pre-install vulnerability scanner and update gate for Home Assistant apps (add-ons).
Results come from a **signed central catalog** that is rebuilt daily, so your Home Assistant does no scanning.
To check an app outside the catalog, run the command line version with **Grype**, **Trivy** or **both** on another computer. It also checks the permissions an app requests. Updates are only installed once SecureShield has approved that exact version.

> Status: early. The core logic is unit-tested with mocked scanners. The published image and the current
> Supervisor integration have **not** yet been tested on a real Home Assistant. See "Known gaps".

## Install

Settings > Apps > App store > Repositories, add `https://github.com/darkfriends-hub/ha-secureshield`,
then install **SecureShield** and open it from the sidebar. Home Assistant downloads a finished image for amd64 or
aarch64 from `ghcr.io/darkfriends-hub/ha-secureshield`; nothing is built on your device.

## Scan catalog

GitHub Actions scans the images of the [official Home Assistant apps](https://github.com/home-assistant/addons) every
day with Syft and Grype and publishes one signed file. SecureShield downloads that whole file, verifies that it was
signed by this repository's workflow, and compares it with your apps locally. Nobody learns which apps you use.
Other apps are shown as "Not checked". The published image contains no scanner, so it cannot scan them on the device.

## Rating

Every vulnerability counts once per app. Vulnerabilities in the Home Assistant base image, which many apps share, are shown
separately and only count when attacks are known (CISA KEV) or their chance within 30 days is at least 10 % (EPSS).
Known attacks always count as critical. "Passed" therefore does not mean that an image has no known vulnerabilities:
the card says how many in the base image were left out.

## What it does

- **Check before installing:** type the name of an app and pick it from the suggestions (all apps in the store of your
  Home Assistant), or paste the URL of an app repository (GitHub). SecureShield reads the app's
  `config.yaml` and looks up exactly that version in the catalog. It also lists risky permissions
  (`docker_api`, `full_access`, `privileged`, `host_network`, AppArmor off and more).
- **Gate for updates:** pending app updates are compared with the catalog automatically. Each version gets a verdict
  (`approved`, `warn`, `blocked`). Install only through SecureShield (button, or automatically after approval with
  `auto_install`). Turn off auto-update on your apps. `warn` and `blocked` create a notification in Home Assistant.
- **Both scanners or one (command line):** `--scanner grype | trivy | both`. With both, a finding counts once and takes the higher severity.

## Options

Open **Scan settings** in the SecureShield panel. Changes there apply right away. The same options are in the
app's Configuration tab in Home Assistant; changes made there need a restart of the app.

| Option | Default | Meaning |
|---|---|---|
| `catalog` | `true` | use the signed central catalog |
| `fixable_only` | `true` | only vulnerabilities with an available fix count towards the verdict |
| `block_severity` | `critical` | CVE severity that blocks a version (`none` disables) |
| `warn_severity` | `high` | CVE or permission severity that produces a warning |
| `blocked_permissions` | `[]` | permission keys that always block, e.g. `docker_api`, `full_access` |
| `auto_scan` / `scan_interval_minutes` | `true` / `60` | check pending updates in the background |
| `auto_install` | `false` | install approved updates without asking |
| `notify` | `true` | persistent notification on `warn` and `blocked` |
| `github_token` | empty | optional, raises the GitHub rate limit for repository scans |

`local_scan`, `scanner`, `arch` and `low_resource` only work in a self-built image that contains Grype or Trivy. The
published image ignores them. Scanning on the device needs several GB of free memory and can make a small system hang.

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
  runs. For catalog results SecureShield compares the digest right before it starts an update. A short window remains,
  and results of local scans are not compared yet.
- The Supervisor does not tell which image digest is installed. Installed apps are matched by version only.
- You trust the catalog's publisher: the signature proves where it was built, not that its findings are complete.
- The app uses Supervisor role `manager` so it can update other apps. That is a sensitive permission.

## Known gaps

- HACS integrations are not scanned yet. Use [Barkley](https://github.com/SeriesOfTubez/ha-barkley) for those.
- Images from registries that need credentials are not supported.
- `armv7`/`armhf`/`i386` are accepted by the resolver but untested.
- Not tested: Supervisor API field names for `info` (`image`, `version_latest`, `apparmor`),
  saving the settings via `POST /addons/self/options`, installing via `POST /addons/<slug>/update`.

## Development

```
python3 -m unittest discover -s tests -v
```
