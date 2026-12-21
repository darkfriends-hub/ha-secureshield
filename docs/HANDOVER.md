# SecureShield: status and next steps

Status: early, latest release see `version` in `secureshield/config.yaml`. See `secureshield/CHANGELOG.md` for the history and `README.md` for usage and limits.
The panel (`scanner/ui.html`) has three views: overview, app details (`#app/<slug>@<version>`) and settings. All share one
look: colours as tokens in `:root`, green, amber and red only for what the rules do (pass, warn, block), grey for unknown.
It replaces the first design target, `docs/design-mockup.png`. Done: result counts that filter the list, sorting, cards
and table, score, app icons, scan and details, settings page (`scanner/options.py`; a new option needs an entry there, in `config.yaml`, in `translations/` and in `ui.html`). Not done: integrations and dashboard cards (needs code
analysis), disable/deactivate actions.

## Findings
- Scans always cover exactly one app. Never scan whole repositories.
- Grype inside a Home Assistant VM with 3 GB RAM overloaded the host three times, even with nice, GOMAXPROCS=1 and
  GOMEMLIMIT. Since 0.2.0 scans run centrally in GitHub Actions and the app only reads the signed catalog;
  since 0.5.0 the app image contains no scanner. `local_scan` and its settings only appear in an image that has one.
- Building the image on that VM overloaded it too. Never build there.
- Supervisor does not report an app's image name. The app reads it from the app's own config in its repository.
- Supervisor store: adding this repository as a custom app repository failed on reload with
  "Ref 'main' did not resolve to an object", very likely because the repository used SHA-256 Git objects, which
  GitPython cannot resolve. Since 2026-12-21 the repository uses SHA-1 (the old one is kept as
  `ha-secureshield-sha256`). Adding it to the store has not been tested since. It is installed as a local app.

- "Check an app before you install it" suggests names from the Supervisor store (`GET /store`, every repository the user
  added) plus the catalog, loaded once the field gets focus. Only official apps can have a result; for others the panel
  says that nothing is known. The store does not report all permissions, so those are read from the app's config on GitHub.

## App image and releases
- Rule: changes collect on `main`, a new version only comes with a release that Michael has approved. New features raise
  the middle number, fixes the last one. 1.0.0 waits until SecureShield runs stable on his Home Assistant and the rating
  has proven itself.
- A pull request never changes `version` in `config.yaml`. It describes what users will notice at the top of
  `CHANGELOG.md` under `## Unreleased` (add the heading if it is missing).
- Release: start the workflow `.github/workflows/image.yml` on `main` with the new version ("Run workflow"). It builds and
  tries amd64 and arm64, publishes `ghcr.io/darkfriends-hub/ha-secureshield:<version>`, checks that it can be downloaded
  without signing in, and only then commits version and changelog to `main` and sets the tag `v<version>`. So Home
  Assistant never offers a version without an image. A published version is never replaced.
- Do not merge while a release runs. If `main` moves, the release stops before the version is offered and the number is used up.
- A new installation combines `config.yaml` from `main` with the image of the last release. Until the next release, changes
  there (options, permissions) must also work with that older image.
- Because `config.yaml` has `image`, the Supervisor downloads that tag, also for a local app in `/addons`. For a build on a
  development machine, remove the `image` line.

## Scan catalog
- `.github/workflows/catalog.yml` runs daily: `tools/build_catalog.py` makes one Syft SBOM per image digest (cached) and
  matches it with Grype. The job that reads foreign images has no write access; a second job signs and publishes.
- Published as asset `secureshield-catalog.json` of the release `catalog`: catalog and signature in one file.
- Signed keyless with cosign, so there is no key to keep or lose. The app accepts only signatures of this workflow file on
  `main` of this repository. Renaming the repository, the file or the branch locks out installed versions.
  Every signature also leaves a permanent public entry in the Sigstore transparency log.
- Contents: official Home Assistant apps only, up to three versions each, amd64 and aarch64. The installed apps of a user
  are never sent anywhere: every device downloads the whole file and compares locally.
- GitHub switches off scheduled workflows in public repositories after 60 days without repository activity. The app marks
  a catalog older than 7 days as outdated and then approves nothing automatically.
- The Supervisor does not report the digest of an installed image, so installed apps are matched by version. If a tag
  was replaced after its release, the result says so. Before an update is installed, the digest is compared.

## Rating (`scanner/score.py`)
- One entry per CVE. The verdict and `counted` use the app's own findings; `base` holds what was left out.
- The base image is recognized by the build history of the image: Home Assistant's base ends with `LABEL io.hass.type=base`.
  Without that label (e.g. Matter Server 9.3.0) everything counts for the app. For packages of the distribution this
  needs Syft's `deep-squashed` scope, which only the catalog uses; scans on the device recognize files only.
- Known attacks: CISA KEV. Chance of attacks: EPSS. Both come with Grype's database; Trivy results have neither.
- Calibrated on 2026-12-21 with 20 official apps (amd64, default rules): 7 blocked, 9 warnings, 4 passed, risk 2.3 to 9.9.

## Open
1. Extend the catalog to community repositories (more `--repo` entries; their slug prefix is a hash of the URL).
2. Digest check at install time for results of local scans, registry credentials.
3. HACS integrations and cards (Barkley is an existing tool for that).
4. Move off the deprecated Supervisor TCP API.
5. Sign the app image.
