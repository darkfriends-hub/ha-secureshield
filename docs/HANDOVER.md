# SecureShield: status and next steps

Status: 0.1.10. See `secureshield/CHANGELOG.md` for the history and `README.md` for usage and limits.
Design target for the panel: `docs/design-mockup.png`. Done: summary numbers, filter tabs, sorting, cards and table,
score, exposure badge, finding chips, app icons, scan and details,
settings page (`scanner/options.py`; a new option needs an entry there, in `config.yaml`, in `translations/` and in `ui.html`). Not done: integrations and dashboard cards (needs code
analysis), disable/deactivate actions, a type filter.

## Findings
- Scans always cover exactly one app. Never scan whole repositories.
- Grype inside a Home Assistant VM with 3 GB RAM overloaded the host three times, even with nice, GOMAXPROCS=1 and
  GOMEMLIMIT. Recommendation: run scans externally (CLI on a Mac or NAS) and let the panel import and show results.
- Supervisor does not report an app's image name. The app reads it from the app's own config in its repository.
- Supervisor store: adding this repository as a custom app repository failed on reload with
  "Ref 'main' did not resolve to an object" (very likely because this repository uses SHA-256 Git objects,
  which GitPython cannot resolve; only a new SHA-1 repository would fix that). It is installed as a local app instead.

## Open
1. External scan mode: CLI produces JSON, panel imports it (or a small API the CLI posts to).
2. Digest check at install time, registry credentials.
3. HACS integrations and cards (Barkley is an existing tool for that).
4. Move off the deprecated Supervisor TCP API.
5. Pin Grype and Trivy versions, sign the image.
