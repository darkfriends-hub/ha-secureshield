# Changelog

## 0.1.8
- New app overview in the panel: one tile per app with a risk score from 0 (clean) to 100 (very risky), coloured from green to red, plus a short summary of the worst findings and risky permissions.
- Longer retry when name resolution fails right after the app starts.

## 0.1.7
- Fix: the image name of an installed app is now read from the app's own config in its repository, because the Supervisor does not report it. Before this, installed apps showed "nothing to scan".

## 0.1.6
- Default scanner is now Grype (Trivy or both stay selectable).

## 0.1.5
- SecureShield now scans exactly one app at a time: an installed app, a pending update, or one app from a repository link. A repository with several apps shows a list to choose from instead of scanning everything.
- CLI: `--app` selects the app.

## 0.1.4
- New option `low_resource` (default on): scans run with low priority and limited CPU and memory so small systems stay responsive.
- Retry for temporary DNS errors when loading repository data.

## 0.1.3
- Only one image scan runs at a time by default.

## 0.1.2
- Parallel scans limited to 2. Clearer reason when an app has no image to scan.

## 0.1.1
- Start-up logging and unbuffered output, so the log shows when the panel is ready.

## 0.1.0
- First release: Grype and Trivy backends, merged results, permission risk rules, verdicts (approved, warn, blocked), update gate, Ingress panel and command line scanner.
