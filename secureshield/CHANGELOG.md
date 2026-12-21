# Changelog

## 0.7.0
- "Check an app before you install it" now also takes the name of an app. Suggestions appear while you type, from the app store of your Home Assistant and the catalog. GitHub addresses still work.
- Each suggestion shows whether the app is in the catalog. If there is no result for an app, the panel says so and why, instead of showing a short error message. That covers apps outside the catalog, versions the catalog does not know yet and a catalog that is off.
- A wrong GitHub address and too many requests to GitHub now give a readable message.

## 0.6.0
- New rating. Before, every official app came out as blocked with a risk of 10 of 10, so the result said nothing. Now the results differ between apps.
- Each vulnerability counts once per app, no matter how many packages contain it.
- Vulnerabilities in the shared Home Assistant base image are listed separately. They do not count towards the result, unless attacks are known or their chance within 30 days is at least 10 % (EPSS). The card always says how many were left out.
- A vulnerability with known attacks (CISA list of known exploited vulnerabilities) counts as critical and comes first. The chance of attacks also raises the risk value.
- This needs a catalog built from this version on. Until then, results keep showing without base image and attack data.

## 0.5.0
- Home Assistant now downloads a finished image from GitHub instead of building it on your device. This makes installing and updating much lighter on small systems.
- Changed: Grype and Trivy are no longer part of the app, so it cannot scan on your device. The panel hides those settings, and a stored `local_scan: true` has no effect. Results come from the signed central catalog; apps outside it are shown as "Not checked".

## 0.4.0
- The whole panel now looks and reads like the settings page. The numbers on top are the results of your apps, and a click on one shows only those apps.
- Each card shows how many vulnerabilities of each severity count under your rules, coloured by what the rules do: pass, warn or block. The reason is written below.
- Details open on their own page, with the vulnerabilities that count first, links to the public advisories and the permissions of the app. The browser's back button returns to the same place in the list.
- Results have the same names everywhere: Blocked, Warning, Passed, Check failed and Not checked. "Critical threat" and "Verified secure" are gone, because a passed check does not prove that an app is secure.
- Fix: the card of an installed app shows only the result of the installed version. Before, it could show the result of its pending update.
- Questions such as "Install anyway?" and messages appear inside the panel instead of as browser pop-ups. The app type menu, which had no function, is gone.

## 0.3.1
- Every line SecureShield writes to the app log now starts with date and time, in Home Assistant's time zone.
- The log no longer fills up with successful page requests of the open panel. Failed requests, actions, scans and errors are still logged.
- Long or multi-line messages, such as an error page from a proxy, are written as one line and cut after 500 characters.
- Less load: the panel's app list is read from the Supervisor at most twice a minute instead of every 5 seconds, and a panel in a background tab stops asking. An update made outside the panel can take up to 30 seconds to show.
- New: if the Supervisor does not return the app list, the reason is in the log.

## 0.3.0
- New settings page in the panel ("Scan settings"): all options with plain explanations, the effect of the warn and block levels at a glance, and a list of permissions to block. Changes apply right away, without restarting the app.
- Saving never starts a scan. When you turn background checks on, the first one runs after one full interval. Turning them off also stops a running check before its next app.
- Automatic installation skips an update that was approved with other rules than the current ones, until it is judged again. Catalog results are judged again right after saving, without a scan.
- The Configuration tab in Home Assistant shows readable names and descriptions, in English and German.

## 0.2.0
- New: scan results now come from a central, signed catalog. GitHub Actions scans the official Home Assistant apps daily; SecureShield downloads the whole catalog, checks its signature and compares it locally with your apps. Your app list is not sent anywhere, and your system does no scanning.
- Changed: scanning on this device is off by default, because it can overload systems with little memory. Turn it on with the new option `local_scan`. Apps that are not in the catalog are shown as "Not checked".
- Before an update approved by the catalog is installed, SecureShield checks that the image is still the one that was scanned.
- A catalog older than 7 days is marked as outdated and no longer approves updates.

## 0.1.9
- Fix: "View details" no longer closes by itself. The panel rebuilt all cards every 5 seconds; now it only redraws when something changed, and open details stay open.
- The panel shows each app's own icon (cards, table and pending updates), with the scan status as a small badge on the card. Apps without an icon keep the coloured status symbol.
- Fix: a failed scan is now shown in grey as "Scan failed", with the error and without a score. Before, it got a green score that looked like a clean result. This also corrects results that are already stored.
- Table view: a scan starts only with its own button, no longer by clicking anywhere on a row.

## 0.1.8
- New panel: summary numbers on top, filter tabs, sorting, cards or table view. Each app shows a risk score (0 to 10, green to red), an exposure badge (host network or published ports, Ingress only, none), a short summary and chips for the worst findings and risky permissions.
- "Scan all apps" scans every installed app one after another, after a confirmation.
- Not included yet: scanning integrations and dashboard cards, and disabling an app from the panel.
- The scanner's progress is written to the app log while it runs, and a timeout shows its last output.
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
