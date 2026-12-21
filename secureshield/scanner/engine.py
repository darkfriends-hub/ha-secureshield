"""Scan one app definition and produce a verdict."""
import time

from . import backends, catalog, images, risk, score as scoring
from .models import at_least, rank

DEFAULTS = {"scanner": "grype", "arch": "auto", "fixable_only": True, "warn_severity": "high",
            "block_severity": "critical", "blocked_permissions": []}
TOP_N = 200


def scanners_for(choice):
    return ["grype", "trivy"] if choice == "both" else [choice]


def counts(findings):
    c = {}
    for f in findings:
        c[f["severity"]] = c.get(f["severity"], 0) + 1
    return c


def scan_app(app, opts, runners=None):
    opts = dict(DEFAULTS, **(opts or {}))
    runners = runners or backends.RUNNERS
    imgs, notes = images.resolve(app["config"], app.get("build"), opts["arch"])
    results, errors = [], []
    for img in imgs:
        per, digest, used = {}, None, []
        for name in scanners_for(opts["scanner"]):
            try:
                found, d = runners[name](img["ref"], img["platform"])
                per[name] = found
                used.append(name)
                digest = digest or d
            except backends.BackendError as e:
                errors.append("%s on %s: %s" % (name, img["ref"], e))
        merged = backends.merge(per)
        results.append({"image": img["ref"], "arch": img["arch"], "kind": img["kind"], "digest": digest,
                        "scanners": used, "findings": merged})
    return evaluate(app, opts, results, errors, notes)


def from_catalog(app, opts, record, arch, stale_days=0):
    """Verdict for one app from its catalog record: central CVE findings, permissions of the app as installed here."""
    notes = ["Scanned centrally, result from the signed SecureShield catalog"]
    if record.get("replaced"):
        notes.append("The image of this version was replaced after its release. An installed copy may be the older one.")
    warnings = ["The catalog is %d days old" % stale_days] if stale_days else []
    img = {"image": record["image"], "arch": arch, "kind": "image", "digest": record["digest"],
           "scanners": ["grype"], "findings": catalog.unpack(record["findings"])}
    return evaluate(app, opts, [img], [], notes, record["scanned_at"], "catalog", warnings)


def listed(result, opts):
    """One image as the panel shows it: every vulnerability once, the ones that count first."""
    rows = sorted(scoring.unique(result["findings"]),
                  key=lambda f: not (scoring.counts_for_app(f) and (f["fixed"] or not opts["fixable_only"])))
    return dict(result, counts=counts(rows), findings=rows[:TOP_N], truncated=max(0, len(rows) - TOP_N))


def evaluate(app, opts, results, errors, notes, scanned_at=None, origin="local", warnings=()):
    """Turn findings and permissions into score and verdict. `results` hold the complete findings per image."""
    opts = dict(DEFAULTS, **(opts or {}))
    cfg = app["config"]
    perms = risk.assess(cfg)
    reasons = []
    found = [f for f in scoring.unique(f for r in results for f in r["findings"])
             if not opts["fixable_only"] or f["fixed"]]
    relevant = [f for f in found if scoring.counts_for_app(f)]
    base = [f for f in found if not scoring.counts_for_app(f)]
    results = [listed(r, opts) for r in results]
    scan_ok = bool(results) and all(r["scanners"] for r in results)
    worst_cve = max((f["severity"] for f in relevant), key=rank, default="none")
    blocked_keys = set(opts["blocked_permissions"])
    for p in perms:
        if p["key"] in blocked_keys:
            reasons.append("Blocked permission: " + p["title"])
    known = [f["id"] for f in relevant if f.get("exploited")]
    cve_reason = ("vulnerability with known attacks found: " + ", ".join(known[:3])) if known else (
        "%s vulnerability found%s" % (worst_cve, " (fixable)" if opts["fixable_only"] else ""))
    if at_least(worst_cve, opts["block_severity"]):
        reasons.append(cve_reason)
    verdict = "blocked" if reasons else None
    if verdict is None:
        warn = list(warnings)
        if at_least(worst_cve, opts["warn_severity"]):
            warn.append(cve_reason)
        worst_perm = max((p["severity"] for p in perms), key=rank, default="none")
        if at_least(worst_perm, opts["warn_severity"]):
            warn.append("Risky permissions requested")
        if not scan_ok:
            warn.append("Scan incomplete, see errors")
        reasons = warn
        verdict = "warn" if warn else "approved"
    if not results:
        verdict = "unscanned"
        reasons = ["Nothing to scan: " + (notes[0] if notes else "no image")]
    score, summary = scoring.compute(relevant, perms, scan_ok, base)  # no score for a failed scan
    return {"score": score, "summary": summary, "chips": scoring.chips(relevant, perms),
            "counted": counts(relevant),  # the vulnerabilities the verdict is based on
            "base": counts(base),  # in the shared base image, not counted
            "exposure": risk.exposure(cfg), "name": app["name"], "slug": app["slug"], "version": app["version"], "origin": app.get("origin"),
            "scanned_at": scanned_at or int(time.time()), "source": origin, "verdict": verdict, "reasons": reasons, "permissions": perms,
            "images": results, "errors": errors, "notes": notes,
            "options": {k: opts[k] for k in DEFAULTS}}
