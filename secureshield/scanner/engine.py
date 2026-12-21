"""Scan one app definition and produce a verdict."""
import time

from . import backends, images, risk, score as scoring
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
    cfg = app["config"]
    imgs, notes = images.resolve(cfg, app.get("build"), opts["arch"])
    perms = risk.assess(cfg)
    reasons, results, errors = [], [], []
    relevant = []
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
        relevant += [f for f in merged if not opts["fixable_only"] or f["fixed"]]
        results.append({"image": img["ref"], "arch": img["arch"], "kind": img["kind"], "digest": digest,
                        "scanners": used, "counts": counts(merged), "findings": merged[:TOP_N],
                        "truncated": max(0, len(merged) - TOP_N)})
    scan_ok = bool(results) and all(r["scanners"] for r in results)
    worst_cve = max((f["severity"] for f in relevant), key=rank, default="none")
    blocked_keys = set(opts["blocked_permissions"])
    for p in perms:
        if p["key"] in blocked_keys:
            reasons.append("Blocked permission: " + p["title"])
    if at_least(worst_cve, opts["block_severity"]):
        reasons.append("%s vulnerability found%s" % (worst_cve, " (fixable)" if opts["fixable_only"] else ""))
    verdict = "blocked" if reasons else None
    if verdict is None:
        warn = []
        if at_least(worst_cve, opts["warn_severity"]):
            warn.append("%s vulnerability found" % worst_cve)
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
    score, summary = scoring.compute(relevant, perms, scan_ok)  # no score for a failed scan
    return {"score": score, "summary": summary, "chips": scoring.chips(relevant, perms),
            "exposure": risk.exposure(cfg), "name": app["name"], "slug": app["slug"], "version": app["version"], "origin": app.get("origin"),
            "scanned_at": int(time.time()), "verdict": verdict, "reasons": reasons, "permissions": perms,
            "images": results, "errors": errors, "notes": notes,
            "options": {k: opts[k] for k in DEFAULTS}}
