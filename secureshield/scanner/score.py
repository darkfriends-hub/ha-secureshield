"""Which findings count, the risk score 0-100 (0 = clean, 100 = very risky) and a short human summary."""
import math

from .models import rank

CVE_WEIGHT = {"critical": 10.0, "high": 4.0, "medium": 1.0, "low": 0.2}
PERM_WEIGHT = {"critical": 20.0, "high": 10.0, "medium": 4.0, "low": 1.0}
CVE_SCALE = 120.0
PERM_SCALE = 50.0
EXPLOITED = 5.0      # weight factor: attacks are known (CISA list of known exploited vulnerabilities)
RAISED = 2.0         # weight factor: the chance of attacks is raised
RAISED_FROM = 0.1    # EPSS: estimated chance of an attack within 30 days
BASE_SHARE = 0.1     # findings of the shared base image that do not count still say a little about how old the image is
ORDER = ["critical", "high", "medium", "low"]


def active(f):
    """Attacks are known, or their chance is raised."""
    return bool(f.get("exploited")) or (f.get("epss") or 0) >= RAISED_FROM


def unique(findings):
    """One entry per vulnerability, however many packages have it. Known attacks make it critical. Worst first."""
    out = {}
    for f in findings:
        cur = out.get(f["id"])
        if cur is None:
            out[f["id"]] = dict(f, also=[])
            continue
        other, name = f, "%s %s" % (f["pkg"], f["version"])
        if f["fixed"] and not cur["fixed"]:  # show the package that can be fixed
            name = "%s %s" % (cur["pkg"], cur["version"])
            cur.update({k: other[k] for k in ("pkg", "version", "fixed")})
        if name != "%s %s" % (cur["pkg"], cur["version"]) and name not in cur["also"]:
            cur["also"].append(name)
        cur["severity"] = max(cur["severity"], f["severity"], key=rank)
        cur["epss"] = max(cur.get("epss") or 0, f.get("epss") or 0)
        cur["exploited"] = bool(cur.get("exploited") or f.get("exploited"))
        cur["base"] = bool(cur.get("base") and f.get("base"))
        cur["sources"] = sorted(set(cur.get("sources", [])) | set(f.get("sources", [])))
    for f in out.values():
        f["active"] = active(f)
        if f.get("exploited"):
            f["severity"] = "critical"
    return sorted(out.values(), key=_urgency)


def _urgency(f):
    return (not f.get("exploited"), -rank(f["severity"]), not f["active"], -(f.get("epss") or 0), f["id"])


def counts_for_app(f):
    """The Home Assistant base image is the same for many apps, so its findings only count when attacks are
    known or their chance is raised. Otherwise they would hide the differences between apps."""
    return not f.get("base") or f["active"]


def compute(relevant, perms, scanned, base=()):
    """relevant: unique findings that count. base: findings of the base image that do not.
    Returns (score or None, summary list)."""
    if not scanned:
        return None, []

    def weight(f):
        factor = EXPLOITED if f.get("exploited") else RAISED if active(f) else 1.0
        return CVE_WEIGHT.get(f["severity"], 0) * factor
    cves = sum(map(weight, relevant)) + BASE_SHARE * sum(map(weight, base))
    rights = sum(PERM_WEIGHT.get(p["severity"], 0) for p in perms)
    score = int(round(100 * (1 - math.exp(-cves / CVE_SCALE - rights / PERM_SCALE))))
    return score, summary(relevant, perms)


def summary(relevant, perms):
    out = []
    c = {}
    for f in relevant:
        c[f["severity"]] = c.get(f["severity"], 0) + 1
    parts = ["%d %s" % (c[s], s) for s in ORDER if c.get(s)]
    out.append("Vulnerabilities: " + (", ".join(parts) if parts else "none that count"))
    worst = sorted((f for f in relevant if f["severity"] in ("critical", "high")),
                   key=lambda f: (not f.get("exploited"), ORDER.index(f["severity"]), 0 if f.get("fixed") else 1))[:2]
    for f in worst:
        out.append("%s %s in %s %s%s" % (f["severity"], f["id"], f["pkg"], f["version"],
                                         (", fix " + f["fixed"]) if f.get("fixed") else ", no fix"))
    risky = [p for p in perms if p["severity"] in ("critical", "high", "medium")]
    if risky:
        out.append("Permissions: " + "; ".join(p["title"] for p in risky[:2]))
    return out


def chips(relevant, perms, limit=4):
    """Short labels for the card: worst findings first, then risky permissions."""
    out, seen = [], set()
    for f in sorted(relevant, key=lambda f: ORDER.index(f["severity"]) if f["severity"] in ORDER else 9):
        if f["severity"] not in ("critical", "high"):
            break
        label = "%s · %s" % (f["id"], f["pkg"])
        if label not in seen:
            seen.add(label)
            out.append({"text": label, "severity": f["severity"]})
        if len(out) >= 3:
            break
    for p in perms:
        if p["severity"] in ("critical", "high", "medium") and len(out) < limit:
            out.append({"text": p["title"], "severity": p["severity"]})
    return out[:limit]
