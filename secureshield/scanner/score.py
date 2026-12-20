"""Risk score 0-100 (0 = clean, 100 = very risky) and a short human summary for one scan result."""
import math

CVE_WEIGHT = {"critical": 10.0, "high": 4.0, "medium": 1.0, "low": 0.2}
PERM_WEIGHT = {"critical": 20.0, "high": 10.0, "medium": 4.0, "low": 1.0}
SCALE = 50.0
ORDER = ["critical", "high", "medium", "low"]


def compute(relevant, perms, scanned):
    """relevant: findings that count (fixable only if configured). Returns (score or None, summary list)."""
    if not scanned:
        return None, []
    raw = sum(CVE_WEIGHT.get(f["severity"], 0) for f in relevant)
    raw += sum(PERM_WEIGHT.get(p["severity"], 0) for p in perms)
    score = int(round(100 * (1 - math.exp(-raw / SCALE))))
    return score, summary(relevant, perms)


def summary(relevant, perms):
    out = []
    c = {}
    for f in relevant:
        c[f["severity"]] = c.get(f["severity"], 0) + 1
    parts = ["%d %s" % (c[s], s) for s in ORDER if c.get(s)]
    out.append("Vulnerabilities: " + (", ".join(parts) if parts else "none that count"))
    worst = sorted((f for f in relevant if f["severity"] in ("critical", "high")),
                   key=lambda f: (ORDER.index(f["severity"]), 0 if f.get("fixed") else 1))[:2]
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
