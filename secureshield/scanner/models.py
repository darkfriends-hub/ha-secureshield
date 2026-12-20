"""Severity helpers shared by all modules."""

RANK = {"none": 0, "negligible": 1, "unknown": 2, "low": 3, "medium": 4, "high": 5, "critical": 6}


def norm_sev(value):
    v = str(value or "unknown").strip().lower()
    return v if v in RANK else "unknown"


def rank(value):
    return RANK[norm_sev(value)]


def at_least(sev, threshold):
    """True if sev reaches threshold. A threshold of 'none' never triggers."""
    t = str(threshold or "none").lower()
    return t != "none" and rank(sev) >= rank(t)
