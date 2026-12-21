"""The app options as the settings page edits them: allowed values, validation and what the panel may see."""
from . import risk

SEVERITIES = ("low", "medium", "high", "critical", "none")
CHOICES = {"scanner": ("grype", "trivy", "both"), "arch": ("auto", "amd64", "aarch64", "all"),
           "warn_severity": SEVERITIES, "block_severity": SEVERITIES}
SWITCHES = ("catalog", "local_scan", "fixable_only", "auto_scan", "auto_install", "notify", "low_resource")
INTERVAL = (15, 1440)
MAX_TOKEN = 500
# same values as in config.yaml, used when an option is missing. The local scan options have no value there.
DEFAULTS = {"catalog": True, "local_scan": False, "scanner": "grype", "arch": "auto", "fixable_only": True, "warn_severity": "high",
            "block_severity": "critical", "blocked_permissions": [], "auto_scan": True,
            "scan_interval_minutes": 60, "auto_install": False, "notify": True, "github_token": "",
            "low_resource": True}
# these decide the verdict, so a stored verdict only holds for the values it was made with
RULES = ("fixable_only", "warn_severity", "block_severity", "blocked_permissions")


def public(opts):
    """Options for the panel. The token itself never leaves the app, only whether there is one."""
    out = {k: opts.get(k, d) for k, d in DEFAULTS.items() if k != "github_token"}
    out["github_token_set"] = bool(opts.get("github_token"))
    return out


def validate(changes, current):
    """Check a dict of changed options and return it cleaned. Raises ValueError with a readable message."""
    if not isinstance(changes, dict) or not changes:
        raise ValueError("No changes to save")
    out = {}
    for k, v in changes.items():
        if k in SWITCHES:
            ok = isinstance(v, bool)
        elif k in CHOICES:
            ok = isinstance(v, str) and v in CHOICES[k]
        elif k == "scan_interval_minutes":
            ok = type(v) is int and INTERVAL[0] <= v <= INTERVAL[1]
        elif k == "blocked_permissions":
            # keys that were typed into the YAML by hand stay valid
            known = set(risk.PERMISSIONS) | set(current.get(k) or [])
            ok = isinstance(v, list) and all(isinstance(p, str) and p in known for p in v)
            v = sorted(set(v)) if ok else v
        elif k == "github_token":
            v = v.strip() if isinstance(v, str) else v
            ok = isinstance(v, str) and len(v) <= MAX_TOKEN and v.isprintable()
        else:
            raise ValueError("Unknown option: %s" % k)
        if not ok:
            raise ValueError("Invalid value for %s" % k)
        out[k] = v
    return out


def same_rules(result, opts):
    """True if a stored result was judged with the verdict rules that apply now."""
    used = result.get("options") or {}

    def value(d, k):
        v = d.get(k, DEFAULTS[k])
        return sorted(v or []) if k == "blocked_permissions" else v
    return all(value(used, k) == value(opts, k) for k in RULES)
