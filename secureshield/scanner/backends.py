"""Grype and Trivy backends. Both return the same normalized structure."""
import json
import os
import shutil
import subprocess

from .models import norm_sev


class BackendError(RuntimeError):
    pass


def _run(cmd, timeout):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=os.environ.copy())
    except FileNotFoundError:
        raise BackendError("%s is not installed" % cmd[0])
    except subprocess.TimeoutExpired:
        raise BackendError("%s timed out after %ss" % (cmd[0], timeout))
    if p.returncode != 0:
        raise BackendError("%s failed: %s" % (cmd[0], (p.stderr or p.stdout).strip()[-400:]))
    return p.stdout


def available():
    return {n: shutil.which(n) is not None for n in ("grype", "trivy")}


def parse_grype(data):
    findings = []
    for m in data.get("matches", []):
        v, a = m.get("vulnerability", {}), m.get("artifact", {})
        fixed = (v.get("fix") or {}).get("versions") or []
        findings.append({"id": v.get("id", "?"), "pkg": a.get("name", "?"), "version": a.get("version", ""),
                         "fixed": ", ".join(fixed), "severity": norm_sev(v.get("severity"))})
    tgt = (data.get("source") or {}).get("target") or {}
    digest = tgt.get("manifestDigest") or (tgt.get("repoDigests") or [None])[0]
    return findings, digest


def parse_trivy(data):
    findings = []
    for res in data.get("Results") or []:
        for v in res.get("Vulnerabilities") or []:
            findings.append({"id": v.get("VulnerabilityID", "?"), "pkg": v.get("PkgName", "?"),
                             "version": v.get("InstalledVersion", ""), "fixed": v.get("FixedVersion", ""),
                             "severity": norm_sev(v.get("Severity"))})
    digests = (data.get("Metadata") or {}).get("RepoDigests") or []
    return findings, (digests[0] if digests else None)


def run_grype(ref, platform=None, timeout=900):
    cmd = ["grype", "registry:" + ref, "-o", "json", "-q"]
    if platform:
        cmd += ["--platform", platform]
    return parse_grype(json.loads(_run(cmd, timeout)))


def run_trivy(ref, platform=None, timeout=900):
    cmd = ["trivy", "image", "--format", "json", "--quiet", "--scanners", "vuln", "--image-src", "remote"]
    if os.environ.get("TRIVY_CACHE_DIR"):
        cmd += ["--cache-dir", os.environ["TRIVY_CACHE_DIR"]]
    if platform:
        cmd += ["--platform", platform]
    cmd.append(ref)
    return parse_trivy(json.loads(_run(cmd, timeout)))


RUNNERS = {"grype": run_grype, "trivy": run_trivy}


def merge(per_scanner):
    """per_scanner: {name: [findings]} -> deduplicated list with a 'sources' field.
    Severity disagreements resolve to the higher one."""
    from .models import rank
    merged = {}
    for name, findings in per_scanner.items():
        for f in findings:
            key = (f["id"], f["pkg"], f["version"])
            cur = merged.get(key)
            if cur is None:
                merged[key] = dict(f, sources=[name])
            else:
                cur["sources"].append(name)
                if rank(f["severity"]) > rank(cur["severity"]):
                    cur["severity"] = f["severity"]
                cur["fixed"] = cur["fixed"] or f["fixed"]
    return sorted(merged.values(), key=lambda f: (-rank(f["severity"]), f["id"]))
