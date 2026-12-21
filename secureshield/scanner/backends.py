"""Grype and Trivy backends. Both return the same normalized structure."""
import base64
import json
import os
import shutil
import subprocess
import threading
import time

from . import log
from .models import norm_sev


class BackendError(RuntimeError):
    pass


def _limits():
    """Keep the scanners gentle on small hosts: one core, bounded Go heap, lowest CPU priority."""
    env = os.environ.copy()
    if os.environ.get("SCANNER_LOW_RESOURCE", "1") == "1":
        env.setdefault("GOMAXPROCS", "1")
        env.setdefault("GOMEMLIMIT", os.environ.get("SCANNER_GOMEMLIMIT", "600MiB"))
        env.setdefault("GOGC", "50")
    return env


def _tool(cmd):
    """Name of the scanner in a command that may be wrapped in nice."""
    return cmd[3] if cmd[0] == "nice" else cmd[0]


def _run(cmd, timeout):
    """Run a scanner, return stdout. Its progress output (stderr) goes to the app log while it runs."""
    env = _limits()
    if os.environ.get("SCANNER_LOW_RESOURCE", "1") == "1" and shutil.which("nice"):
        cmd = ["nice", "-n", "19"] + cmd
    tool = _tool(cmd)
    try:
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
    except FileNotFoundError:
        raise BackendError("%s is not installed" % tool)
    tail, out = [], []

    def pump_err():
        last = 0.0
        for line in p.stderr:
            line = line.strip()
            if line:
                tail.append(line)
                del tail[:-20]
                if time.time() - last > 10:  # progress bars are noisy: one line per 10 s
                    last = time.time()
                    log.say(tool, line[-200:])

    def pump_out():
        out.append(p.stdout.read())

    threads = [threading.Thread(target=pump_err, daemon=True), threading.Thread(target=pump_out, daemon=True)]
    for t in threads:
        t.start()
    try:
        p.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        p.kill()
        raise BackendError("%s timed out after %ss. Last output: %s" % (tool, timeout, " | ".join(tail[-3:])[-300:]))
    for t in threads:
        t.join(5)
    if p.returncode != 0:
        raise BackendError("%s failed: %s" % (tool, " | ".join(tail[-3:])[-400:]))
    return "".join(out)


def available():
    return {n: shutil.which(n) is not None for n in ("grype", "trivy")}


def base_layers(image):
    """Digests of the layers that come from the Home Assistant base image; empty if the image does not use one.
    `image`: image metadata as Syft and Grype report it. The base image ends with its own label in the build history."""
    layers = [x.get("digest") for x in image.get("layers") or []]
    try:
        history = json.loads(base64.b64decode(image.get("config") or "")).get("history") or []
    except (ValueError, AttributeError):
        return set()
    count, end = 0, 0
    for step in history:
        if "io.hass.type=base" in (step.get("created_by") or ""):
            end = count
        count += not step.get("empty_layer")
    return set(layers[:end]) if count == len(layers) else set()


def _identity(v, related):
    """One name per vulnerability: GitHub, distribution and Go advisories point to the same CVE."""
    if str(v.get("id", "")).startswith("CVE-"):
        return v["id"]
    cves = sorted(r["id"] for r in related or [] if str(r.get("id", "")).startswith("CVE-"))
    return cves[0] if cves else v.get("id", "?")


def parse_grype(data, base=None):
    """`base`: layers of the base image. Without it they are derived from the report where it lists the layers."""
    findings = []
    target = (data.get("source") or {}).get("target")
    target = target if isinstance(target, dict) else {}
    if base is None:
        base = base_layers(target)
    for m in data.get("matches", []):
        v, a = m.get("vulnerability", {}), m.get("artifact", {})
        fixed = (v.get("fix") or {}).get("versions") or []
        meta = [v] + (m.get("relatedVulnerabilities") or [])
        findings.append({"id": _identity(v, meta[1:]), "pkg": a.get("name", "?"), "version": a.get("version", ""),
                         "fixed": ", ".join(fixed), "severity": norm_sev(v.get("severity")),
                         "epss": max((e.get("epss") or 0 for x in meta for e in x.get("epss") or []), default=0),
                         "exploited": any(x.get("knownExploited") for x in meta),
                         "base": any(loc.get("layerID") in base for loc in a.get("locations") or [])})
    digest = target.get("manifestDigest") or (target.get("repoDigests") or [None])[0]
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
    cmd = ["grype", "registry:" + ref, "-o", "json", "-v"]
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
                if name not in cur["sources"]:
                    cur["sources"].append(name)
                cur["epss"] = max(cur.get("epss", 0), f.get("epss", 0))
                cur["exploited"] = cur.get("exploited", False) or f.get("exploited", False)
                cur["base"] = cur.get("base", False) and f.get("base", False)  # the app ships its own copy too
                if rank(f["severity"]) > rank(cur["severity"]):
                    cur["severity"] = f["severity"]
                cur["fixed"] = cur["fixed"] or f["fixed"]
    return sorted(merged.values(), key=lambda f: (-rank(f["severity"]), f["id"]))
