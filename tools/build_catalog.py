"""Build the scan catalog: one Syft SBOM per image digest, matched with Grype against today's database.

Runs in GitHub Actions (.github/workflows/catalog.yml), never on a Home Assistant host.
SBOMs are kept between runs, so an unchanged image is pulled once and afterwards only matched again.

    python tools/build_catalog.py --repo core=path/to/addons --sboms sboms --out catalog.json
"""
import argparse
import concurrent.futures
import json
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "secureshield"))

from scanner import backends, catalog, engine, images, registry, source  # noqa: E402
from scanner.models import rank  # noqa: E402

ARCHES = ("amd64", "aarch64")
KEEP_VERSIONS = 3  # users do not update on day one, so earlier versions stay in the catalog


def run(cmd, timeout):
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if p.returncode != 0:
        raise RuntimeError("%s failed: %s" % (cmd[0], " ".join(p.stderr.split())[-300:]))
    return p.stdout


def retry(call, tries=4):
    """Registries answer 429 or 5xx now and then."""
    for attempt in range(tries):
        try:
            return call()
        except Exception:
            if attempt == tries - 1:
                raise
            time.sleep(10 * (attempt + 1))


def tool_version(name):
    return json.loads(run([name, "version", "-o", "json"], 60))["version"]


def targets(repos, only=None):
    """{key: entry} for the current version of every app that has a published image."""
    out = {}
    for prefix, path in repos.items():
        for app in source.load(path):
            if only and app["slug"] not in only:
                continue
            slug = "%s_%s" % (prefix, app["slug"])
            supported = app["config"].get("arch") or ARCHES
            imgs = {}
            for arch in ARCHES:
                if arch in supported:
                    for img in images.resolve(app["config"], None, arch)[0]:
                        if img["kind"] == "image":
                            imgs[arch] = {"image": img["ref"]}
            if imgs:
                out["%s@%s" % (slug, app["version"])] = {
                    "slug": slug, "name": app["name"], "version": app["version"], "images": imgs}
    return out


def add_previous(entries, previous, now, only=None):
    """Carry earlier versions of listed apps over, newest first, up to KEEP_VERSIONS per app."""
    old = (previous or {}).get("entries") or {}
    for key, e in entries.items():
        e["first_seen"] = old.get(key, {}).get("first_seen", now)
    slugs = {e["slug"] for e in entries.values()}
    for slug in slugs:
        kept = sorted((k for k, e in old.items() if e["slug"] == slug and k not in entries),
                      key=lambda k: -old[k]["first_seen"])
        for k in kept[:KEEP_VERSIONS - 1]:
            entries[k] = dict(old[k], images={a: {"image": i["image"], "digest": i["digest"]}
                                              for a, i in old[k]["images"].items()})
    return entries


def scan(img, arch, before, sboms):
    """Return the catalog record of one image. `before` is its record in the previous catalog, if any."""
    digest = img.get("digest") or retry(lambda: registry.digest(img["image"]))
    path = os.path.join(sboms, "%s-%s-deep.json" % (digest.replace(":", "-"), arch))
    if not os.path.isfile(path):
        tmp = path + ".tmp"
        retry(lambda: run(["syft", "scan", "registry:" + registry.pinned(img["image"], digest), "--scope", "deep-squashed", "--platform",
                           images.PLATFORMS[arch], "-o", "syft-json=" + tmp, "-q"], 1800), 2)
        os.replace(tmp, path)
    os.utime(path)
    report = json.loads(run(["grype", "sbom:" + path, "-o", "json", "-q"], 900))
    with open(path, encoding="utf-8") as fh:
        sbom = json.load(fh)
    base = backends.base_layers(sbom["source"]["metadata"])
    if not base:
        print("note   no Home Assistant base image recognized in %s" % img["image"], flush=True)
    findings = backends.merge({"grype": backends.parse_grype(report, base)[0]})
    out = {"image": img["image"], "digest": digest, "scanned_at": int(time.time()),
           "findings": catalog.pack(findings)}
    if before and (before["digest"] != digest or before.get("replaced")):
        out["replaced"] = True  # same version, different image: an installed copy may be the older one
    return out


def build(repos, sboms, previous=None, only=None, workers=3, scan=scan):
    os.makedirs(sboms, exist_ok=True)
    now = int(time.time())
    entries = add_previous(targets(repos, only), previous, now)
    old = (previous or {}).get("entries") or {}
    failed, jobs = [], {}
    with concurrent.futures.ThreadPoolExecutor(workers) as pool:
        for key, e in entries.items():
            for arch, img in e["images"].items():
                before = old.get(key, {}).get("images", {}).get(arch)
                jobs[pool.submit(scan, img, arch, before, sboms)] = (key, arch)
        for job in concurrent.futures.as_completed(jobs):
            key, arch = jobs[job]
            try:
                entries[key]["images"][arch] = job.result()
                print("ok     %s %s: %s" % (key, arch, breakdown(entries[key]["images"][arch]["findings"])), flush=True)
            except Exception as ex:
                before = old.get(key, {}).get("images", {}).get(arch)
                if before:
                    entries[key]["images"][arch] = before  # yesterday's result, with its own scan date
                else:
                    del entries[key]["images"][arch]
                failed.append({"key": key, "arch": arch, "error": str(ex)[-300:]})
                print("FAILED %s %s: %s" % (key, arch, ex), flush=True)
    entries = {k: entries[k] for k in sorted(entries) if entries[k]["images"]}
    return {"schema": catalog.SCHEMA, "generated_at": int(time.time()), "entries": entries,
            "failed": sorted(failed, key=lambda f: (f["key"], f["arch"]))}, len(jobs)


def breakdown(rows):
    """'12 findings, with a fix: 1 critical, 3 high' for the build log."""
    fixable = engine.counts([f for f in catalog.unpack(rows) if f["fixed"]])
    return "%d findings, with a fix: %s" % (len(rows), ", ".join(
        "%d %s" % (n, sev) for sev, n in sorted(fixable.items(), key=lambda x: -rank(x[0]))) or "none")


def prune(sboms, days=30):
    for name in os.listdir(sboms):
        path = os.path.join(sboms, name)
        if time.time() - os.path.getmtime(path) > days * 86400:
            os.remove(path)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", action="append", required=True, metavar="PREFIX=PATH",
                    help="local checkout of an app repository and its Supervisor slug prefix, e.g. core=addons")
    ap.add_argument("--only", action="append", help="limit to these app slugs (for tests)")
    ap.add_argument("--sboms", default="sboms")
    ap.add_argument("--previous", help="published catalog file; its signature is checked")
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    previous = None
    if a.previous and os.path.isfile(a.previous):
        with open(a.previous, "rb") as fh:
            previous = catalog.open_envelope(fh.read())
    data, total = build(dict(r.split("=", 1) for r in a.repo), a.sboms, previous, a.only)
    data["scanner"] = {n: tool_version(n) for n in ("syft", "grype")}
    prune(a.sboms)
    with open(a.out, "w", encoding="utf-8") as fh:
        json.dump(data, fh, separators=(",", ":"), sort_keys=True)
    print("%d of %d images scanned, %d bytes" % (total - len(data["failed"]), total, os.path.getsize(a.out)))
    if not total or len(data["failed"]) * 4 > total:
        print("More than a quarter of the images failed, not publishing this catalog.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
