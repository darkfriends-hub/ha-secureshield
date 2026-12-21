"""Command line: scan an app repository, or run the HA app server."""
import argparse
import json
import os
import sys

from . import backends, engine, source
from .models import rank

SEV = ["low", "medium", "high", "critical", "none"]


def options_from_env():
    """Options in a HA app come from /data/options.json."""
    path = os.environ.get("SCANNER_OPTIONS", "/data/options.json")
    try:
        return json.load(open(path, encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def main(argv=None):
    ap = argparse.ArgumentParser(prog="secureshield")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sc = sub.add_parser("scan", help="scan one app of a GitHub repository URL or a local directory")
    sc.add_argument("source")
    sc.add_argument("--app", help="folder or slug of the one app to scan (required for repositories with several apps)")
    sc.add_argument("--scanner", choices=["grype", "trivy", "both"], default="grype")
    sc.add_argument("--arch", choices=["auto", "amd64", "aarch64", "all"], default="auto")
    sc.add_argument("--block", choices=SEV, default="critical", help="exit code 2 at this CVE severity or above")
    sc.add_argument("--warn", choices=SEV, default="high")
    sc.add_argument("--all-vulns", action="store_true", help="count unfixable vulnerabilities too")
    sc.add_argument("--json", action="store_true")
    sc.add_argument("--github-token", default=os.environ.get("GITHUB_TOKEN"))
    sub.add_parser("serve", help="run the web panel (HA app entrypoint)")
    a = ap.parse_args(argv)
    if a.cmd == "serve":
        from .catalog import Catalog
        from .gate import Gate
        from .store import Store
        from .web import serve
        opts = options_from_env()
        data = os.environ.get("SCANNER_DATA", "/data")

        def open_catalog():
            return Catalog(os.path.join(data, "catalog.json"))
        catalog = open_catalog() if opts.get("catalog", True) else None
        serve(Gate(Store(os.path.join(data, "state.json")), opts, catalog=catalog,
                   open_catalog=open_catalog, can_scan=any(backends.available().values())), restrict=bool(os.environ.get("SUPERVISOR_TOKEN")))
        return 0
    opts = {"scanner": a.scanner, "arch": a.arch, "block_severity": a.block, "warn_severity": a.warn,
            "fixable_only": not a.all_vulns}
    apps = source.load(a.source, a.github_token)
    try:
        results = [engine.scan_app(source.select(apps, a.app), opts)]
    except source.ChooseApp as c:
        print("This repository has %d apps. Pick one with --app:" % len(c.apps), file=sys.stderr)
        for x in c.apps:
            print("  %s  (%s %s)" % (x["origin"], x["name"], x["version"]), file=sys.stderr)
        return 64
    except ValueError as e:
        print(e, file=sys.stderr)
        return 64
    if a.json:
        print(json.dumps(results, indent=2))
    else:
        for r in results:
            print("%-10s %s %s" % (r["verdict"].upper(), r["name"], r["version"]))
            for x in r["reasons"] + r["errors"] + r["notes"]:
                print("    - " + x)
            for p in r["permissions"]:
                print("    permission [%s] %s" % (p["severity"], p["title"]))
            for i in r["images"]:
                print("    %s: %s" % (i["image"], i["counts"] or "no findings"))
    worst = max((["approved", "warn", "unscanned", "blocked"].index(r["verdict"]) for r in results), default=0)
    return 2 if worst == 3 else (1 if worst >= 1 else 0)


if __name__ == "__main__":
    sys.exit(main())
