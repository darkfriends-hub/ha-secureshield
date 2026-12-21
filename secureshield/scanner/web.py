"""Ingress web panel and JSON API (stdlib only)."""
import json
import os
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import backends, log, options, risk, source
from .gate import Gate, NotInCatalog, key
from .ha import HA

ALLOWED_CLIENTS = {"172.30.32.2", "127.0.0.1", "::1"}
UI = os.path.join(os.path.dirname(__file__), "ui.html")


def make_handler(gate, restrict):
    class H(BaseHTTPRequestHandler):
        def log_message(self, fmt, *a):
            log.say("web", fmt % a)

        def log_request(self, code="-", size="-"):
            # an open panel polls all the time, so successful reads are not worth a line
            if self.command != "GET" or int(code) >= 400:
                super().log_request(code, size)

        def _send(self, code, body, ctype="application/json", cache=None):
            raw = body if isinstance(body, bytes) else json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(raw)))
            if cache:
                self.send_header("Cache-Control", cache)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'")
            self.end_headers()
            self.wfile.write(raw)

        def _ok(self):
            if restrict and self.client_address[0] not in ALLOWED_CLIENTS:
                self._send(403, {"error": "forbidden"})
                return False
            return True

        def do_GET(self):
            if not self._ok():
                return
            path = self.path.split("?")[0]
            if path in ("/", "/index.html"):
                self._send(200, open(UI, "rb").read(), "text/html; charset=utf-8")
            elif path == "/api/state":
                self._send(200, state(gate))
            elif path == "/api/apps":
                self._send(200, gate.app_names())
            elif path == "/api/icon":
                slug = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query).get("slug", [""])[0]
                try:
                    icon = gate.ha.icon(slug)
                except Exception:
                    return self._send(404, {"error": "no icon"})
                self._send(200, icon, "image/png", "private, max-age=86400")
            else:
                self._send(404, {"error": "not found"})

        def do_POST(self):
            if not self._ok():
                return
            if "application/json" not in (self.headers.get("Content-Type") or ""):
                return self._send(415, {"error": "json required"})
            try:
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
                self._send(200, route(gate, self.path.split("?")[0], body))
            except PermissionError as e:
                self._send(409, {"error": str(e)})
            except Exception as e:
                self._send(400, {"error": str(e)})
    return H


def state(gate):
    installed, pending = gate.apps.get()
    pending = [{"slug": p["slug"], "name": p["name"], "installed": p["installed"], "latest": p["latest"],
                "key": key(p["slug"], p["latest"])} for p in pending]
    return {"pending": pending, "installed": installed, "results": gate.store.data["results"], "overrides": gate.store.data["overrides"],
            "busy": sorted(gate.busy), "catalog": gate.catalog.status() if gate.catalog else None,
            "backends": backends.available(), "can_scan": gate.can_scan, "local_scan": gate.local_scan, "log": gate.log,
            "options": options.public(gate.opts), "next_check": int(gate.next_check),
            "outdated": sorted(k for k, r in gate.store.data["results"].items()
                               if not options.same_rules(r, gate.opts)),
            "permissions": [{"key": k, "severity": s, "title": t} for k, (s, t) in risk.PERMISSIONS.items()]}


def route(gate, path, body):
    if path == "/api/scan":
        # scans exactly one app; a repository with several apps returns the list to choose from
        apps = source.load(str(body["url"]), gate.opts.get("github_token") or None)
        if not apps:
            raise ValueError("No apps found at that address")
        try:
            a = source.select(apps, body.get("app") or None)
        except source.ChooseApp as c:
            return {"choose": [{"app": x["origin"], "name": x["name"], "version": x["version"]} for x in c.apps]}
        repo = None if os.path.isdir(str(body["url"])) else "/".join(source.parse_github(str(body["url"]))[:2])
        try:
            return {"started": gate.check_definition(a, repo)}
        except NotInCatalog as e:
            return {"unknown": e.about}
    if path == "/api/check":
        try:
            return {"started": gate.check_slug(str(body["slug"]))}
        except NotInCatalog as e:
            return {"unknown": e.about}
    if path == "/api/catalog":
        gate.sync_catalog(force=True)
        return gate.catalog.status() if gate.catalog else {"error": "The catalog is switched off"}
    if path == "/api/scan_all_installed":
        # queued behind the one-scan-at-a-time limit, so apps are scanned one after another
        gate.need_local_scan()

        def run():
            for a in gate.ha.installed_apps():
                try:
                    gate.scan_definition(gate.ha.installed_definition(a["slug"]))
                except Exception as e:
                    gate._say("Scan of %s failed: %s" % (a["slug"], e))
        threading.Thread(target=run, daemon=True).start()
        return {"started": "all installed apps, one after another"}
    if path == "/api/scan_installed":
        gate.need_local_scan()
        a = gate.ha.installed_definition(str(body["slug"]))
        gate.start_scan(a)
        return {"started": key(a["slug"], a["version"])}
    if path == "/api/rescan":
        for p in gate.ha.pending_apps():
            if p["slug"] == body["slug"]:
                gate.need_local_scan()
                gate.start_scan(gate.ha.definition(p), key(p["slug"], p["latest"]))
                return {"started": key(p["slug"], p["latest"])}
        raise ValueError("No pending update for that app")
    if path == "/api/options":
        gate.save_options(body)
        return {"options": options.public(gate.opts)}
    if path == "/api/install":
        gate.install(str(body["slug"]), str(body["version"]), bool(body.get("override")))
        return {"installing": True}
    raise ValueError("unknown endpoint")


def serve(gate, port=8099, restrict=True):
    server = ThreadingHTTPServer(("0.0.0.0", port), make_handler(gate, restrict))
    server.daemon_threads = True
    log.say("web", "listening on 0.0.0.0:%d (restrict=%s)" % (port, restrict))
    threading.Thread(target=gate.loop, daemon=True).start()
    server.serve_forever()
