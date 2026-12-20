"""Approval gate: scan pending app updates and install only what passed."""
import threading
import time
import traceback

from . import engine
from .ha import HA


def key(slug, version):
    return "%s@%s" % (slug, version)


class Gate:
    def __init__(self, store, options, ha=None, scan=engine.scan_app):
        self.store, self.opts, self.ha, self.scan = store, options, ha or HA(), scan
        self.log = []
        self.busy = set()
        self.lock = threading.Lock()
        # image scans are heavy: run one at a time by default
        self.slots = threading.Semaphore(int(options.get("max_parallel_scans", 1)))

    def _say(self, msg):
        print("[gate] " + msg, flush=True)
        self.log = (self.log + ["%s %s" % (time.strftime("%H:%M:%S"), msg)])[-100:]

    def scan_definition(self, app, k=None):
        k = k or key(app["slug"], app["version"])
        with self.lock:
            if k in self.busy:
                return
            self.busy.add(k)
        try:
            with self.slots:
                self.store.put_result(k, self.scan(app, self.opts))
        except Exception as e:
            traceback.print_exc()
            self._say("Scan of %s failed: %s" % (k, e))
        finally:
            self.busy.discard(k)

    def allowed(self, k):
        r = self.store.result(k)
        return bool(r) and (r["verdict"] == "approved" or self.store.overridden(k))

    def install(self, slug, version, override=False):
        k = key(slug, version)
        if override:
            self.store.override(k)
        if not self.allowed(k):
            raise PermissionError("%s is not approved" % k)
        latest = {p["slug"]: p["latest"] for p in self.ha.pending_apps()}.get(slug)
        if latest != version:
            raise PermissionError("Latest version is %s, but %s was scanned. Rescan first." % (latest, version))
        self._say("Installing %s" % k)
        self.ha.update_app(slug)

    def cycle(self):
        for p in self.ha.pending_apps():
            k = key(p["slug"], p["latest"])
            if not self.store.result(k):
                self.scan_definition(self.ha.definition(p) if hasattr(self.ha, "definition") else HA.app_definition(p), k)
            r = self.store.result(k)
            if r and self.opts.get("notify", True) and r["verdict"] in ("warn", "blocked") \
                    and self.store.mark_notified(k):
                self.ha.notify("SecureShield: %s %s" % (p["name"], p["latest"]),
                               "Update %s: %s" % (r["verdict"], "; ".join(r["reasons"])), "secureshield_" + k)
            if r and r["verdict"] == "approved" and self.opts.get("auto_install"):
                try:
                    self.install(p["slug"], p["latest"])
                except Exception as e:
                    self._say("Auto-install of %s failed: %s" % (k, e))

    def loop(self):
        print("[gate] background loop started", flush=True)
        interval = max(15, int(self.opts.get("scan_interval_minutes", 60))) * 60
        while True:
            if self.opts.get("auto_scan", True):
                try:
                    self.cycle()
                except Exception as e:
                    self._say("Cycle failed: %s" % e)
            time.sleep(interval)
