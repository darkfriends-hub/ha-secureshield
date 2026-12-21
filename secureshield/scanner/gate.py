"""Approval gate: scan pending app updates and install only what passed."""
import os
import threading
import time
import traceback

from . import engine, options as settings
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
        self.saving = threading.Lock()
        self.wake = threading.Event()
        self.next_check = time.time()  # the first check runs right after the start

    def _say(self, msg):
        print("[gate] " + msg, flush=True)
        self.log = (self.log + ["%s %s" % (time.strftime("%H:%M:%S"), msg)])[-100:]

    def _interval(self):
        return max(15, int(self.opts.get("scan_interval_minutes", 60))) * 60

    def save_options(self, changes):
        """Store changed options in the Supervisor and use them right away, without a restart."""
        with self.saving:
            changes = settings.validate(changes, self.opts)
            stored = self.ha.save_options(changes)
            self.apply(dict(self.opts, **(changes if stored is None else stored)))
        self._say("Settings saved: %s" % ", ".join(sorted(changes)))  # names only, a value may be the token

    def apply(self, new):
        was, before = self.opts.get("auto_scan", True), self._interval()
        self.opts = new
        os.environ["SCANNER_LOW_RESOURCE"] = "1" if new.get("low_resource", True) else "0"
        # turning checks on waits one full interval, so saving never starts a scan
        if new.get("auto_scan", True) and (not was or self._interval() != before):
            self.next_check = time.time() + self._interval()
        self.wake.set()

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
            if not self.opts.get("auto_scan", True):  # turned off while this check was running
                return
            k = key(p["slug"], p["latest"])
            if not self.store.result(k):
                self.scan_definition(self.ha.definition(p) if hasattr(self.ha, "definition") else HA.app_definition(p), k)
            r = self.store.result(k)
            if r and self.opts.get("notify", True) and r["verdict"] in ("warn", "blocked") \
                    and self.store.mark_notified(k):
                self.ha.notify("SecureShield: %s %s" % (p["name"], p["latest"]),
                               "Update %s: %s" % (r["verdict"], "; ".join(r["reasons"])), "secureshield_" + k)
            if r and r["verdict"] == "approved" and self.opts.get("auto_install"):
                if not settings.same_rules(r, self.opts):
                    self._say("%s was approved with other rules. Scan it again before it installs." % k)
                    continue
                try:
                    self.install(p["slug"], p["latest"])
                except Exception as e:
                    self._say("Auto-install of %s failed: %s" % (k, e))

    def loop(self):
        print("[gate] background loop started", flush=True)
        while True:
            on = self.opts.get("auto_scan", True)
            if not on or self.next_check > time.time():
                self.wake.wait(max(0, self.next_check - time.time()) if on else None)
                self.wake.clear()
                continue
            try:
                self.cycle()
            except Exception as e:
                self._say("Cycle failed: %s" % e)
            self.next_check = time.time() + self._interval()
