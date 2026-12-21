"""Approval gate: scan pending app updates and install only what passed."""
import threading
import time
import traceback

from . import engine, images, registry
from .ha import HA

OFFICIAL = "home-assistant/addons"  # its apps carry the Supervisor slug prefix "core"
LOCAL_OFF = ("Not in the catalog. Scanning on this device is switched off (option local_scan), "
             "because it can overload systems with little memory.")


def key(slug, version):
    return "%s@%s" % (slug, version)


class Gate:
    def __init__(self, store, options, ha=None, scan=engine.scan_app, catalog=None, digest=registry.digest):
        self.store, self.opts, self.ha, self.scan = store, options, ha or HA(), scan
        self.catalog, self.digest = catalog, digest
        self.arch = images.host_arch()
        self.log = []
        self.busy = set()
        self.lock = threading.Lock()
        # image scans are heavy: run one at a time by default
        self.slots = threading.Semaphore(int(options.get("max_parallel_scans", 1)))

    def _say(self, msg):
        print("[gate] " + msg, flush=True)
        self.log = (self.log + ["%s %s" % (time.strftime("%H:%M:%S"), msg)])[-100:]

    @property
    def local_scan(self):
        return bool(self.opts.get("local_scan", False))

    def from_catalog(self, app):
        """Result for an app definition from the catalog, or None if exactly this version is not in it."""
        record = self.catalog and self.catalog.lookup(app["slug"], app["version"], self.arch)
        if not record:
            return None
        stale = int(self.catalog.age() // 86400) if self.catalog.status()["stale"] else 0
        return engine.from_catalog(app, self.opts, record, self.arch, stale)

    def sync_catalog(self, force=False):
        """Refresh the catalog and apply it to installed apps and pending updates. No image is touched."""
        if not self.catalog:
            return
        self.catalog.refresh(force)
        if not self.catalog.data:
            return
        fresh = {}
        for a in self.ha.installed_apps():
            if self.catalog.lookup(a["slug"], a["version"], self.arch):
                fresh[key(a["slug"], a["version"])] = self.from_catalog(self.ha.installed_info(a["slug"]))
        for p in self.ha.pending_apps():
            if self.catalog.lookup(p["slug"], p["latest"], self.arch):
                fresh[key(p["slug"], p["latest"])] = self.from_catalog(HA.app_definition(p))
        self.store.replace_catalog_results({k: r for k, r in fresh.items() if r})

    def check_definition(self, app, repo=None):
        """Check one app before it is installed: catalog first, local scan only if switched on."""
        if repo and repo.lower() == OFFICIAL:
            hit = self.from_catalog(dict(app, slug="core_" + app["slug"]))
            if hit:
                self.store.put_result(key(hit["slug"], hit["version"]), hit)
                return key(hit["slug"], hit["version"])
        self.start_scan(app)
        return key(app["slug"], app["version"])

    def start_scan(self, app, k=None):
        if not self.local_scan:
            raise PermissionError(LOCAL_OFF)
        threading.Thread(target=self.scan_definition, args=(app, k), daemon=True).start()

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
        if not self.store.overridden(k):
            self.check_digest(k)
        self._say("Installing %s" % k)
        self.ha.update_app(slug)

    def check_digest(self, k):
        """The Supervisor pulls by tag, so make sure the tag still points to the image the catalog approved."""
        r = self.store.result(k)
        if r.get("source") != "catalog":
            return
        img = r["images"][0]
        try:
            now = self.digest(img["image"])
        except Exception as e:
            raise PermissionError("Could not confirm the image of %s with its registry: %s" % (k, e))
        if now != img["digest"]:
            raise PermissionError("The image of %s changed after it was scanned. Wait for the next catalog." % k)

    def cycle(self):
        for p in self.ha.pending_apps():
            k = key(p["slug"], p["latest"])
            if not self.store.result(k) and self.local_scan:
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
            try:
                self.sync_catalog()
            except Exception as e:
                self._say("Applying the catalog failed: %s" % e)
            if self.opts.get("auto_scan", True):
                try:
                    self.cycle()
                except Exception as e:
                    self._say("Cycle failed: %s" % e)
            time.sleep(interval)
