"""Approval gate: scan pending app updates and install only what passed."""
import os
import threading
import time
import traceback

from . import engine, images, log, options as settings, registry, source
from .ha import HA, SLUG, AppList

OFFICIAL = "home-assistant/addons"  # its apps carry the Supervisor slug prefix "core"
LOCAL_OFF = ("Not in the catalog. Scanning on this device is switched off (option local_scan), "
             "because it can overload systems with little memory.")
NO_SCANNER = "Not in the catalog. This SecureShield contains no scanner, so it can only check apps from the catalog."


class NotInCatalog(PermissionError):
    """No result for this app, and none can be made here. `about` tells the panel what is known instead."""
    def __init__(self, reason, about):
        super().__init__(reason)
        self.about = about


def key(slug, version):
    return "%s@%s" % (slug, version)


class Gate:
    def __init__(self, store, options, ha=None, scan=engine.scan_app, catalog=None, digest=registry.digest,
                 open_catalog=None, can_scan=True):
        self.store, self.opts, self.ha, self.scan = store, options, ha or HA(), scan
        self.catalog, self.digest, self.open_catalog = catalog, digest, open_catalog
        self.can_scan = can_scan  # False in the published image, which contains no scanner
        self.apps = AppList(self.ha)
        self.arch = images.host_arch()
        self.log = []
        self.busy = set()
        self.lock = threading.Lock()
        # image scans are heavy: run one at a time by default
        self.slots = threading.Semaphore(int(options.get("max_parallel_scans", 1)))
        self.saving = threading.Lock()
        self.wake = threading.Event()
        self.next_sync = 0  # when the catalog is applied again, no scan involved
        self.next_check = time.time()  # the first check runs right after the start

    def _say(self, msg):
        log.say("gate", msg)
        self.log = (self.log + ["%s %s" % (time.strftime("%H:%M:%S"), log.clean(msg))])[-100:]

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
        if not new.get("catalog", True):
            self.catalog = None
        elif not self.catalog and self.open_catalog:
            self.catalog = self.open_catalog()
        self.next_sync = 0  # judge catalog results by the new rules
        self.wake.set()

    @property
    def local_scan(self):
        return self.can_scan and bool(self.opts.get("local_scan", False))

    def need_local_scan(self):
        if not self.local_scan:
            raise PermissionError(LOCAL_OFF if self.can_scan else NO_SCANNER)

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
            return self.store.replace_catalog_results({})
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
        official = bool(repo) and repo.lower() == OFFICIAL
        if official:
            hit = self.from_catalog(dict(app, slug="core_" + app["slug"]))
            if hit:
                self.store.put_result(key(hit["slug"], hit["version"]), hit)
                return key(hit["slug"], hit["version"])
        if not self.local_scan:
            raise self.not_in_catalog(app["name"], app["version"], "core_" + app["slug"] if official else None)
        self.start_scan(app)
        return key(app["slug"], app["version"])

    def not_in_catalog(self, name, version, slug=None):
        known = self.catalog.newest(self.arch) if self.catalog else {}
        return NotInCatalog(LOCAL_OFF if self.can_scan else NO_SCANNER, {
            "name": name, "version": version, "apps": len(known), "catalog": bool(self.catalog),
            "versions": self.catalog.versions(slug, self.arch) if self.catalog and slug else []})

    def app_names(self):
        """Apps to choose from by name: the store of this Home Assistant, plus what only the catalog knows."""
        known, problem = self.catalog.newest(self.arch) if self.catalog else {}, None
        try:
            apps = self.ha.store_apps()
        except Exception as e:
            apps, problem = [], str(e)
            log.say("ha", "could not read the app store: %s" % e)
        listed = {a["slug"] for a in apps}
        apps += [{"slug": s, "name": e["name"], "description": "", "version": e["version"],
                  "repository": "", "installed": False} for s, e in known.items() if s not in listed]
        return {"apps": [dict(a, checked=a["slug"] in known) for a in apps], "error": problem}

    def check_slug(self, slug):
        """Check one app of the store, chosen by name. GitHub is only asked for official apps or for a local scan."""
        if not SLUG.fullmatch(slug):
            raise ValueError("invalid slug")
        token = self.opts.get("github_token") or None
        if slug.startswith("core_"):
            hit = source.load("https://github.com/" + OFFICIAL, token, slug[len("core_"):])
            if not hit:
                raise ValueError("This app is no longer in the official repository")
            return self.check_definition(hit[0], OFFICIAL)
        p = self.ha.store_app(slug)
        if not self.local_scan:
            raise self.not_in_catalog(p["name"], p["latest"], slug)
        self.start_scan(self.ha.definition(p))
        return key(slug, p["latest"])

    def start_scan(self, app, k=None):
        self.need_local_scan()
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
        try:
            self.ha.update_app(slug)
        finally:
            self.apps.forget()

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
            if not self.opts.get("auto_scan", True):  # turned off while this check was running
                return
            k = key(p["slug"], p["latest"])
            if not self.store.result(k) and self.local_scan:
                self.scan_definition(self.ha.definition(p) if hasattr(self.ha, "definition") else HA.app_definition(p), k)
            r = self.store.result(k)
            if r and self.opts.get("notify", True) and r["verdict"] in ("warn", "blocked") \
                    and self.store.mark_notified(k):
                self.ha.notify("SecureShield: %s %s" % (p["name"], p["latest"]),
                               "Update %s: %s" % (r["verdict"], "; ".join(r["reasons"])), "secureshield_" + k)
            if r and r["verdict"] == "approved" and self.opts.get("auto_install"):
                if not settings.same_rules(r, self.opts):
                    self._say("%s was approved with other rules. It has to be checked again before it installs." % k)
                    continue
                try:
                    self.install(p["slug"], p["latest"])
                except Exception as e:
                    self._say("Auto-install of %s failed: %s" % (k, e))

    def loop(self):
        log.say("gate", "background loop started")
        while True:
            now = time.time()
            check = self.opts.get("auto_scan", True) and self.next_check <= now
            if not check and self.next_sync > now:
                due = min(self.next_sync, self.next_check) if self.opts.get("auto_scan", True) else self.next_sync
                self.wake.wait(max(0, due - now))
                self.wake.clear()
                continue
            self.next_sync = now + self._interval()  # set first: saved options may ask for another sync meanwhile
            try:
                self.sync_catalog()
            except Exception as e:
                self._say("Applying the catalog failed: %s" % e)
            if check:
                try:
                    self.cycle()
                except Exception as e:
                    self._say("Cycle failed: %s" % e)
                self.next_check = time.time() + self._interval()
