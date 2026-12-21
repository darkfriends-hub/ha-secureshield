"""Client for the Supervisor and the Home Assistant Core API proxy (inside a HA app)."""
import json
import os
import re
import threading
import time
import urllib.error
import urllib.request

from . import log

BASE = os.environ.get("SUPERVISOR_URL", "http://supervisor")
SLUG = re.compile(r"[A-Za-z0-9][-_.A-Za-z0-9]*")
MAX_ICON = 2 * 1024 * 1024


class HA:
    def __init__(self, token=None):
        self.token = token or os.environ.get("SUPERVISOR_TOKEN", "")

    def _call(self, method, path, body=None, timeout=60):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(BASE + path, data=data, method=method,
                                     headers={"Authorization": "Bearer " + self.token,
                                              "Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            payload = json.loads(r.read().decode() or "{}")
        if isinstance(payload, dict) and payload.get("result") == "error":
            raise RuntimeError(payload.get("message", "Supervisor error"))
        return payload.get("data", payload) if isinstance(payload, dict) else payload

    def pending_apps(self):
        """Apps with an update available, as app definitions for the scanner."""
        out = []
        for a in self._call("GET", "/addons").get("addons", []):
            if not a.get("update_available"):
                continue
            info = self._call("GET", "/addons/%s/info" % a["slug"])
            out.append({"slug": a["slug"], "name": a.get("name", a["slug"]), "installed": a.get("version"),
                        "latest": info.get("version_latest") or a.get("version_latest"), "info": info})
        return out

    def definition(self, p):
        """App definition for the scanner. The Supervisor info has no image name, so read the app's own
        config from the repository it came from (a single app, not the whole repository)."""
        d = self.app_definition(p)
        if d["config"].get("image") or d["config"].get("build_from"):
            return d
        try:
            from . import source
            repo = self._call("GET", "/store/addons/%s" % p["slug"]).get("repository")
            url = self._call("GET", "/store/repositories/%s" % repo).get("source")
            hit = [a for a in source.load(url, os.environ.get("GITHUB_TOKEN") or None)
                   if a["slug"] == p["slug"].split("_", 1)[-1]]
        except Exception as e:
            log.say("ha", "could not read app config from its repository: %s" % e)
            return d
        if hit:
            cfg = dict(d["config"])
            cfg["image"] = hit[0]["config"].get("image") or ""
            cfg["arch"] = hit[0]["config"].get("arch") or cfg["arch"]
            d["config"] = cfg
            d["build"] = hit[0]["build"]
        return d

    def installed_apps(self):
        return [{"slug": a["slug"], "name": a.get("name", a["slug"]), "version": a.get("version"),
                 "icon": bool(a.get("icon"))}
                for a in self._call("GET", "/addons").get("addons", []) if a.get("installed", True)]

    def store_apps(self):
        """Every app Home Assistant offers for installation, from all repositories the user added."""
        d = self._call("GET", "/store")
        repos = {r["slug"]: r.get("name") or r["slug"] for r in d.get("repositories", [])}
        return [{"slug": a["slug"], "name": a.get("name") or a["slug"], "description": a.get("description") or "",
                 "version": a.get("version_latest") or "", "repository": repos.get(a.get("repository"), a.get("repository") or ""),
                 "installed": bool(a.get("installed"))} for a in d.get("addons", [])]

    def store_app(self, slug):
        """The app as the store offers it, without its image name."""
        if not SLUG.fullmatch(slug):
            raise ValueError("invalid slug")
        info = self._call("GET", "/store/addons/%s" % slug)
        return {"slug": slug, "name": info.get("name") or slug, "latest": info.get("version_latest") or "", "info": info}

    def icon(self, slug):
        """PNG icon of an installed app. The slug ends up in a Supervisor path, so it is checked first."""
        if not SLUG.fullmatch(slug):
            raise ValueError("invalid slug")
        if slug == "self":  # the icon endpoint does not know "self", only the info endpoint does
            slug = self._call("GET", "/addons/self/info")["slug"]
        req = urllib.request.Request(BASE + "/addons/%s/icon" % slug,
                                     headers={"Authorization": "Bearer " + self.token})
        with urllib.request.urlopen(req, timeout=15) as r:
            data = r.read(MAX_ICON + 1)
        if len(data) > MAX_ICON or not data.startswith(b"\x89PNG\r\n\x1a\n"):
            raise ValueError("not a usable PNG icon")
        return data

    def installed_definition(self, slug):
        """Definition of one installed app at its current version, including its image name."""
        return self.definition(self._installed(slug))

    def installed_info(self, slug):
        """The same without the image name. Asks only the Supervisor, nothing leaves the device."""
        return self.app_definition(self._installed(slug))

    def _installed(self, slug):
        info = self._call("GET", "/addons/%s/info" % slug)
        return {"slug": slug, "name": info.get("name", slug), "latest": info.get("version"), "info": info}

    @staticmethod
    def app_definition(p):
        """Turn a Supervisor info dict into the config shape the scanner expects."""
        info = p["info"]
        image = str(info.get("image") or "")
        cfg = {k: info.get(k) for k in ("privileged", "full_access", "host_network", "host_pid", "host_ipc",
                                        "host_dbus", "docker_api", "hassio_role", "apparmor", "devices",
                                        "kernel_modules", "homeassistant_api", "auth_api", "uart", "usb", "gpio",
                                        "audio", "video", "stage", "network", "ports", "ingress", "webui")}
        cfg.update({"image": image, "version": p["latest"], "arch": [info.get("arch") or "amd64"]})
        # the info API reports the image of the installed arch already resolved
        a = info.get("arch")
        if isinstance(a, list) and a:
            cfg["arch"] = a
        return {"name": p["name"], "slug": p["slug"], "version": p["latest"], "config": cfg, "build": None,
                "origin": p["slug"]}

    def update_app(self, slug):
        return self._call("POST", "/addons/%s/update" % slug, {"backup": True}, timeout=1800)

    def save_options(self, changes):
        """Merge changes into this app's stored options. Returns the stored result, or None if only reading it back failed.

        The Supervisor replaces all options at once, so the current ones are read first. They are read unrendered:
        "!secret name" stays a reference and is not written back as the secret itself."""
        current = self._call("GET", "/addons/self/info").get("options") or {}
        try:
            self._call("POST", "/addons/self/options", {"options": dict(current, **changes)})
        except urllib.error.HTTPError as e:
            try:
                reason = json.loads(e.read().decode()).get("message")
            except (ValueError, AttributeError):
                reason = None
            raise RuntimeError("Home Assistant did not accept the settings: %s" % (reason or e))
        try:
            return self._call("GET", "/addons/self/options/config")
        except Exception as e:
            log.say("ha", "settings saved, but could not read them back: %s" % e)
            return None

    def notify(self, title, message, nid):
        self._call("POST", "/core/api/services/persistent_notification/create",
                   {"title": title, "message": message, "notification_id": nid})


class AppList:
    """Installed apps and pending updates for the panel, which asks every few seconds. The Supervisor is asked at most
    twice a minute. Only for display: scans and installs always read the current state."""
    TTL, RETRY = 30, 5

    def __init__(self, ha):
        self.ha, self.lock = ha, threading.Lock()
        self.value, self.until, self.changes, self.problem = ([], []), 0, 0, None

    def get(self):
        """(installed, pending), both empty while the Supervisor does not answer."""
        with self.lock:  # several open panels share one request
            if time.monotonic() < self.until:
                return self.value
            changes, problem = self.changes, None
            try:
                self.value = self.ha.installed_apps(), self.ha.pending_apps()
            except Exception as e:
                self.value, problem = ([], []), str(e)
            if problem and problem != self.problem:  # once, not on every retry
                log.say("ha", "could not read the app list: %s" % problem)
            self.problem = problem
            # an install that finished meanwhile makes this answer old already
            fresh = self.RETRY if problem else self.TTL
            self.until = time.monotonic() + fresh if changes == self.changes else 0
            return self.value

    def forget(self):
        self.changes += 1
        self.until = 0
