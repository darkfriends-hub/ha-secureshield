"""Client for the Supervisor and the Home Assistant Core API proxy (inside a HA app)."""
import json
import os
import urllib.request

BASE = os.environ.get("SUPERVISOR_URL", "http://supervisor")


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

    def installed_apps(self):
        return [{"slug": a["slug"], "name": a.get("name", a["slug"]), "version": a.get("version")}
                for a in self._call("GET", "/addons").get("addons", []) if a.get("installed", True)]

    def installed_definition(self, slug):
        """Definition of one installed app at its current version."""
        info = self._call("GET", "/addons/%s/info" % slug)
        return self.app_definition({"slug": slug, "name": info.get("name", slug), "latest": info.get("version"),
                                    "info": info})

    @staticmethod
    def app_definition(p):
        """Turn a Supervisor info dict into the config shape the scanner expects."""
        info = p["info"]
        image = str(info.get("image") or "")
        cfg = {k: info.get(k) for k in ("privileged", "full_access", "host_network", "host_pid", "host_ipc",
                                        "host_dbus", "docker_api", "hassio_role", "apparmor", "devices",
                                        "kernel_modules", "homeassistant_api", "auth_api", "uart", "usb", "gpio",
                                        "audio", "video", "stage")}
        cfg.update({"image": image, "version": p["latest"], "arch": [info.get("arch") or "amd64"]})
        # the info API reports the image of the installed arch already resolved
        a = info.get("arch")
        if isinstance(a, list) and a:
            cfg["arch"] = a
        return {"name": p["name"], "slug": p["slug"], "version": p["latest"], "config": cfg, "build": None,
                "origin": p["slug"]}

    def update_app(self, slug):
        return self._call("POST", "/addons/%s/update" % slug, {"backup": True}, timeout=1800)

    def notify(self, title, message, nid):
        self._call("POST", "/core/api/services/persistent_notification/create",
                   {"title": title, "message": message, "notification_id": nid})
