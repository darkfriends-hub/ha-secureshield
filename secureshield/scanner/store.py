"""Small JSON state store, written atomically."""
import json
import os
import threading


class Store:
    def __init__(self, path):
        self.path = path
        self.lock = threading.RLock()
        self.data = {"results": {}, "overrides": {}, "notified": []}
        if os.path.isfile(path):
            try:
                self.data.update(json.load(open(path, encoding="utf-8")))
            except (OSError, ValueError):
                pass

    def save(self):
        with self.lock:
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(self.data, fh)
            os.replace(tmp, self.path)

    def put_result(self, key, result):
        with self.lock:
            self.data["results"][key] = result
            self.save()

    def replace_catalog_results(self, fresh):
        """Swap in the results from the current catalog. Results of an earlier catalog go away,
        a scan made on this device stays unless the catalog result is newer."""
        with self.lock:
            old = self.data["results"]
            new = {k: r for k, r in old.items() if r.get("source") != "catalog"}
            for k, r in fresh.items():
                mine = new.get(k)
                if not mine or mine.get("score") is None or mine["scanned_at"] < r["scanned_at"]:
                    new[k] = r
            if new != old:
                self.data["results"] = new
                self.save()

    def result(self, key):
        return self.data["results"].get(key)

    def override(self, key, who="manual"):
        with self.lock:
            self.data["overrides"][key] = who
            self.save()

    def overridden(self, key):
        return key in self.data["overrides"]

    def mark_notified(self, key):
        with self.lock:
            if key in self.data["notified"]:
                return False
            self.data["notified"] = (self.data["notified"] + [key])[-500:]
            self.save()
            return True
