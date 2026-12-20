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
