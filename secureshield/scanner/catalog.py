"""Signed catalog of scan results: download, verify, look up.

The published file is an envelope {"payload": "<catalog as JSON text>", "bundle": {<sigstore bundle>}}. Payload and
signature travel in one file, so an update can never leave a client with a mismatched pair.
"""
import json
import os
import subprocess
import tempfile
import threading
import time
import urllib.request

from . import log

REPO = "https://github.com/darkfriends-hub/ha-secureshield"
URL = REPO + "/releases/download/catalog/secureshield-catalog.json"
# Only this workflow on the main branch may sign. A fork, another branch or another workflow is refused.
IDENTITY = REPO + "/.github/workflows/catalog.yml@refs/heads/main"
ISSUER = "https://token.actions.githubusercontent.com"
SCHEMA = 1
MAX_BYTES = 64 * 1024 * 1024
STALE_AFTER = 7 * 86400
REFRESH_EVERY = 6 * 3600
# new fields go to the end: older versions read the first five and ignore the rest
FIELDS = ("id", "pkg", "version", "fixed", "severity", "epss", "exploited", "base")
DEFAULTS = {"epss": 0, "exploited": False, "base": False}


class CatalogError(RuntimeError):
    pass


def verify(payload, bundle):
    """Raise CatalogError unless `bundle` is a signature of `payload` (bytes) made by our workflow."""
    with tempfile.TemporaryDirectory() as d:
        blob, sig = os.path.join(d, "catalog.json"), os.path.join(d, "bundle.json")
        with open(blob, "wb") as fh:
            fh.write(payload)
        with open(sig, "w", encoding="utf-8") as fh:
            json.dump(bundle, fh)
        try:
            p = subprocess.run(["cosign", "verify-blob", "--bundle", sig, "--certificate-identity", IDENTITY,
                                "--certificate-oidc-issuer", ISSUER, blob],
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=180)
        except FileNotFoundError:
            raise CatalogError("cosign is not installed, the signature cannot be checked")
        except subprocess.TimeoutExpired:
            raise CatalogError("the signature check timed out")
    if p.returncode != 0:
        raise CatalogError("signature check failed: " + " ".join(p.stdout.split())[-300:])


def download(url=URL):
    req = urllib.request.Request(url, headers={"User-Agent": "ha-secureshield"})
    with urllib.request.urlopen(req, timeout=60) as r:
        raw = r.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise CatalogError("the catalog is larger than expected")
    return raw


def open_envelope(raw, check=verify):
    """Bytes of the published file -> catalog dict. `check` verifies the signature."""
    try:
        env = json.loads(raw)
        payload, bundle = env["payload"].encode(), env["bundle"]
    except (ValueError, KeyError, TypeError, AttributeError):
        raise CatalogError("the catalog file is damaged")
    check(payload, bundle)
    data = json.loads(payload)
    if data.get("schema") != SCHEMA:
        raise CatalogError("the catalog has format %s, this version reads %s. Update SecureShield."
                           % (data.get("schema"), SCHEMA))
    return data


def pack(findings):
    return [[int(v) if isinstance(v, bool) else v for v in (f.get(k, DEFAULTS.get(k)) for k in FIELDS)] for f in findings]


def unpack(rows):
    out = []
    for row in rows:
        f = dict(DEFAULTS, **dict(zip(FIELDS, row)))
        out.append(dict(f, exploited=bool(f["exploited"]), base=bool(f["base"]), sources=["grype"]))
    return out


class Catalog:
    def __init__(self, path, fetch=download, check=verify):
        self.path, self.fetch, self.check = path, fetch, check
        self.lock = threading.Lock()
        self.data, self.error, self.checked_at = None, None, 0
        try:
            with open(path, "rb") as fh:  # was verified before it was written
                self.data = open_envelope(fh.read(), lambda payload, bundle: None)
        except FileNotFoundError:
            pass
        except (OSError, ValueError, CatalogError) as e:
            self.error = str(e)

    def refresh(self, force=False):
        """Fetch the current catalog. Any problem keeps the last good one and is reported in status()."""
        with self.lock:
            if not force and time.time() - self.checked_at < REFRESH_EVERY:
                return
            try:
                raw = self.fetch()
                new = open_envelope(raw, self.check)
                if new["generated_at"] > time.time() + 86400:
                    raise CatalogError("the catalog is dated in the future, check the system clock")
                if self.data and new["generated_at"] < self.data["generated_at"]:
                    raise CatalogError("the server offered an older catalog than the one already here")
                tmp = self.path + ".tmp"
                with open(tmp, "wb") as fh:
                    fh.write(raw)
                os.replace(tmp, self.path)
                self.data, self.error, self.checked_at = new, None, time.time()
            except Exception as e:
                self.error = str(e)
                log.say("catalog", "refresh failed: %s" % e)

    def age(self):
        return time.time() - self.data["generated_at"] if self.data else None

    def lookup(self, slug, version, arch):
        """Scanned image of exactly this app, version and architecture, or None."""
        entry = ((self.data or {}).get("entries") or {}).get("%s@%s" % (slug, version))
        return entry["images"].get(arch) if entry else None

    def versions(self, slug, arch):
        """Scanned versions of an app, newest first."""
        found = [e for e in ((self.data or {}).get("entries") or {}).values() if e["slug"] == slug and arch in e["images"]]
        return [e["version"] for e in sorted(found, key=lambda e: -e.get("first_seen", 0))]

    def newest(self, arch):
        """The newest scanned version of every app: {slug: entry}."""
        out = {}
        for e in ((self.data or {}).get("entries") or {}).values():
            if arch in e["images"] and e.get("first_seen", 0) >= out.get(e["slug"], {}).get("first_seen", 0):
                out[e["slug"]] = e
        return out

    def status(self):
        d = self.data or {}
        age = self.age()
        return {"generated_at": d.get("generated_at"), "entries": len(d.get("entries") or {}),
                "stale": age is not None and age > STALE_AFTER, "error": self.error}
