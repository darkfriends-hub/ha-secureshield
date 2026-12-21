import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path[:0] = [os.path.join(ROOT, "secureshield"), os.path.join(ROOT, "tools")]

import build_catalog  # noqa: E402
from scanner import catalog, gate as gate_module, registry, web  # noqa: E402
from scanner.gate import Gate  # noqa: E402
from scanner.store import Store  # noqa: E402

D1, D2 = "sha256:" + "a" * 64, "sha256:" + "b" * 64
CRITICAL = ["CVE-1", "openssl", "1.0", "2.0", "critical"]


def record(findings=(), digest=D1, **extra):
    return dict({"image": "ghcr.io/x/demo:2.0", "digest": digest, "scanned_at": 1000, "findings": list(findings)}, **extra)


def data(findings=(), age=0, slug="core_demo", versions=("2.0",), **extra):
    now = int(time.time()) - age
    return {"schema": 1, "generated_at": now, "failed": [], "entries": {
        "%s@%s" % (slug, v): {"slug": slug, "name": "Demo", "version": v, "first_seen": 1,
                              "images": {a: record(findings, **extra) for a in ("amd64", "aarch64")}} for v in versions}}


def envelope(d):
    return json.dumps({"payload": json.dumps(d), "bundle": {"sig": 1}}).encode()


def accept(payload, bundle):
    pass


class FakeHA:
    def __init__(self, slug="core_demo"):
        self.slug, self.updated, self.notes = slug, [], []

    def installed_apps(self):
        return [{"slug": self.slug, "name": "Demo", "version": "1.0", "icon": False}]

    def installed_info(self, slug):
        return {"slug": slug, "name": "Demo", "version": "1.0", "config": {"host_network": True}, "build": None}

    def pending_apps(self):
        return [{"slug": self.slug, "name": "Demo", "installed": "1.0", "latest": "2.0", "info": {"arch": ["amd64"]}}]

    def definition(self, p):
        raise AssertionError("the catalog path must not look up the app's repository")

    def update_app(self, slug):
        self.updated.append(slug)

    def notify(self, *a):
        self.notes.append(a)


class Verify(unittest.TestCase):
    def run_verify(self, code):
        done = subprocess.CompletedProcess([], code, stdout="no matching signature")
        with mock.patch.object(catalog.subprocess, "run", return_value=done) as r:
            catalog.verify(b"{}", {})
        return r.call_args[0][0]

    def test_only_our_workflow_on_main_is_accepted(self):
        cmd = self.run_verify(0)
        self.assertEqual(cmd[cmd.index("--certificate-identity") + 1],
                         "https://github.com/darkfriends-hub/ha-secureshield/.github/workflows/catalog.yml@refs/heads/main")
        self.assertIn("https://token.actions.githubusercontent.com", cmd)

    def test_bad_signature_and_missing_cosign_are_errors(self):
        with self.assertRaises(catalog.CatalogError):
            self.run_verify(1)
        with mock.patch.object(catalog.subprocess, "run", side_effect=FileNotFoundError):
            with self.assertRaises(catalog.CatalogError):
                catalog.verify(b"{}", {})


class CatalogFile(unittest.TestCase):
    def setUp(self):
        self.path = os.path.join(tempfile.mkdtemp(), "catalog.json")

    def make(self, raw, check=accept):
        return catalog.Catalog(self.path, lambda: raw, check)

    def test_refresh_lookup_and_reload(self):
        c = self.make(envelope(data()))
        c.refresh()
        self.assertEqual(c.lookup("core_demo", "2.0", "amd64")["digest"], D1)
        self.assertIsNone(c.lookup("core_demo", "2.1", "amd64"))
        self.assertIsNone(c.lookup("local_demo", "2.0", "amd64"))
        self.assertIsNotNone(self.make(b"").lookup("core_demo", "2.0", "amd64"))  # from disk

    def test_rejected_files_keep_the_last_good_catalog(self):
        self.make(envelope(data())).refresh()

        def refuse(payload, bundle):
            raise catalog.CatalogError("signature check failed")
        cases = [(envelope(data([CRITICAL])), refuse, "signature"), (b"<html>", accept, "damaged"), (b"[]", accept, "damaged"),
                 (envelope(data([CRITICAL], age=3600)), accept, "older"),
                 (envelope(data([CRITICAL], age=-7 * 86400)), accept, "future"),
                 (envelope(dict(data([CRITICAL]), schema=2)), accept, "format")]
        for raw, check, word in cases:
            c = self.make(raw, check)
            c.refresh()
            self.assertIn(word, c.status()["error"])
            self.assertEqual(c.lookup("core_demo", "2.0", "amd64")["findings"], [])

    def test_is_not_downloaded_again_within_hours(self):
        c = self.make(envelope(data()))
        c.fetch = mock.Mock(side_effect=c.fetch)
        c.refresh()
        c.refresh()
        self.assertEqual(c.fetch.call_count, 1)
        c.refresh(force=True)
        self.assertEqual(c.fetch.call_count, 2)


class GateWithCatalog(unittest.TestCase):
    def make(self, d, digest=D1, slug="core_demo", **opts):
        tmp = tempfile.mkdtemp()
        cat = catalog.Catalog(os.path.join(tmp, "c.json"), lambda: envelope(d), accept)

        def no_scan(app, o):
            raise AssertionError("scanned locally")
        ha = FakeHA(slug)
        gate = Gate(Store(os.path.join(tmp, "s.json")), opts, ha, no_scan, cat, lambda ref: digest)
        gate.arch = "amd64"
        gate.sync_catalog()
        return gate, ha

    def test_installed_app_gets_central_findings_and_local_permissions(self):
        gate, _ = self.make(data([CRITICAL], versions=("1.0", "2.0")))
        r = gate.store.result("core_demo@1.0")
        self.assertEqual((r["verdict"], r["source"], r["scanned_at"]), ("blocked", "catalog", 1000))
        self.assertEqual([p["key"] for p in r["permissions"]], ["host_network"])
        self.assertEqual(r["images"][0]["findings"][0]["id"], "CVE-1")

    def test_approved_update_is_installed_after_the_digest_check(self):
        gate, ha = self.make(data(), auto_install=True)
        gate.cycle()
        self.assertEqual(ha.updated, ["core_demo"])

    def test_changed_image_or_unreachable_registry_is_not_installed(self):
        gate, ha = self.make(data(), digest=D2, auto_install=True)
        gate.cycle()
        with self.assertRaises(PermissionError):
            gate.install("core_demo", "2.0")
        gate.digest = mock.Mock(side_effect=OSError("offline"))
        with self.assertRaises(PermissionError):
            gate.install("core_demo", "2.0")
        self.assertEqual(ha.updated, [])

    def test_outdated_catalog_approves_nothing(self):
        gate, ha = self.make(data(age=9 * 86400), auto_install=True)
        gate.cycle()
        self.assertEqual(ha.updated, [])
        self.assertIn("9 days old", gate.store.result("core_demo@2.0")["reasons"][0])

    def test_unknown_app_stays_unchecked_without_a_local_scan(self):
        gate, ha = self.make(data(), slug="abc_demo", auto_install=True)
        gate.cycle()
        self.assertEqual((gate.store.data["results"], ha.updated), ({}, []))
        for path, body in (("/api/scan_installed", {"slug": "abc_demo"}), ("/api/scan_all_installed", {}),
                           ("/api/rescan", {"slug": "abc_demo"})):
            with self.assertRaises(PermissionError):
                web.route(gate, path, body)

    def test_image_without_a_scanner_ignores_local_scan(self):
        gate, _ = self.make(data(), slug="abc_demo", local_scan=True)
        self.assertTrue(gate.local_scan)
        gate.can_scan, gate.scan = False, mock.Mock()
        self.assertFalse(gate.local_scan)
        gate.cycle()
        with self.assertRaisesRegex(PermissionError, "contains no scanner"):
            web.route(gate, "/api/scan_installed", {"slug": "abc_demo"})
        gate.scan.assert_not_called()

    def test_check_before_install_only_matches_the_official_repository(self):
        gate, _ = self.make(data())
        app = {"name": "Demo", "slug": "demo", "version": "2.0", "config": {}, "build": None}
        self.assertEqual(gate.check_definition(app, "home-assistant/addons"), "core_demo@2.0")
        with self.assertRaises(PermissionError):
            gate.check_definition(app, "someone/addons")

    def test_app_outside_the_catalog_gets_an_answer(self):
        gate, ha = self.make(data())
        ha.store_app = lambda slug: {"slug": slug, "name": "Other", "latest": "5", "info": {}}
        with mock.patch.object(gate_module.source, "load", side_effect=AssertionError("asked GitHub")):
            about = web.route(gate, "/api/check", {"slug": "abc_other"})["unknown"]
        self.assertEqual(about, {"name": "Other", "version": "5", "apps": 1, "catalog": True, "versions": []})
        app = {"name": "Demo", "slug": "demo", "version": "3.0", "config": {}, "build": None, "origin": "demo"}
        with mock.patch.object(gate_module.source, "load", return_value=[app]):
            newer = web.route(gate, "/api/check", {"slug": "core_demo"})["unknown"]
            link = web.route(gate, "/api/scan", {"url": "https://github.com/someone/addons"})["unknown"]
        self.assertEqual((newer["version"], newer["versions"], link["versions"]), ("3.0", ["2.0"], []))
        gate.catalog = None
        self.assertFalse(web.route(gate, "/api/check", {"slug": "abc_other"})["unknown"]["catalog"])

    def test_official_app_is_checked_by_name(self):
        gate, _ = self.make(data([CRITICAL]))
        app = {"name": "Demo", "slug": "demo", "version": "2.0", "config": {}, "build": None, "origin": "demo"}
        with mock.patch.object(gate_module.source, "load", return_value=[app]) as load:
            self.assertEqual(web.route(gate, "/api/check", {"slug": "core_demo"}), {"started": "core_demo@2.0"})
        self.assertEqual(load.call_args[0], ("https://github.com/home-assistant/addons", None, "demo"))
        with self.assertRaises(ValueError):
            web.route(gate, "/api/check", {"slug": "core_../x"})

    def test_names_come_from_store_and_catalog(self):
        gate, ha = self.make(data())
        other = {"slug": "abc_other", "name": "Other", "description": "", "version": "5", "repository": "R", "installed": True}
        ha.store_apps = lambda: [other]
        names = gate.app_names()
        self.assertEqual([(a["slug"], a["checked"]) for a in names["apps"]], [("abc_other", False), ("core_demo", True)])
        ha.store_apps = mock.Mock(side_effect=OSError("offline"))
        names = gate.app_names()
        self.assertEqual(([a["slug"] for a in names["apps"]], names["error"]), (["core_demo"], "offline"))

    def test_results_of_an_earlier_catalog_go_away_local_ones_stay(self):
        gate, _ = self.make(data())
        gate.store.put_result("abc_x@1", {"scanned_at": 5, "score": 1})
        gate.catalog.data = data(slug="core_other")
        gate.catalog.checked_at = time.time()
        gate.sync_catalog()
        self.assertEqual(list(gate.store.data["results"]), ["abc_x@1"])

    def test_replaced_image_is_mentioned(self):
        gate, _ = self.make(data(replaced=True))
        self.assertTrue(any("replaced" in n for n in gate.store.result("core_demo@2.0")["notes"]))


class Registry(unittest.TestCase):
    def test_references(self):
        self.assertEqual(registry.parse("ghcr.io/a/b:1"), ("ghcr.io", "a/b", "1"))
        self.assertEqual(registry.parse("homeassistant/amd64-x:1"), ("registry-1.docker.io", "homeassistant/amd64-x", "1"))
        self.assertEqual(registry.parse("alpine"), ("registry-1.docker.io", "library/alpine", "latest"))
        self.assertEqual(registry.parse("localhost:5000/a@" + D1), ("localhost:5000", "a", D1))
        self.assertEqual(registry.pinned("ghcr.io/a/b:1", D1), "ghcr.io/a/b@" + D1)


class Build(unittest.TestCase):
    def setUp(self):
        self.repo = tempfile.mkdtemp()
        os.mkdir(os.path.join(self.repo, "demo"))
        self.version("4")

    def version(self, v):
        with open(os.path.join(self.repo, "demo", "config.yaml"), "w") as fh:
            json.dump({"name": "Demo", "slug": "demo", "version": v, "image": "ghcr.io/x/demo", "arch": ["amd64", "aarch64"]}, fh)

    def build(self, previous=None, scan=None):
        ok = lambda img, arch, before, sboms: record(digest=img.get("digest", D1))
        return build_catalog.build({"core": self.repo}, tempfile.mkdtemp(), previous, scan=scan or ok)[0]

    def test_entries_use_the_supervisor_slug(self):
        d = self.build()
        self.assertEqual(list(d["entries"]), ["core_demo@4"])
        self.assertEqual(sorted(d["entries"]["core_demo@4"]["images"]), ["aarch64", "amd64"])

    def test_keeps_three_versions(self):
        d = None
        for n, v in enumerate("4567"):
            self.version(v)
            with mock.patch.object(build_catalog.time, "time", return_value=1000.0 + n):
                d = self.build(d)
        self.assertEqual(list(d["entries"]), ["core_demo@5", "core_demo@6", "core_demo@7"])

    def test_failed_image_is_reported_and_keeps_yesterdays_result(self):
        def boom(img, arch, before, sboms):
            raise RuntimeError("registry down")
        first = self.build()
        d = self.build(first, boom)
        self.assertEqual(len(d["failed"]), 2)
        self.assertEqual(d["entries"]["core_demo@4"]["images"], first["entries"]["core_demo@4"]["images"])
        self.assertEqual(self.build(None, boom)["entries"], {})


if __name__ == "__main__":
    unittest.main()
