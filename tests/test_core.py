import contextlib
import io
import json
import os
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from unittest import mock

import yaml

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "secureshield"))

from scanner import backends, engine, ha, images, log, options, risk, score, source, web  # noqa: E402
from scanner.gate import Gate  # noqa: E402
from scanner.store import Store  # noqa: E402

GRYPE = {"matches": [
    {"vulnerability": {"id": "CVE-1", "severity": "Critical", "fix": {"versions": ["2.0"]}},
     "artifact": {"name": "openssl", "version": "1.0"}},
    {"vulnerability": {"id": "CVE-2", "severity": "High", "fix": {"versions": []}},
     "artifact": {"name": "busybox", "version": "1.1"}}],
    "source": {"target": {"manifestDigest": "sha256:aaa"}}}
TRIVY = {"Results": [{"Vulnerabilities": [
    {"VulnerabilityID": "CVE-1", "PkgName": "openssl", "InstalledVersion": "1.0", "FixedVersion": "2.0", "Severity": "HIGH"},
    {"VulnerabilityID": "CVE-3", "PkgName": "zlib", "InstalledVersion": "3", "FixedVersion": "", "Severity": "LOW"}]}],
    "Metadata": {"RepoDigests": ["x@sha256:aaa"]}}


def fake_runners(grype=GRYPE, trivy=TRIVY):
    return {"grype": lambda ref, plat: backends.parse_grype(grype),
            "trivy": lambda ref, plat: backends.parse_trivy(trivy)}


def app(**cfg):
    base = {"name": "Demo", "slug": "demo", "version": "1.2.3", "arch": ["amd64"],
            "image": "ghcr.io/x/{arch}-addon-demo"}
    base.update(cfg)
    return {"name": "Demo", "slug": "demo", "version": "1.2.3", "config": base, "build": None}


class Images(unittest.TestCase):
    def test_arch_placeholder_and_tag(self):
        imgs, _ = images.resolve({"image": "ghcr.io/x/{arch}-a", "version": "2", "arch": ["amd64", "aarch64"]}, None, "all")
        self.assertEqual([i["ref"] for i in imgs], ["ghcr.io/x/amd64-a:2", "ghcr.io/x/aarch64-a:2"])
        self.assertEqual(imgs[1]["platform"], "linux/arm64")

    def test_local_build_uses_base(self):
        imgs, notes = images.resolve({"version": "1", "arch": ["amd64"]}, {"build_from": {"amd64": "base:3"}}, "amd64")
        self.assertEqual(imgs[0]["kind"], "base")
        self.assertTrue(notes)

    def test_no_image_no_build(self):
        imgs, notes = images.resolve({"version": "1", "arch": ["amd64"]}, None, "amd64")
        self.assertEqual(imgs, [])


class Risk(unittest.TestCase):
    def test_flags(self):
        keys = {f["key"]: f["severity"] for f in risk.assess(
            {"docker_api": True, "host_network": True, "apparmor": False, "privileged": ["NET_ADMIN"]})}
        self.assertEqual(keys, {"docker_api": "critical", "host_network": "medium", "apparmor": "high", "privileged": "high"})

    def test_clean(self):
        self.assertEqual(risk.assess({"name": "x"}), [])


class Merge(unittest.TestCase):
    def test_dedup_and_max_severity(self):
        g, _ = backends.parse_grype(GRYPE)
        t, _ = backends.parse_trivy(TRIVY)
        m = backends.merge({"grype": g, "trivy": t})
        self.assertEqual(len(m), 3)
        cve1 = [f for f in m if f["id"] == "CVE-1"][0]
        self.assertEqual(cve1["severity"], "critical")
        self.assertEqual(sorted(cve1["sources"]), ["grype", "trivy"])


class Verdict(unittest.TestCase):
    def test_blocked_by_fixable_critical(self):
        r = engine.scan_app(app(), {"scanner": "both"}, fake_runners())
        self.assertEqual(r["verdict"], "blocked")
        self.assertEqual(r["images"][0]["digest"], "sha256:aaa")

    def test_unfixable_only_is_not_blocked(self):
        g = {"matches": [GRYPE["matches"][1]]}
        r = engine.scan_app(app(), {"scanner": "grype", "block_severity": "high"}, fake_runners(g))
        self.assertEqual(r["verdict"], "approved")
        r = engine.scan_app(app(), {"scanner": "grype", "block_severity": "high", "fixable_only": False}, fake_runners(g))
        self.assertEqual(r["verdict"], "blocked")

    def test_counted_covers_only_what_the_rules_judge(self):
        g = {"matches": [
            {"vulnerability": {"id": i, "severity": "Critical", "fix": {"versions": fix}},
             "artifact": {"name": "openssl", "version": "1"}} for i, fix in (("CVE-1", ["2"]), ("CVE-2", []))]}
        for fixable_only, expected in ((True, 1), (False, 2)):
            r = engine.scan_app(app(), {"scanner": "grype", "fixable_only": fixable_only}, fake_runners(g))
            self.assertEqual(r["counted"].get("critical"), expected)

    def test_warn_on_permissions(self):
        clean = {"matches": []}
        r = engine.scan_app(app(docker_api=True), {"scanner": "grype"}, fake_runners(clean))
        self.assertEqual(r["verdict"], "warn")
        r = engine.scan_app(app(docker_api=True), {"scanner": "grype", "blocked_permissions": ["docker_api"]}, fake_runners(clean))
        self.assertEqual(r["verdict"], "blocked")

    def test_scanner_failure_is_not_approved(self):
        def boom(ref, plat):
            raise backends.BackendError("db missing")
        r = engine.scan_app(app(), {"scanner": "grype"}, {"grype": boom})
        self.assertEqual(r["verdict"], "warn")
        self.assertTrue(r["errors"])
        self.assertIsNone(r["score"])

    def test_nothing_to_scan(self):
        r = engine.scan_app(app(image=None), {"scanner": "grype"}, fake_runners())
        self.assertEqual(r["verdict"], "unscanned")
        self.assertTrue(r["reasons"][0].startswith("Nothing to scan"))


class FakeHA:
    def __init__(self, latest="2.0"):
        self.latest, self.updated, self.notes = latest, [], []

    def pending_apps(self):
        info = {"image": "ghcr.io/x/amd64-addon-demo", "arch": ["amd64"], "docker_api": False}
        return [{"slug": "demo", "name": "Demo", "installed": "1.0", "latest": self.latest, "info": info}]

    def update_app(self, slug):
        self.updated.append(slug)

    def notify(self, *a):
        self.notes.append(a)


class GateTests(unittest.TestCase):
    def make(self, grype, **opts):
        d = tempfile.mkdtemp()
        ha = FakeHA()
        scan = lambda a, o: engine.scan_app(a, dict(o, scanner="grype"), fake_runners(grype))
        return Gate(Store(os.path.join(d, "s.json")), dict(opts, local_scan=True), ha, scan), ha

    def test_clean_update_is_installed_when_auto(self):
        gate, ha = self.make({"matches": []}, auto_install=True)
        gate.cycle()
        self.assertEqual(ha.updated, ["demo"])

    def test_blocked_update_is_not_installed_and_notifies(self):
        gate, ha = self.make(GRYPE, auto_install=True)
        gate.cycle()
        self.assertEqual(ha.updated, [])
        self.assertEqual(len(ha.notes), 1)
        gate.cycle()
        self.assertEqual(len(ha.notes), 1)  # only once per version

    def test_manual_install_requires_override(self):
        gate, ha = self.make(GRYPE)
        gate.cycle()
        with self.assertRaises(PermissionError):
            gate.install("demo", "2.0")
        gate.install("demo", "2.0", override=True)
        self.assertEqual(ha.updated, ["demo"])

    def test_stale_version_is_refused(self):
        gate, ha = self.make({"matches": []})
        gate.cycle()
        ha.latest = "3.0"
        with self.assertRaises(PermissionError):
            gate.install("demo", "2.0")


class Select(unittest.TestCase):
    APPS = [{"origin": "a", "slug": "sa", "name": "A"}, {"origin": "b", "slug": "sb", "name": "B"}]

    def test_one_app_is_picked(self):
        self.assertEqual(source.select(self.APPS[:1])["origin"], "a")

    def test_by_folder_or_slug(self):
        self.assertEqual(source.select(self.APPS, "b")["slug"], "sb")
        self.assertEqual(source.select(self.APPS, "sa")["origin"], "a")

    def test_several_without_name_never_scans_all(self):
        with self.assertRaises(source.ChooseApp) as c:
            source.select(self.APPS)
        self.assertEqual(len(c.exception.apps), 2)

    def test_unknown_name(self):
        with self.assertRaises(ValueError):
            source.select(self.APPS, "x")


class OneOfARepository(unittest.TestCase):
    def ask(self, files, slug):
        asked = []

        def get(url, token=None):
            asked.append(url)
            for path, text in files.items():
                if url.endswith(path):
                    return text
            raise urllib.error.HTTPError(url, 404, "Not Found", {}, None)
        with mock.patch.object(source, "_get", get):
            return source.load("https://github.com/o/r", None, slug), asked

    def test_reads_only_the_folder_of_the_app(self):
        apps, asked = self.ask({"/HEAD/my_app/config.yaml": "{name: A, slug: my-app, version: '1'}"}, "my-app")
        self.assertEqual([(a["origin"], a["version"]) for a in apps], [("my_app", "1")])
        self.assertFalse([u for u in asked if "api.github.com" in u])

    def test_unknown_repository_is_explained(self):
        with self.assertRaisesRegex(ValueError, "no public repository"):
            self.ask({}, None)

    def test_offline_fails_at_once(self):
        with mock.patch.object(source, "_get", side_effect=OSError("offline")) as get, self.assertRaises(OSError):
            source.load("https://github.com/o/r", None, "x")
        self.assertEqual(get.call_count, 1)


class Score(unittest.TestCase):
    def test_clean_is_zero_and_unscanned_is_none(self):
        self.assertEqual(score.compute([], [], True)[0], 0)
        self.assertIsNone(score.compute([], [], False)[0])

    def test_more_risk_means_higher_score_and_stays_below_100(self):
        f = lambda s: {"severity": s, "id": "CVE-1", "pkg": "p", "version": "1", "fixed": "2"}
        low = score.compute([f("medium")], [], True)[0]
        high = score.compute([f("critical")] * 3, [], True)[0]
        huge = score.compute([f("critical")] * 500, [], True)[0]
        self.assertTrue(0 < low < high < huge <= 100)

    def test_summary_names_worst_finding_and_permission(self):
        f = {"severity": "critical", "id": "CVE-9", "pkg": "openssl", "version": "1.0", "fixed": ""}
        _, s = score.compute([f], [{"severity": "high", "title": "Privileged"}], True)
        self.assertTrue(any("CVE-9" in x and "no fix" in x for x in s))
        self.assertTrue(any("Privileged" in x for x in s))


PNG = b"\x89PNG\r\n\x1a\n" + b"x" * 20


class Icons(unittest.TestCase):
    def fetch(self, slug, body=PNG):
        with mock.patch.object(ha.urllib.request, "urlopen") as u:
            u.return_value.__enter__.return_value.read.return_value = body
            return ha.HA("t").icon(slug), u

    def test_icon_comes_from_the_supervisor(self):
        data, u = self.fetch("local_demo")
        self.assertEqual(data, PNG)
        self.assertTrue(u.call_args[0][0].full_url.endswith("/addons/local_demo/icon"))

    def test_own_icon_uses_the_real_slug(self):
        with mock.patch.object(ha.HA, "_call", return_value={"slug": "local_secureshield"}) as call:
            _, u = self.fetch("self")
        call.assert_called_once_with("GET", "/addons/self/info")
        self.assertTrue(u.call_args[0][0].full_url.endswith("/addons/local_secureshield/icon"))

    def test_slug_cannot_leave_the_path(self):
        for bad in ("", "..", "../host", "a/b", "a?x", "a%2fb", "a\n"):
            with self.assertRaises(ValueError):
                self.fetch(bad)

    def test_only_small_png_is_passed_on(self):
        for body in (b"<svg onload=x>", PNG + b"x" * ha.MAX_ICON):
            with self.assertRaises(ValueError):
                self.fetch("demo", body)

    def test_endpoint_serves_png_and_404(self):
        class FakeGate:
            class ha:
                @staticmethod
                def icon(slug):
                    if slug != "demo":
                        raise ValueError("no icon")
                    return PNG
        server = ThreadingHTTPServer(("127.0.0.1", 0), web.make_handler(FakeGate, True))
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        url = "http://127.0.0.1:%d/api/icon?slug=" % server.server_port
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(url + "demo&v=1.0") as r:
            self.assertEqual((r.headers["Content-Type"], r.read()), ("image/png", PNG))
        with self.assertRaises(urllib.error.HTTPError) as c:
            opener.open(url + "other")
        self.assertEqual(c.exception.code, 404)
        c.exception.close()


APP_DIR = os.path.join(os.path.dirname(__file__), "..", "secureshield")


def read(*path):
    with open(os.path.join(APP_DIR, *path), encoding="utf-8") as fh:
        return fh.read()


class Options(unittest.TestCase):
    def test_matches_config_translations_and_page(self):
        cfg = yaml.safe_load(read("config.yaml"))
        # settings of the local scan are optional: Home Assistant hides them, because the published image has no scanner
        optional = {k for k, v in cfg["schema"].items() if v[-1] == "?" and k != "github_token"}
        self.assertEqual(optional, {"local_scan", "scanner", "arch", "low_resource"})
        self.assertEqual({k: v for k, v in options.DEFAULTS.items() if k not in optional}, cfg["options"])
        self.assertEqual(set(options.DEFAULTS), set(cfg["schema"]))
        for k, values in options.CHOICES.items():
            self.assertEqual(cfg["schema"][k].rstrip("?"), "list(%s)" % "|".join(values))
        self.assertEqual(cfg["schema"]["scan_interval_minutes"], "int(%d,%d)" % options.INTERVAL)
        for lang in ("en", "de"):
            self.assertEqual(set(yaml.safe_load(read("translations", lang + ".yaml"))["configuration"]), set(cfg["schema"]))
        page = read("scanner", "ui.html")
        for k in cfg["schema"]:
            self.assertIn(k, page)

    def test_every_reported_permission_can_be_selected(self):
        cfg = dict.fromkeys(risk.PERMISSIONS, True)
        cfg.update(hassio_role="admin", apparmor=False, devices=["/dev/x"], stage="experimental")
        self.assertEqual({p["key"]: p["severity"] for p in risk.assess(cfg)},
                         {k: s for k, (s, _) in risk.PERMISSIONS.items()})

    def test_bad_values_are_refused(self):
        for bad in ({}, [], {"nope": 1}, {"scanner": "x"}, {"scanner": ["grype"]}, {"auto_scan": 1}, {"auto_scan": "true"},
                    {"scan_interval_minutes": 14}, {"scan_interval_minutes": True}, {"scan_interval_minutes": 60.0},
                    {"blocked_permissions": ["nope"]}, {"blocked_permissions": [["usb"]]}, {"github_token": "a\nb"}, {"github_token": None}):
            with self.assertRaises(ValueError, msg=bad):
                options.validate(bad, {})

    def test_hand_written_permission_is_kept(self):
        got = options.validate({"blocked_permissions": ["usb", "custom", "usb"]}, {"blocked_permissions": ["custom"]})
        self.assertEqual(got, {"blocked_permissions": ["custom", "usb"]})

    def test_token_is_never_shown(self):
        pub = options.public({"github_token": "ghp_x"})
        self.assertNotIn("ghp_x", json.dumps(pub))
        self.assertTrue(pub["github_token_set"])


class Log(unittest.TestCase):
    def output(self, call, *a):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            call(*a)
        return out.getvalue()

    def test_line_has_date_and_time(self):
        self.assertRegex(self.output(log.say, "gate", "hi"), r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d \[gate\] hi\n$")

    def test_foreign_page_becomes_one_short_line(self):
        out = self.output(log.say, "ha", "<html>\n\x1b[31m<img src='" + "A" * 9000)
        self.assertEqual(out.count("\n"), 1)
        self.assertLess(len(out), 600)
        self.assertNotIn("\x1b", out)

    def test_nothing_bypasses_the_timestamp(self):
        for name in os.listdir(os.path.join(APP_DIR, "scanner")):
            if name.endswith(".py") and name not in ("log.py", "cli.py"):  # the CLI prints its result
                self.assertNotIn("print(", read("scanner", name).replace("traceback.print_exc(", ""), name)

    def test_only_failed_reads_and_actions_are_logged(self):
        gate = Gate(Store(os.path.join(tempfile.mkdtemp(), "s.json")), {}, mock.Mock(
            installed_apps=lambda: [], pending_apps=lambda: []))
        server = ThreadingHTTPServer(("127.0.0.1", 0), web.make_handler(gate, True))
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

        def ask(path, data=None):
            req = urllib.request.Request("http://127.0.0.1:%d%s" % (server.server_port, path), data=data,
                                         headers={"Content-Type": "application/json"})
            try:
                opener.open(req).close()
            except urllib.error.HTTPError as e:
                e.close()
        self.assertEqual(self.output(ask, "/api/state"), "")
        self.assertIn('"GET /nope HTTP/1.1" 404', self.output(ask, "/nope"))
        self.assertIn('"POST /api/nope HTTP/1.1" 400', self.output(ask, "/api/nope", b"{}"))


class AppListTests(unittest.TestCase):
    def make(self):
        sup = mock.Mock()
        sup.installed_apps.return_value, sup.pending_apps.return_value = [{"slug": "a"}], []
        return sup, ha.AppList(sup)

    def test_repeated_polls_ask_once_until_the_time_is_up(self):
        sup, apps = self.make()
        with mock.patch.object(ha.time, "monotonic", return_value=100) as now:
            for _ in range(5):
                self.assertEqual(apps.get(), ([{"slug": "a"}], []))
            self.assertEqual(sup.installed_apps.call_count, 1)
            now.return_value = 131
            apps.get()
        self.assertEqual(sup.installed_apps.call_count, 2)

    def test_answer_from_before_an_install_is_not_kept(self):
        sup, apps = self.make()
        sup.pending_apps.side_effect = lambda: apps.forget() or []
        apps.get()
        apps.get()
        self.assertEqual(sup.installed_apps.call_count, 2)

    def test_failure_is_logged_once_and_retried_soon(self):
        sup, apps = self.make()
        sup.installed_apps.side_effect = OSError("down")
        with contextlib.redirect_stdout(io.StringIO()) as out, \
                mock.patch.object(ha.time, "monotonic", return_value=100) as now:
            self.assertEqual(apps.get(), ([], []))
            now.return_value = 106
            apps.get()
            sup.installed_apps.side_effect = None
            now.return_value = 112
            self.assertEqual(apps.get(), ([{"slug": "a"}], []))
        self.assertEqual(out.getvalue().count("down"), 1)

    def test_install_refreshes_the_list(self):
        gate = Gate(Store(os.path.join(tempfile.mkdtemp(), "s.json")), {}, FakeHA(), lambda a, o: None)
        gate.store.put_result("demo@2.0", {"verdict": "approved"})
        gate.apps.until = float("inf")
        gate.install("demo", "2.0")
        self.assertEqual(gate.apps.until, 0)


class SaveOptions(unittest.TestCase):
    def make(self, stored=None, **opts):
        gate = Gate(Store(os.path.join(tempfile.mkdtemp(), "s.json")), opts, FakeHA(), lambda a, o: None)
        gate.ha.save_options = mock.Mock(return_value=stored)
        env = mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        return gate

    def test_applies_live_and_keeps_the_rest(self):
        gate = self.make(scanner="grype", notify=False)
        gate.save_options({"low_resource": False, "scanner": "both"})
        self.assertEqual((gate.opts["scanner"], gate.opts["notify"]), ("both", False))
        self.assertEqual(os.environ["SCANNER_LOW_RESOURCE"], "0")

    def test_refused_by_home_assistant_changes_nothing(self):
        gate = self.make(scanner="grype")
        gate.ha.save_options.side_effect = RuntimeError("no")
        with self.assertRaises(RuntimeError):
            gate.save_options({"scanner": "both"})
        self.assertEqual(gate.opts["scanner"], "grype")

    def test_turning_checks_on_waits_a_full_interval(self):
        gate = self.make(auto_scan=False)
        gate.save_options({"auto_scan": True, "scan_interval_minutes": 120})
        self.assertGreater(gate.next_check, time.time() + 7100)

    def test_other_changes_keep_the_next_check(self):
        gate = self.make(auto_scan=True)
        gate.next_check = 5
        gate.save_options({"notify": False})
        self.assertEqual(gate.next_check, 5)

    def test_loop_does_not_scan_after_turning_checks_on(self):
        gate = self.make(auto_scan=False)
        gate.cycle = mock.Mock()
        threading.Thread(target=gate.loop, daemon=True).start()
        gate.save_options({"auto_scan": True})
        time.sleep(0.2)
        gate.cycle.assert_not_called()

    def test_catalog_can_be_switched_while_running(self):
        gate = self.make()
        gate.open_catalog = lambda: "catalog"
        gate.save_options({"catalog": False})
        self.assertIsNone(gate.catalog)
        gate.store.put_result("a@1", {"source": "catalog"})
        gate.sync_catalog()
        self.assertEqual(gate.store.data["results"], {})
        gate.save_options({"catalog": True})
        self.assertEqual((gate.catalog, gate.next_sync), ("catalog", 0))

    def test_loop_applies_the_catalog_with_checks_off(self):
        gate = self.make(auto_scan=False)
        gate.cycle, gate.sync_catalog = mock.Mock(), mock.Mock()
        threading.Thread(target=gate.loop, daemon=True).start()
        time.sleep(0.1)
        self.assertEqual(gate.sync_catalog.call_count, 1)
        gate.save_options({"block_severity": "high"})
        time.sleep(0.1)
        self.assertEqual(gate.sync_catalog.call_count, 2)
        gate.cycle.assert_not_called()

    def test_token_is_not_logged(self):
        gate = self.make()
        gate.save_options({"github_token": "ghp_x"})
        self.assertNotIn("ghp_x", "".join(gate.log))

    def test_supervisor_merge_keeps_secret_reference(self):
        h = ha.HA("t")
        h._call = mock.Mock(side_effect=[{"options": {"github_token": "!secret gh", "notify": True}}, {}, {"notify": False}])
        self.assertEqual(h.save_options({"notify": False}), {"notify": False})
        self.assertEqual(h._call.call_args_list[1][0],
                         ("POST", "/addons/self/options", {"options": {"github_token": "!secret gh", "notify": False}}))

    def test_supervisor_reason_is_passed_on(self):
        h = ha.HA("t")
        err = urllib.error.HTTPError("u", 400, "Bad Request", {}, io.BytesIO(b'{"result":"error","message":"bad option"}'))
        h._call = mock.Mock(side_effect=[{"options": {}}, err])
        with self.assertRaisesRegex(RuntimeError, "bad option"):
            h.save_options({"notify": False})

    def test_auto_install_waits_when_rules_changed(self):
        scan = lambda a, o: engine.scan_app(a, dict(o, scanner="grype"), fake_runners({"matches": []}))
        gate = Gate(Store(os.path.join(tempfile.mkdtemp(), "s.json")), {"local_scan": True}, FakeHA(), scan)
        gate.cycle()
        gate.opts = {"auto_install": True, "block_severity": "high"}
        gate.cycle()
        self.assertEqual(gate.ha.updated, [])
        gate.opts = {"auto_install": True}
        gate.cycle()
        self.assertEqual(gate.ha.updated, ["demo"])


if __name__ == "__main__":
    unittest.main()
