import os
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "secureshield"))

from scanner import backends, engine, ha, images, risk, score, source, web  # noqa: E402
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


if __name__ == "__main__":
    unittest.main()
