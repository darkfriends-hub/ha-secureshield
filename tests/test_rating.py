import base64
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "secureshield"))

from scanner import backends, catalog, engine, score  # noqa: E402

BASE, OWN = "sha256:base", "sha256:own"
APP = {"name": "Demo", "slug": "core_demo", "version": "1", "config": {}}


def finding(id="CVE-1", severity="critical", pkg="a", fixed="2", **extra):
    return dict({"id": id, "severity": severity, "pkg": pkg, "version": "1", "fixed": fixed, "epss": 0,
                 "exploited": False, "base": False, "sources": ["grype"]}, **extra)


def rate(*findings, **opts):
    record = {"image": "x:1", "digest": "sha256:0", "scanned_at": 1, "findings": catalog.pack(findings)}
    return engine.from_catalog(APP, opts, record, "amd64")


def image(*steps, layers=(BASE, OWN)):
    config = base64.b64encode(json.dumps({"history": steps}).encode()).decode()
    return {"layers": [{"digest": d} for d in layers], "config": config}


LAYER = {"created_by": "COPY / /"}
LABEL = {"created_by": "LABEL io.hass.type=base io.hass.base.name=alpine", "empty_layer": True}


class BaseImage(unittest.TestCase):
    def test_layers_up_to_the_base_label(self):
        self.assertEqual(backends.base_layers(image(LAYER, LABEL, LAYER)), {BASE})

    def test_unknown_history_means_no_base(self):
        for img in (image(LAYER, LAYER), image(LAYER, LABEL), image(LABEL, layers=()), {}, {"config": "%%"}):
            self.assertEqual(backends.base_layers(img), set())

    def test_findings_know_their_origin_and_attack_data(self):
        match = {"vulnerability": {"id": "GHSA-1", "severity": "Medium", "fix": {"versions": ["2"]}},
                 "relatedVulnerabilities": [{"id": "CVE-7", "epss": [{"epss": 0.4}], "knownExploited": [{"cve": "CVE-7"}]}],
                 "artifact": {"name": "a", "version": "1", "locations": [{"path": "/x", "layerID": BASE}]}}
        f = backends.parse_grype({"matches": [match], "source": {"target": image(LAYER, LABEL, LAYER)}})[0][0]
        self.assertEqual((f["id"], f["epss"], f["exploited"], f["base"]), ("CVE-7", 0.4, True, True))
        match["artifact"]["locations"] = [{"path": "/y", "layerID": OWN}]
        self.assertFalse(backends.parse_grype({"matches": [match]}, {BASE})[0][0]["base"])


class Rating(unittest.TestCase):
    def test_one_vulnerability_counts_once(self):
        r = rate(finding(pkg="a"), finding(pkg="b"), finding(pkg="c"))
        self.assertEqual(r["counted"], {"critical": 1})
        self.assertEqual(r["score"], rate(finding())["score"])
        self.assertEqual(r["images"][0]["findings"][0]["also"], ["b 1", "c 1"])

    def test_package_with_a_fix_is_shown(self):
        f = score.unique([finding(pkg="a", fixed=""), finding(pkg="b")])[0]
        self.assertEqual((f["pkg"], f["fixed"], f["also"]), ("b", "2", ["a 1"]))

    def test_base_image_is_separate_and_does_not_block(self):
        r = rate(finding(base=True), finding("CVE-2", "medium"))
        self.assertEqual((r["verdict"], r["counted"], r["base"]), ("approved", {"medium": 1}, {"critical": 1}))
        self.assertGreater(r["score"], rate(finding("CVE-2", "medium"))["score"])

    def test_app_that_ships_its_own_copy_is_responsible(self):
        self.assertEqual(rate(finding(pkg="a", base=True), finding(pkg="b"))["verdict"], "blocked")

    def test_base_image_counts_when_attacks_are_known_or_their_chance_is_raised(self):
        r = rate(finding(severity="medium", base=True, exploited=True))
        self.assertEqual((r["verdict"], r["counted"]), ("blocked", {"critical": 1}))
        self.assertIn("known attacks", r["reasons"][0])
        self.assertEqual(rate(finding(base=True, epss=0.1))["verdict"], "blocked")
        self.assertEqual(rate(finding(base=True, epss=0.09))["verdict"], "approved")

    def test_known_attacks_weigh_more_and_come_first(self):
        calm, risky = finding("CVE-1"), finding("CVE-2", exploited=True)
        self.assertGreater(rate(risky)["score"], rate(calm)["score"])
        self.assertEqual([f["id"] for f in rate(calm, risky)["images"][0]["findings"]], ["CVE-2", "CVE-1"])

    def test_catalog_from_before_the_new_fields_still_works(self):
        f = catalog.unpack([["CVE-1", "a", "1", "2", "critical"]])[0]
        self.assertEqual((f["epss"], f["exploited"], f["base"]), (0, False, False))
        self.assertEqual(catalog.unpack(catalog.pack([f])), [f])


if __name__ == "__main__":
    unittest.main()
