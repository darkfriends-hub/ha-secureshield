"""Prepare a release: set the version in config.yaml and turn "Unreleased" in the changelog into that version.

Usage: python3 tools/release.py 0.8.0     (run by .github/workflows/image.yml)
"""
import os
import re
import sys

APP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "secureshield")
VERSION_LINE = re.compile(r'^version: "(\d+\.\d+\.\d+)"$', re.M)


def prepare(version, config, changelog):
    """New texts of config.yaml and CHANGELOG.md. Raises ValueError if this cannot be released."""
    if not re.fullmatch(r"(0|[1-9]\d*)(\.(0|[1-9]\d*)){2}", version):
        raise ValueError("%r is not a version like 0.8.0" % version)
    current = VERSION_LINE.search(config).group(1)
    if [int(n) for n in version.split(".")] <= [int(n) for n in current.split(".")]:
        raise ValueError("%s is not higher than the current version %s" % (version, current))
    notes = re.search(r"^## Unreleased\n(.*?)(?=^## |\Z)", changelog, re.M | re.S)
    if not notes or not notes.group(1).strip():
        raise ValueError('CHANGELOG.md has nothing under "## Unreleased"')
    return (VERSION_LINE.sub('version: "%s"' % version, config, count=1),
            changelog.replace("## Unreleased\n", "## %s\n" % version, 1))


def main(version):
    paths = [os.path.join(APP, n) for n in ("config.yaml", "CHANGELOG.md")]
    texts = []
    for p in paths:
        with open(p, encoding="utf-8") as fh:
            texts.append(fh.read())
    try:
        texts = prepare(version, *texts)
    except ValueError as e:
        sys.exit("::error::%s" % e)
    for p, text in zip(paths, texts):
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(text)


if __name__ == "__main__":
    main(sys.argv[1])
