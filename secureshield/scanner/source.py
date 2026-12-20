"""Load app definitions from a GitHub repository URL or a local directory."""
import json
import os
import re
import urllib.request

import yaml

MAX_APPS = 40
UA = "ha-secureshield"


def _get(url, token=None, timeout=20):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    if token:
        req.add_header("Authorization", "Bearer " + token)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", "replace")


def parse_github(url):
    m = re.match(r"^(?:https?://)?github\.com/([\w.-]+)/([\w.-]+?)(?:\.git)?(?:/tree/([^/]+))?/?$", url.strip())
    if not m:
        raise ValueError("Not a GitHub repository URL: %s" % url)
    return m.group(1), m.group(2), m.group(3)


def _load(text, name):
    return json.loads(text) if name.endswith(".json") else yaml.safe_load(text)


def _app(cfg, build, origin):
    return {"name": str(cfg.get("name") or cfg.get("slug") or origin), "slug": str(cfg.get("slug") or origin),
            "version": str(cfg.get("version") or ""), "config": cfg, "build": build, "origin": origin}


def from_github(url, token=None):
    owner, repo, ref = parse_github(url)
    api = "https://api.github.com/repos/%s/%s" % (owner, repo)
    if not ref:
        ref = json.loads(_get(api, token))["default_branch"]
    raw = "https://raw.githubusercontent.com/%s/%s/%s/" % (owner, repo, ref)

    def fetch(path):
        try:
            return _get(raw + path, token)
        except Exception:
            return None

    def read_app(folder):
        for name in ("config.yaml", "config.yml", "config.json"):
            text = fetch(folder + name)
            if text:
                cfg = _load(text, name)
                if isinstance(cfg, dict):
                    b = fetch(folder + "build.yaml") or fetch(folder + "build.yml")
                    return cfg, (yaml.safe_load(b) if b else None)
        return None

    apps = []
    root = read_app("")
    if root:
        apps.append(_app(root[0], root[1], repo))
    else:
        entries = json.loads(_get(api + "/contents/?ref=" + ref, token))
        for e in entries:
            if e["type"] == "dir" and not e["name"].startswith("."):
                found = read_app(e["name"] + "/")
                if found:
                    apps.append(_app(found[0], found[1], e["name"]))
                if len(apps) >= MAX_APPS:
                    break
    return apps


def from_path(path):
    apps = []

    def read(folder):
        for name in ("config.yaml", "config.yml", "config.json"):
            p = os.path.join(folder, name)
            if os.path.isfile(p):
                cfg = _load(open(p, encoding="utf-8").read(), name)
                b = os.path.join(folder, "build.yaml")
                build = yaml.safe_load(open(b, encoding="utf-8").read()) if os.path.isfile(b) else None
                return cfg, build
        return None

    root = read(path)
    if root:
        return [_app(root[0], root[1], os.path.basename(os.path.abspath(path)))]
    for d in sorted(os.listdir(path)):
        full = os.path.join(path, d)
        if os.path.isdir(full) and not d.startswith("."):
            found = read(full)
            if found:
                apps.append(_app(found[0], found[1], d))
    return apps[:MAX_APPS]


def load(spec, token=None):
    if os.path.isdir(spec):
        return from_path(spec)
    return from_github(spec, token)
