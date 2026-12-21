"""Ask a container registry which digest a tag points to, without pulling the image (stdlib only)."""
import json
import re
import urllib.error
import urllib.parse
import urllib.request

ACCEPT = ", ".join(("application/vnd.oci.image.index.v1+json",
                    "application/vnd.docker.distribution.manifest.list.v2+json",
                    "application/vnd.oci.image.manifest.v1+json",
                    "application/vnd.docker.distribution.manifest.v2+json"))
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


def parse(ref):
    """'mosquitto:2' -> (host, repository, tag or digest), with Docker Hub defaults."""
    name, _, digest = ref.partition("@")
    head, _, last = name.rpartition("/")
    last, _, tag = last.partition(":")
    name = head + "/" + last if head else last
    host, _, rest = name.partition("/")
    if not rest or not ("." in host or ":" in host or host == "localhost"):
        host, rest = "docker.io", name
    if host == "docker.io":
        host = "registry-1.docker.io"
        rest = rest if "/" in rest else "library/" + rest
    return host, rest, digest or tag or "latest"


def pinned(ref, digest):
    """The same image, addressed by digest instead of by tag."""
    name = ref.partition("@")[0]
    head, _, last = name.rpartition("/")
    last = last.partition(":")[0]
    return "%s@%s" % (head + "/" + last if head else last, digest)


def _token(challenge, repo, timeout):
    fields = dict(re.findall(r'(\w+)="([^"]*)"', challenge or ""))
    realm = fields.get("realm", "")
    if not (challenge or "").lower().startswith("bearer ") or not realm.startswith("https://"):
        raise RuntimeError("registry asks for an unsupported login")
    query = {"scope": "repository:%s:pull" % repo}
    if fields.get("service"):
        query["service"] = fields["service"]
    with urllib.request.urlopen(realm + "?" + urllib.parse.urlencode(query), timeout=timeout) as r:
        data = json.loads(r.read(1 << 20))
    return data.get("token") or data["access_token"]


def digest(ref, timeout=20):
    """Digest the tag points to right now (the index digest for multi-arch images)."""
    host, repo, tag = parse(ref)
    url = "https://%s/v2/%s/manifests/%s" % (host, repo, tag)

    def head(token=None):
        req = urllib.request.Request(url, method="HEAD", headers={"Accept": ACCEPT})
        if token:
            req.add_header("Authorization", "Bearer " + token)
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.headers.get("Docker-Content-Digest") or ""

    try:
        found = head()
    except urllib.error.HTTPError as e:
        if e.code != 401:
            raise
        found = head(_token(e.headers.get("WWW-Authenticate"), repo, timeout))
    if not DIGEST.fullmatch(found):
        raise RuntimeError("registry returned no digest for %s" % ref)
    return found
