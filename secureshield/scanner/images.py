"""Resolve which container images belong to an app definition."""
import platform

PLATFORMS = {"amd64": "linux/amd64", "aarch64": "linux/arm64", "armv7": "linux/arm/v7", "armhf": "linux/arm/v6", "i386": "linux/386"}
HOST = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "aarch64", "arm64": "aarch64"}


def host_arch():
    return HOST.get(platform.machine().lower(), "amd64")


def _has_tag(ref):
    last = ref.rsplit("/", 1)[-1]
    return ":" in last or "@" in ref


def resolve(cfg, build=None, arch_pref="auto"):
    """Return (images, notes). Each image: {arch, platform, ref, kind}."""
    notes = []
    supported = [str(a) for a in (cfg.get("arch") or ["amd64", "aarch64"])]
    if arch_pref == "all":
        arches = supported
    else:
        want = host_arch() if arch_pref == "auto" else arch_pref
        arches = [want] if want in supported else supported[:1]
        if want not in supported:
            notes.append("Architecture %s not supported by the app, scanning %s instead" % (want, arches))
    version = str(cfg.get("version") or "").strip()
    images = []
    for arch in arches:
        image = cfg.get("image")
        if image:
            ref = str(image).replace("{arch}", arch)
            if not _has_tag(ref):
                if not version:
                    notes.append("No version in config, using the mutable tag 'latest'")
                ref = "%s:%s" % (ref, version or "latest")
            images.append({"arch": arch, "platform": PLATFORMS.get(arch), "ref": ref, "kind": "image"})
            continue
        base = ((build or {}).get("build_from") or {})
        base = base.get(arch) if isinstance(base, dict) else None
        if base:
            images.append({"arch": arch, "platform": PLATFORMS.get(arch), "ref": str(base), "kind": "base"})
            notes.append("App is built locally: only the base image can be scanned, not the final image")
        else:
            notes.append("App has no published image and no build_from: nothing to scan for %s" % arch)
    return images, notes
