"""Static assessment of the permissions an app requests in its config."""

DANGEROUS_CAPS = {"SYS_ADMIN", "SYS_MODULE", "SYS_RAWIO", "SYS_PTRACE", "NET_ADMIN", "DAC_READ_SEARCH", "BPF", "PERFMON"}

# every key assess() can report: {key: (highest severity, what it means)}
PERMISSIONS = {
    "full_access": ("critical", "Full hardware access"),
    "docker_api": ("critical", "Docker API, effectively root on the host"),
    "privileged": ("high", "Extra or privileged system capabilities"),
    "hassio_role": ("high", "Supervisor role manager or admin"),
    "apparmor": ("high", "AppArmor protection turned off"),
    "host_pid": ("high", "Sees all processes on the host"),
    "kernel_modules": ("high", "Can load kernel modules"),
    "host_network": ("medium", "Uses the host network"),
    "host_ipc": ("medium", "Shares memory with host processes"),
    "host_dbus": ("medium", "Talks to host services over D-Bus"),
    "devices": ("medium", "Access to host devices"),
    "homeassistant_api": ("low", "Home Assistant API"),
    "auth_api": ("low", "Can check Home Assistant logins"),
    "uart": ("low", "Serial ports"),
    "usb": ("low", "USB"),
    "gpio": ("low", "GPIO pins"),
    "audio": ("low", "Audio"),
    "video": ("low", "Video"),
    "stage": ("low", "Marked experimental or deprecated"),
}


def _f(key, severity, title):
    return {"key": key, "severity": severity, "title": title}


def assess(cfg):
    """Return a list of findings {key, severity, title} for an app config dict."""
    out = []
    if cfg.get("full_access"):
        out.append(_f("full_access", "critical", "Full hardware access (full_access)"))
    if cfg.get("docker_api"):
        out.append(_f("docker_api", "critical", "Access to the Docker API (effectively root on the host)"))
    priv = cfg.get("privileged") or []
    if isinstance(priv, bool):
        priv = ["ALL"] if priv else []
    if priv:
        bad = sorted(set(map(str, priv)) & DANGEROUS_CAPS)
        if bad or "ALL" in priv:
            out.append(_f("privileged", "high", "Privileged capabilities: " + ", ".join(bad or map(str, priv))))
        else:
            out.append(_f("privileged", "medium", "Extra capabilities: " + ", ".join(map(str, priv))))
    role = str(cfg.get("hassio_role") or "default")
    if role == "admin":
        out.append(_f("hassio_role", "high", "Supervisor role admin"))
    elif role == "manager":
        out.append(_f("hassio_role", "medium", "Supervisor role manager (can manage other apps)"))
    apparmor = cfg.get("apparmor")
    if apparmor is False or str(apparmor).lower() in ("false", "disable", "disabled"):
        out.append(_f("apparmor", "high", "AppArmor protection disabled"))
    if cfg.get("host_pid"):
        out.append(_f("host_pid", "high", "Shares the host PID namespace"))
    if cfg.get("kernel_modules"):
        out.append(_f("kernel_modules", "high", "Can load kernel modules"))
    if cfg.get("host_network"):
        out.append(_f("host_network", "medium", "Uses the host network"))
    if cfg.get("host_ipc"):
        out.append(_f("host_ipc", "medium", "Shares the host IPC namespace"))
    if cfg.get("host_dbus"):
        out.append(_f("host_dbus", "medium", "Access to the host D-Bus"))
    if cfg.get("devices"):
        out.append(_f("devices", "medium", "Access to devices: " + ", ".join(map(str, cfg["devices"]))))
    for key, text in (("homeassistant_api", "Access to the Home Assistant API"),
                      ("auth_api", "Can authenticate Home Assistant users"),
                      ("uart", "Serial port access"), ("usb", "USB access"), ("gpio", "GPIO access"),
                      ("audio", "Audio access"), ("video", "Video access")):
        if cfg.get(key):
            out.append(_f(key, "low", text))
    if str(cfg.get("stage") or "stable") in ("experimental", "deprecated"):
        out.append(_f("stage", "low", "Stage: " + str(cfg["stage"])))
    return out


def exposure(cfg):
    """How reachable the app is from the network: high (host network or published ports),
    medium (web UI through Ingress only), low (nothing)."""
    ports = cfg.get("ports") or cfg.get("network") or {}
    published = isinstance(ports, dict) and any(v for v in ports.values())
    if cfg.get("host_network") or published:
        return "high"
    if cfg.get("ingress") or cfg.get("webui"):
        return "medium"
    return "low"
