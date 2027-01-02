from __future__ import annotations

import os
import pathlib
import re
from dataclasses import dataclass, field

ALWAYS_STRIP_ENV_PREFIXES = (
    "AWS_",
    "OPENAI_",
    "ANTHROPIC_",
    "GEMINI_",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "NPM_TOKEN",
    "PYPI_",
    "SSH_AUTH_SOCK",
    "SSH_AGENT_PID",
    "GPG_AGENT_INFO",
)

HIJACK_ENV_KEYS = {
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "NODE_OPTIONS",
    "BASH_ENV",
    "ENV",
    "PROMPT_COMMAND",
    "PYTHONSTARTUP",
    "PYTHONPATH",
    "GIT_SSH_COMMAND",
    "GIT_EXEC_PATH",
}

DEFAULT_SENSITIVE_REL_PATHS = (
    ".ssh",
    ".aws",
    ".gnupg",
    ".config/gh",
    ".config/gcloud",
    ".kube",
    ".npmrc",
    ".pypirc",
    ".netrc",
    "Library/Keychains",
)


@dataclass
class SandboxPolicy:
    cwd: str | pathlib.Path = "."
    allow_read: list[str] = field(default_factory=list)
    allow_write: list[str] = field(default_factory=list)
    deny_paths: list[str] = field(default_factory=list)
    allow_network: bool = False
    allowed_domains: list[str] = field(default_factory=list)
    allow_local_binding: bool = False
    pass_env: dict[str, str] = field(default_factory=dict)
    timeout_sec: float = 30.0
    max_memory_mb: int = 1024
    max_procs: int = 64
    protect_git_hooks: bool = True
    protect_dotenv: bool = True
    synthesize_passwd: bool = True
    fail_closed: bool = True
    allowed_ports: tuple[int, ...] = (80, 443)


@dataclass
class SandboxResult:
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool
    backend_used: str


def build_synthetic_passwd(
    uid: int | None = None,
    gid: int | None = None,
    ephemeral_home: str = "/tmp",
) -> tuple[str, str]:
    """Builds minimal single-user /etc/passwd and /etc/group contents (fixes anthropics/sandbox-runtime#742).

    Prevents host account enumeration while preserving getpwuid(os.getuid()) for git, ssh, Python, and Node.js.
    """
    eff_uid = os.getuid() if uid is None else uid
    eff_gid = os.getgid() if gid is None else gid
    safe_home = ephemeral_home.replace(":", "").replace("\n", "")

    passwd_lines = [
        f"root:x:0:0:root:{safe_home if eff_uid == 0 else '/root'}:/bin/sh",
        "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin",
    ]
    if eff_uid not in (0, 65534):
        passwd_lines.append(f"sandbox:x:{eff_uid}:{eff_gid}:procbox:{safe_home}:/bin/sh")

    group_lines = [
        "root:x:0:",
        "nogroup:x:65534:",
    ]
    if eff_gid not in (0, 65534):
        group_lines.append(f"sandbox:x:{eff_gid}:")

    return ("\n".join(passwd_lines) + "\n", "\n".join(group_lines) + "\n")


def scrub_environment(
    base_env: dict[str, str] | None,
    ephemeral_home: str,
    extra_env: dict[str, str] | None = None,
    proxy_url: str | None = None,
) -> dict[str, str]:
    src = base_env if base_env is not None else dict(os.environ)
    clean: dict[str, str] = {}

    safe_passthrough = {"PATH", "LANG", "LC_ALL", "LC_CTYPE", "TERM", "TZ", "SystemRoot"}
    for k, v in src.items():
        if k in HIJACK_ENV_KEYS:
            continue
        if any(k.startswith(pref) for pref in ALWAYS_STRIP_ENV_PREFIXES):
            continue
        if k in safe_passthrough:
            clean[k] = v

    clean.setdefault("PATH", "/usr/local/bin:/usr/bin:/bin")
    clean["HOME"] = ephemeral_home
    clean["TMPDIR"] = os.path.join(ephemeral_home, "tmp")
    clean["XDG_CONFIG_HOME"] = os.path.join(ephemeral_home, ".config")
    clean["XDG_CACHE_HOME"] = os.path.join(ephemeral_home, ".cache")
    clean["GIT_CONFIG_NOSYSTEM"] = "1"

    if proxy_url:
        for pk in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
            clean[pk] = proxy_url

    if extra_env:
        for k, v in extra_env.items():
            if k in HIJACK_ENV_KEYS:
                raise ValueError(f"Refusing to pass execution-hijack env var {k!r} into sandbox.")
            clean[k] = v
    return clean


def _sbpl_quote(path: str) -> str:
    escaped = path.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def build_macos_seatbelt_profile(policy: SandboxPolicy, ephemeral_home: str) -> str:
    """Compiles a deterministic macOS Seatbelt SBPL profile (default-deny)."""
    cwd_abs = str(pathlib.Path(policy.cwd).resolve())
    real_home = str(pathlib.Path.home().resolve())

    lines = [
        "(version 1)",
        "(deny default)",
        "(allow process-fork)",
        "(allow process-exec)",
        "(allow process-info* (target self))",
        "(allow signal (target self))",
        "(allow sysctl-read)",
        "(allow mach-lookup)",
        '(deny mach-lookup (global-name "com.apple.securityd") (global-name "com.apple.pasteboard.1") (global-name "com.apple.coreservices.appleevents"))',
        # System runtime read paths only (NOT whole host filesystem!)
        '(allow file-read* (subpath "/System") (subpath "/usr/lib") (subpath "/usr/bin") (subpath "/bin") (subpath "/sbin") (subpath "/Library/Frameworks") (subpath "/opt/homebrew") (subpath "/usr/local") (subpath "/private/etc/ssl") (literal "/dev/null") (literal "/dev/urandom") (literal "/dev/zero"))',
        f"(allow file-read* file-write* (subpath {_sbpl_quote(str(pathlib.Path(ephemeral_home).resolve()))}))",
        f"(allow file-read* (subpath {_sbpl_quote(cwd_abs)}))",
    ]

    for r in policy.allow_read:
        rp = str(pathlib.Path(r).resolve())
        lines.append(f"(allow file-read* (subpath {_sbpl_quote(rp)}))")

    for w in policy.allow_write:
        wp = str(pathlib.Path(w).resolve())
        lines.append(f"(allow file-read* file-write* (subpath {_sbpl_quote(wp)}))")

    # Explicit credential & hook deny rules override broader allow_read/allow_write subpaths
    for rel in DEFAULT_SENSITIVE_REL_PATHS:
        sp = os.path.join(real_home, rel)
        lines.append(f"(deny file-read* file-write* (subpath {_sbpl_quote(sp)}))")

    if policy.protect_git_hooks:
        hooks = os.path.join(cwd_abs, ".git", "hooks")
        lines.append(f"(deny file-write* (subpath {_sbpl_quote(hooks)}))")

    if policy.protect_dotenv:
        escaped_cwd = re.escape(cwd_abs).replace('"', '\\"')
        lines.append(f'(deny file-read* file-write* (regex #"^' + escaped_cwd + r'(/.*)?/\.env(\..+)?$"))')

    for d in policy.deny_paths:
        dp = str(pathlib.Path(d).resolve())
        lines.append(f"(deny file-read* file-write* (subpath {_sbpl_quote(dp)}))")

    if policy.allow_network:
        lines.append("(allow network*)")
    elif policy.allowed_domains or policy.allow_local_binding:
        lines.append('(allow network-outbound (remote ip "localhost:*"))')
        if policy.allow_local_binding:
            lines.append('(allow network-inbound (local ip "localhost:*"))')
            lines.append('(allow network-bind (local ip "localhost:*"))')

    return "\n".join(lines) + "\n"


def build_bwrap_args(bwrap_bin: str, policy: SandboxPolicy, ephemeral_home: str, argv: list[str]) -> list[str]:
    """Builds Linux Bubblewrap args without ever creating stub files inside cwd."""
    cwd_abs = str(pathlib.Path(policy.cwd).resolve())
    args = [
        bwrap_bin,
        "--die-with-parent",
        "--new-session",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--bind",
        ephemeral_home,
        ephemeral_home,
    ]

    # Only unshare net when neither full network, domain proxy, nor local binding needs loopback
    if not policy.allow_network and not policy.allowed_domains and not policy.allow_local_binding:
        args.append("--unshare-net")

    for sys_dir in (
        "/usr",
        "/bin",
        "/sbin",
        "/lib",
        "/lib64",
        "/opt",
        "/etc/alternatives",
        "/etc/ssl",
        "/etc/ca-certificates",
        "/etc/resolv.conf",
        "/etc/nsswitch.conf",
    ):
        if os.path.exists(sys_dir):
            args.extend(["--ro-bind", sys_dir, sys_dir])

    # Bind-mount synthetic single-user /etc/passwd and /etc/group (fixes anthropics/sandbox-runtime#742)
    synth_passwd = os.path.join(ephemeral_home, "etc", "passwd")
    synth_group = os.path.join(ephemeral_home, "etc", "group")
    if policy.synthesize_passwd:
        if os.path.isfile(synth_passwd):
            args.extend(["--ro-bind", synth_passwd, "/etc/passwd"])
        if os.path.isfile(synth_group):
            args.extend(["--ro-bind", synth_group, "/etc/group"])

    writable_cwd = any(str(pathlib.Path(w).resolve()) == cwd_abs for w in policy.allow_write)
    if writable_cwd:
        args.extend(["--bind", cwd_abs, cwd_abs])
    else:
        args.extend(["--ro-bind", cwd_abs, cwd_abs])

    for r in policy.allow_read:
        rp = str(pathlib.Path(r).resolve())
        if os.path.exists(rp):
            args.extend(["--ro-bind", rp, rp])

    for w in policy.allow_write:
        wp = str(pathlib.Path(w).resolve())
        if wp != cwd_abs and os.path.exists(wp):
            args.extend(["--bind", wp, wp])

    # Mask .env* and .git/hooks WITHOUT touching host inode tree if files already exist!
    if policy.protect_dotenv and os.path.isdir(cwd_abs):
        for entry in os.listdir(cwd_abs):
            if entry == ".env" or entry.startswith(".env."):
                full = os.path.join(cwd_abs, entry)
                if os.path.isfile(full):
                    args.extend(["--ro-bind", "/dev/null", full])

    git_hooks = os.path.join(cwd_abs, ".git", "hooks")
    if policy.protect_git_hooks and os.path.isdir(git_hooks):
        args.extend(["--ro-bind", git_hooks, git_hooks])

    for d in policy.deny_paths:
        dp = str(pathlib.Path(d).resolve())
        if os.path.isdir(dp):
            args.extend(["--tmpfs", dp])
        elif os.path.isfile(dp):
            args.extend(["--ro-bind", "/dev/null", dp])

    args.extend(["--chdir", cwd_abs, "--", *argv])
    return args
