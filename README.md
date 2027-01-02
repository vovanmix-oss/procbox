# procbox

Zero-Docker, zero-dependency OS-native subprocess confinement SDK for **Python (`pip install procbox`)** and **TypeScript / Node.js (`npm install procbox-js`)**, built for running local coding agents and untrusted MCP tools safely.

## Why `procbox`?

- **Zero Working-Tree Dotfile Leaks on `SIGKILL` (Fixes [`anthropics/sandbox-runtime#139`](https://github.com/anthropics/sandbox-runtime/issues/139))**: Never injects stub `.bashrc`, `.zshrc`, or `.git/hooks` files into the target repository. All ephemeral home/config state lives inside an isolated mode-`0700` scratch directory outside `cwd`, reaped atomically alongside the entire child process group (`-pgid`) even on timeout `SIGKILL`.
- **PID-Namespace `/proc` Sibling Secret Shield (Fixes [`anthropics/sandbox-runtime#160`](https://github.com/anthropics/sandbox-runtime/issues/160))**: Linux `bwrap --unshare-pid --proc /proc` mounts a fresh PID-namespaced `/proc` so sandboxed agents cannot read `/proc/<sibling_pid>/environ` or `/proc/<sibling_pid>/cmdline` belonging to co-running agent workers, while macOS Seatbelt restricts `process-info*` strictly to `(target self)`.
- **Synthetic Single-User `/etc/passwd` & `/etc/group` Bind-Mount (Fixes [`anthropics/sandbox-runtime#742`](https://github.com/anthropics/sandbox-runtime/issues/742))**: Bind-mounts a 3-entry synthetic `/etc/passwd` (`root`, `nobody`, and `sandbox` mapped to `os.getuid()` -> ephemeral `$HOME`) inside Linux `bwrap`, preventing host account enumeration without breaking `pwd.getpwuid(os.getuid())`, `git`, `ssh`, or `os.userInfo()`.
- **Live Red-Team Confinement Self-Test (`audit_isolation()` & `procbox --self-test --json`)**: Built-in empirical verification harness executing 5 live red-team probes on the active OS backend (`SIGKILL` dotfile zero-leak, secret/hijack env scrubbing, `/proc` sibling secret read attempt, synthetic `/etc/passwd` shield, and `.env*` / `.git/hooks` masking).
- **Environment Hijack & Secret Scrubbing + Loopback Domain-Allowlist Proxy**: Automatically strips execution-hijack variables (`LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, `NODE_OPTIONS`, `BASH_ENV`, `PYTHONPATH`) and cloud credentials, and provides a Python loopback `127.0.0.1` HTTP/CONNECT proxy blocking SSRF to private/link-local (`169.254.169.254`) networks.

## Quick Start (Python)

```python
from procbox import SandboxPolicy, audit_isolation, run_sandboxed

# 1. Run live red-team confinement audit on current host
audit = audit_isolation()
assert audit.passed, audit.probes

# 2. Execute untrusted agent tool inside isolated ephemeral $HOME & OS sandbox
res = run_sandboxed(
    ["python3", "-c", "import os; print(os.environ['HOME'])"],
    SandboxPolicy(cwd=".", allowed_domains=["api.github.com"], timeout_sec=10.0),
)
print(res.backend_used, res.stdout)
```

```bash
# CLI self-test (human-readable or structured JSON)
procbox --self-test --json
```

## License

MIT
