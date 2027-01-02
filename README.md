# procbox

Zero-Docker, zero-dependency OS-native subprocess confinement SDK for **Python (`pip install procbox`)** and **TypeScript / Node.js (`npm install procbox-js`)**, built for running local coding agents and untrusted MCP tools safely.

## Why `procbox`?

- **Zero Working-Tree Dotfile Leaks on `SIGKILL` (Fixes [`anthropics/sandbox-runtime#139`](https://github.com/anthropics/sandbox-runtime/issues/139))**: Never injects stub `.bashrc`, `.zshrc`, or `.git/hooks` files into the target repository. All ephemeral home/config state lives inside an isolated mode-`0700` scratch directory outside `cwd`, reaped atomically alongside the entire child process group (`-pgid`) even on timeout `SIGKILL`.
- **Cross-Platform Kernel Backends**:
  - **Linux**: Bubblewrap (`bwrap --die-with-parent --new-session --unshare-pid --unshare-ipc --unshare-uts`, plus `--unshare-net` when network and loopback are disabled) with masked `.env*`, `.git/hooks`, and `denyPaths`, falling back automatically to **direct `ctypes` Linux Landlock ABI v1 FS access rights** + `PR_SET_NO_NEW_PRIVS` + `RLIMIT_*` when unprivileged user namespaces are restricted.
  - **macOS**: Deterministic Seatbelt SBPL (`(version 1) (deny default)`) profile builder with explicit subpath read/write allowlists and Keychain/SSH/credential blocks *(note: Apple marks `sandbox-exec` deprecated for App Store targets, while CLI developer tools continue to use SBPL profiles on macOS)*.
- **Environment Hijack & Secret Scrubbing + Loopback Domain-Allowlist Proxy**: Automatically strips execution-hijack variables (`LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, `NODE_OPTIONS`, `BASH_ENV`, `PYTHONPATH`) and cloud credentials, and provides a Python loopback `127.0.0.1` HTTP/CONNECT proxy blocking SSRF to private/link-local (`169.254.169.254`) networks.

## License

MIT
