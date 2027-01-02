from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict

from .audit import audit_isolation
from .policy import SandboxPolicy
from .runner import detect_capabilities, run_sandboxed


def _emit_error(msg: str, json_mode: bool) -> int:
    if json_mode:
        sys.stdout.write(json.dumps({"error": msg, "exitCode": 2}, indent=2) + "\n")
    else:
        sys.stderr.write(f"procbox error: {msg}\n")
    return 2


def run_cli(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="procbox", description="OS-native zero-Docker subprocess sandbox.")
    parser.add_argument("--probe", action="store_true", help="Print detected kernel confinement capabilities as JSON")
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run live red-team isolation probes (SIGKILL dotfile zero-leak, /proc sibling shield, synthetic /etc/passwd)",
    )
    parser.add_argument(
        "--require-kernel",
        action="store_true",
        help="Require active kernel PID/mount namespace or Seatbelt enforcement on --self-test",
    )
    parser.add_argument("--json", action="store_true", help="Emit structured JSON output on stdout")
    parser.add_argument("--cwd", default=".", help="Working directory")
    parser.add_argument("--allow-read", action="append", default=[], help="Allow read access to path")
    parser.add_argument("--allow-write", action="append", default=[], help="Allow write access to path")
    parser.add_argument("--deny", action="append", default=[], help="Explicitly deny path")
    parser.add_argument("--allow-domain", action="append", default=[], help="Allow outbound HTTP/HTTPS domain")
    parser.add_argument("--allow-network", action="store_true", help="Allow unrestricted network")
    parser.add_argument("--allow-local", action="store_true", help="Allow localhost binding/loopback only")
    parser.add_argument("--no-protect-dotenv", action="store_true", help="Disable .env* protection")
    parser.add_argument("--no-protect-hooks", action="store_true", help="Disable .git/hooks protection")
    parser.add_argument("--no-synthesize-passwd", action="store_true", help="Disable synthetic /etc/passwd in bwrap")
    parser.add_argument("--timeout", type=float, default=30.0, help="Timeout in seconds")
    parser.add_argument("cmd", nargs=argparse.REMAINDER, help="Command after '--'")
    args = parser.parse_args(argv)

    if args.probe:
        sys.stdout.write(json.dumps(detect_capabilities(), indent=2) + "\n")
        return 0

    if args.self_test:
        report = audit_isolation(require_kernel=args.require_kernel)
        if args.json:
            sys.stdout.write(json.dumps(asdict(report), indent=2) + "\n")
        else:
            status = "PASSED" if report.passed else "FAILED"
            sys.stdout.write(f"procbox isolation self-test: {status} (backend={report.backend_used})\n")
            for p in report.probes:
                icon = "PASS" if p.passed else "FAIL"
                kern = "kernel" if p.enforced_by_kernel else "policy"
                sys.stdout.write(f"  [{icon}] {p.probe_id} ({kern}) — {p.detail}\n")
        return 0 if report.passed else 1

    cmd = list(args.cmd)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        if args.json:
            return _emit_error("no command provided", True)
        parser.print_help(sys.stderr)
        return 2

    try:
        res = run_sandboxed(
            cmd,
            SandboxPolicy(
                cwd=args.cwd,
                allow_read=args.allow_read,
                allow_write=args.allow_write,
                deny_paths=args.deny,
                allowed_domains=args.allow_domain,
                allow_network=args.allow_network,
                allow_local_binding=args.allow_local,
                protect_dotenv=not args.no_protect_dotenv,
                protect_git_hooks=not args.no_protect_hooks,
                synthesize_passwd=not args.no_synthesize_passwd,
                timeout_sec=args.timeout,
            ),
        )
    except (ValueError, OSError) as exc:
        return _emit_error(str(exc), args.json)

    if args.json:
        sys.stdout.write(json.dumps(asdict(res), indent=2) + "\n")
    else:
        sys.stdout.write(res.stdout)
        sys.stderr.write(res.stderr)
    return 124 if res.timed_out else (res.returncode if res.returncode >= 0 else 137)


def main() -> None:
    raise SystemExit(run_cli())


if __name__ == "__main__":
    main()
