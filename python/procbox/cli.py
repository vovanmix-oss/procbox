from __future__ import annotations

import argparse
import json
import sys

from .policy import SandboxPolicy
from .runner import detect_capabilities, run_sandboxed


def run_cli(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="procbox", description="OS-native zero-Docker subprocess sandbox.")
    parser.add_argument("--probe", action="store_true", help="Print detected kernel confinement capabilities as JSON")
    parser.add_argument("--cwd", default=".", help="Working directory")
    parser.add_argument("--allow-write", action="append", default=[], help="Allow write access to path")
    parser.add_argument("--allow-domain", action="append", default=[], help="Allow outbound HTTP/HTTPS domain")
    parser.add_argument("--allow-network", action="store_true", help="Allow unrestricted network")
    parser.add_argument("--timeout", type=float, default=30.0, help="Timeout in seconds")
    parser.add_argument("cmd", nargs=argparse.REMAINDER, help="Command after '--'")
    args = parser.parse_args(argv)

    if args.probe:
        sys.stdout.write(json.dumps(detect_capabilities(), indent=2) + "\n")
        return 0

    cmd = list(args.cmd)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        parser.print_help(sys.stderr)
        return 2

    res = run_sandboxed(
        cmd,
        SandboxPolicy(
            cwd=args.cwd,
            allow_write=args.allow_write,
            allowed_domains=args.allow_domain,
            allow_network=args.allow_network,
            timeout_sec=args.timeout,
        ),
    )
    sys.stdout.write(res.stdout)
    sys.stderr.write(res.stderr)
    return 124 if res.timed_out else (res.returncode if res.returncode >= 0 else 137)


def main() -> None:
    raise SystemExit(run_cli())
