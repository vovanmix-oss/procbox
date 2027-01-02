from __future__ import annotations

import asyncio
import math
import os
import pathlib
import platform
import shutil
import signal
import subprocess
import tempfile

from .landlock import make_preexec_confinement, probe_landlock_abi
from .policy import SandboxPolicy, SandboxResult, build_bwrap_args, build_macos_seatbelt_profile, scrub_environment
from .proxy import DomainAllowlistProxy


def _bwrap_usable(bwrap_bin: str) -> bool:
    try:
        cp = subprocess.run(
            [bwrap_bin, "--ro-bind", "/", "/", "--", "/bin/true"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=2.0,
        )
        return cp.returncode == 0
    except Exception:
        return False


def _seatbelt_usable(sb_bin: str) -> bool:
    try:
        cp = subprocess.run(
            [sb_bin, "-p", "(version 1)(allow default)", "/usr/bin/true"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=2.0,
        )
        return cp.returncode == 0
    except Exception:
        return False


def detect_capabilities() -> dict[str, object]:
    sys_name = platform.system()
    bwrap = shutil.which("bwrap")
    sb = shutil.which("sandbox-exec")
    ll_abi = probe_landlock_abi()
    return {
        "os": sys_name,
        "bwrap": bwrap if (bwrap and _bwrap_usable(bwrap)) else None,
        "landlock_abi": ll_abi,
        "macos_seatbelt": sb if (sys_name == "Darwin" and sb and _seatbelt_usable(sb)) else None,
    }


def _prepare_ephemeral_home() -> str:
    root = tempfile.mkdtemp(prefix="procbox-")
    os.chmod(root, 0o700)
    for sub in ("tmp", ".config", ".cache"):
        os.makedirs(os.path.join(root, sub), mode=0o700, exist_ok=True)
    return root


def _kill_process_group(pid: int) -> None:
    try:
        os.killpg(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except PermissionError:
        try:
            os.kill(pid, signal.SIGKILL)
        except Exception:
            pass


def run_sandboxed(argv: list[str], policy: SandboxPolicy | None = None) -> SandboxResult:
    if not argv:
        raise ValueError("argv must contain at least one command")
    pol = policy or SandboxPolicy()
    if not math.isfinite(pol.timeout_sec) or pol.timeout_sec <= 0:
        raise ValueError(f"timeout_sec must be a positive finite number, got {pol.timeout_sec}")
    cwd_abs = str(pathlib.Path(pol.cwd).resolve())
    ephemeral_home = _prepare_ephemeral_home()
    proxy: DomainAllowlistProxy | None = None

    try:
        proxy_url: str | None = None
        if pol.allowed_domains and not pol.allow_network:
            proxy = DomainAllowlistProxy(pol.allowed_domains)
            proxy_url = proxy.start()

        env = scrub_environment(None, ephemeral_home, pol.pass_env, proxy_url=proxy_url)
        caps = detect_capabilities()

        sys_reads = ["/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc", "/opt", cwd_abs, ephemeral_home] + [
            str(pathlib.Path(p).resolve()) for p in pol.allow_read
        ]
        sys_writes = [ephemeral_home, "/dev/null"] + [str(pathlib.Path(p).resolve()) for p in pol.allow_write]

        if caps["macos_seatbelt"]:
            profile = build_macos_seatbelt_profile(pol, ephemeral_home)
            cmd = [str(caps["macos_seatbelt"]), "-p", profile, *argv]
            backend = "macos-seatbelt"
            preexec = make_preexec_confinement(
                read_paths=sys_reads,
                write_paths=sys_writes,
                max_memory_mb=pol.max_memory_mb,
                max_procs=pol.max_procs,
                enable_landlock=False,
            )
        elif caps["bwrap"]:
            cmd = build_bwrap_args(str(caps["bwrap"]), pol, ephemeral_home, argv)
            backend = "linux-bwrap"
            preexec = make_preexec_confinement(
                read_paths=sys_reads,
                write_paths=sys_writes,
                max_memory_mb=pol.max_memory_mb,
                max_procs=pol.max_procs,
                enable_landlock=False,
            )
        else:
            cmd = list(argv)
            raw_abi = caps["landlock_abi"]
            ll_abi = raw_abi if isinstance(raw_abi, int) else 0
            backend = f"linux-landlock-v{ll_abi}" if ll_abi > 0 else "posix-rlimit-isolated-home"
            preexec = make_preexec_confinement(
                read_paths=sys_reads,
                write_paths=sys_writes,
                max_memory_mb=pol.max_memory_mb,
                max_procs=pol.max_procs,
                enable_landlock=(ll_abi > 0),
            )

        proc = subprocess.Popen(
            cmd,
            cwd=cwd_abs,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            preexec_fn=preexec,
        )
        timed_out = False
        try:
            out, err = proc.communicate(timeout=pol.timeout_sec)
            rc = proc.returncode
        except subprocess.TimeoutExpired:
            timed_out = True
            _kill_process_group(proc.pid)
            out, err = proc.communicate()
            rc = -signal.SIGKILL

        return SandboxResult(
            returncode=rc,
            stdout=out,
            stderr=err,
            timed_out=timed_out,
            backend_used=backend,
        )
    finally:
        if proxy is not None:
            proxy.close()
        shutil.rmtree(ephemeral_home, ignore_errors=True)


async def run_sandboxed_async(argv: list[str], policy: SandboxPolicy | None = None) -> SandboxResult:
    return await asyncio.to_thread(run_sandboxed, argv, policy)
