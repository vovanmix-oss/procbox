from __future__ import annotations

import ctypes
import os
import platform
import resource
from typing import Callable

# Linux Landlock syscall numbers (x86_64 and aarch64 share 444, 445, 446!)
SYS_LANDLOCK_CREATE_RULESET = 444
SYS_LANDLOCK_ADD_RULE = 445
SYS_LANDLOCK_RESTRICT_SELF = 446

LANDLOCK_CREATE_RULESET_VERSION = 1 << 0
LANDLOCK_RULE_PATH_BENEATH = 1

# ABI v1 FS access rights (bits 0..12)
LANDLOCK_ACCESS_FS_READ_ALL = (1 << 0) | (1 << 2) | (1 << 3)
LANDLOCK_ACCESS_FS_WRITE_ALL = (
    (1 << 1)
    | (1 << 4)
    | (1 << 5)
    | (1 << 6)
    | (1 << 7)
    | (1 << 8)
    | (1 << 9)
    | (1 << 10)
    | (1 << 11)
    | (1 << 12)
)
PR_SET_NO_NEW_PRIVS = 38


class _LandlockRulesetAttr(ctypes.Structure):
    _fields_ = [("handled_access_fs", ctypes.c_uint64)]


class _LandlockPathBeneathAttr(ctypes.Structure):
    _pack_ = 1
    _fields_ = [
        ("allowed_access", ctypes.c_uint64),
        ("parent_fd", ctypes.c_int32),
    ]


def probe_landlock_abi() -> int:
    if platform.system() != "Linux" or platform.machine() not in ("x86_64", "aarch64", "arm64"):
        return 0
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        syscall = libc.syscall
        syscall.restype = ctypes.c_long
        ver = syscall(
            ctypes.c_long(SYS_LANDLOCK_CREATE_RULESET),
            ctypes.c_void_p(None),
            ctypes.c_size_t(0),
            ctypes.c_uint32(LANDLOCK_CREATE_RULESET_VERSION),
        )
        return int(ver) if ver > 0 else 0
    except Exception:
        return 0


def make_preexec_confinement(
    *,
    read_paths: list[str],
    write_paths: list[str],
    max_memory_mb: int,
    max_procs: int,
    enable_landlock: bool = True,
) -> Callable[[], None]:
    """Child preexec_fn applying setsid(), RLIMITs, NO_NEW_PRIVS, and Linux Landlock."""

    def _preexec() -> None:
        os.setsid()
        mem_bytes = max_memory_mb * 1024 * 1024
        try:
            resource.setrlimit(resource.RLIMIT_AS, (mem_bytes, mem_bytes))
        except Exception:
            pass
        try:
            fsize = 256 * 1024 * 1024
            resource.setrlimit(resource.RLIMIT_FSIZE, (fsize, fsize))
        except Exception:
            pass
        if max_procs > 0 and hasattr(resource, "RLIMIT_NPROC"):
            try:
                resource.setrlimit(resource.RLIMIT_NPROC, (max_procs, max_procs))
            except Exception:
                pass
        if platform.system() != "Linux":
            return

        try:
            libc = ctypes.CDLL(None, use_errno=True)
            libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
            if not enable_landlock:
                return
            syscall = libc.syscall
            syscall.restype = ctypes.c_long

            attr = _LandlockRulesetAttr(
                handled_access_fs=LANDLOCK_ACCESS_FS_READ_ALL | LANDLOCK_ACCESS_FS_WRITE_ALL
            )
            ruleset_fd = syscall(
                ctypes.c_long(SYS_LANDLOCK_CREATE_RULESET),
                ctypes.byref(attr),
                ctypes.c_size_t(ctypes.sizeof(attr)),
                ctypes.c_uint32(0),
            )
            if ruleset_fd < 0:
                return

            O_PATH = getattr(os, "O_PATH", 0o10000000)

            def _allow_path(p: str, rights: int) -> None:
                if not os.path.exists(p):
                    return
                fd = os.open(p, O_PATH | os.O_CLOEXEC)
                try:
                    pb = _LandlockPathBeneathAttr(allowed_access=rights, parent_fd=fd)
                    syscall(
                        ctypes.c_long(SYS_LANDLOCK_ADD_RULE),
                        ctypes.c_int(ruleset_fd),
                        ctypes.c_int(LANDLOCK_RULE_PATH_BENEATH),
                        ctypes.byref(pb),
                        ctypes.c_uint32(0),
                    )
                finally:
                    os.close(fd)

            for rp in read_paths:
                _allow_path(rp, LANDLOCK_ACCESS_FS_READ_ALL)
            for wp in write_paths:
                _allow_path(wp, LANDLOCK_ACCESS_FS_READ_ALL | LANDLOCK_ACCESS_FS_WRITE_ALL)

            syscall(ctypes.c_long(SYS_LANDLOCK_RESTRICT_SELF), ctypes.c_int(ruleset_fd), ctypes.c_uint32(0))
            os.close(ruleset_fd)
        except Exception:
            pass

    return _preexec
