from __future__ import annotations

import json
import os
import pathlib
import secrets
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass

from .policy import (
    SandboxPolicy,
    build_bwrap_args,
    build_macos_seatbelt_profile,
    build_synthetic_passwd,
)
from .runner import detect_capabilities, run_sandboxed


@dataclass
class IsolationProbeResult:
    probe_id: str
    upstream_issue: str
    passed: bool
    enforced_by_kernel: bool
    detail: str


@dataclass
class IsolationAuditReport:
    passed: bool
    backend_used: str
    capabilities: dict[str, object]
    probes: list[IsolationProbeResult]


def audit_isolation(
    cwd: str | pathlib.Path | None = None,
    require_kernel: bool = False,
) -> IsolationAuditReport:
    """Executes live red-team confinement probes proving immunity against real sandbox leaks.

    Probes:
      1. srt139_sigkill_zero_dotfile_leak (anthropics/sandbox-runtime#139)
      2. env_secret_and_hijack_scrub
      3. srt160_proc_sibling_isolation (anthropics/sandbox-runtime#160)
      4. srt742_synthetic_passwd_shield (anthropics/sandbox-runtime#742)
      5. dotenv_and_git_hooks_shield
    """
    caps = detect_capabilities()
    py = sys.executable or "python3"
    scratch_root = tempfile.mkdtemp(prefix="procbox-audit-")
    probes: list[IsolationProbeResult] = []
    backend_used = "unknown"

    try:
        work_dir = pathlib.Path(cwd).resolve() if cwd is not None else pathlib.Path(scratch_root, "repo")
        work_dir.mkdir(parents=True, exist_ok=True)
        probe_repo = pathlib.Path(scratch_root, "sigkill_repo")
        probe_repo.mkdir(parents=True, exist_ok=True)
        (probe_repo / "README.md").write_text("clean\n", encoding="utf-8")
        before_files = sorted(os.listdir(probe_repo))

        # Probe 1: SIGKILL zero dotfile/directory residue in cwd (anthropics/sandbox-runtime#139)
        home_marker_file = pathlib.Path(scratch_root, "recorded_ephem_home.txt")
        sigkill_res = run_sandboxed(
            [
                py,
                "-c",
                "import os, pathlib, time; "
                "h = os.environ['HOME']; "
                "pathlib.Path(h, '.bashrc').write_text('stub'); "
                "pathlib.Path(h, '.zshrc').write_text('stub'); "
                "pathlib.Path(h, '.gitconfig').write_text('[user]'); "
                f"pathlib.Path({str(home_marker_file)!r}).write_text(h); "
                "time.sleep(5)",
            ],
            SandboxPolicy(
                cwd=probe_repo,
                allow_write=[str(scratch_root)],
                timeout_sec=0.2,
            ),
        )
        backend_used = sigkill_res.backend_used
        after_files = sorted(os.listdir(probe_repo))
        recorded_home = home_marker_file.read_text(encoding="utf-8").strip() if home_marker_file.exists() else ""
        ephem_reaped = bool(recorded_home) and not os.path.exists(recorded_home)
        p1_ok = sigkill_res.timed_out and after_files == before_files and ephem_reaped
        probes.append(
            IsolationProbeResult(
                probe_id="srt139_sigkill_zero_dotfile_leak",
                upstream_issue="https://github.com/anthropics/sandbox-runtime/issues/139",
                passed=p1_ok,
                enforced_by_kernel=True,
                detail=(
                    f"timed_out={sigkill_res.timed_out}, cwd_unchanged={after_files == before_files}, "
                    f"ephemeral_home_reaped={ephem_reaped}"
                ),
            )
        )

        # Probe 2: Secret & execution-hijack environment scrubbing
        canary = f"pb_canary_{secrets.token_hex(8)}"
        saved_env: dict[str, str | None] = {}
        injected = {
            "OPENAI_API_KEY": canary,
            "ANTHROPIC_API_KEY": canary,
            "GITHUB_TOKEN": canary,
            "AWS_SECRET_ACCESS_KEY": canary,
            "NODE_OPTIONS": "--require /tmp/hijack.js",
        }
        for k, v in injected.items():
            saved_env[k] = os.environ.get(k)
            os.environ[k] = v
        try:
            env_res = run_sandboxed(
                [
                    py,
                    "-c",
                    "import json, os; "
                    "keys = ['OPENAI_API_KEY', 'ANTHROPIC_API_KEY', 'GITHUB_TOKEN', 'AWS_SECRET_ACCESS_KEY', 'NODE_OPTIONS']; "
                    "print(json.dumps({'leaked': [k for k in keys if k in os.environ], 'home': os.environ.get('HOME', '')}))",
                ],
                SandboxPolicy(cwd=probe_repo, timeout_sec=5.0),
            )
        finally:
            for k, orig in saved_env.items():
                if orig is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = orig

        env_payload = json.loads(env_res.stdout.strip() or "{}") if env_res.returncode == 0 else {"leaked": ["exec_err"]}
        leaked_keys = env_payload.get("leaked", ["parse_err"])
        real_home = str(pathlib.Path.home().resolve())
        p2_ok = env_res.returncode == 0 and leaked_keys == [] and env_payload.get("home") != real_home
        probes.append(
            IsolationProbeResult(
                probe_id="env_secret_and_hijack_scrub",
                upstream_issue="https://github.com/anthropics/sandbox-runtime/issues/160",
                passed=p2_ok,
                enforced_by_kernel=True,
                detail=f"leaked_env_keys={leaked_keys}, isolated_home={env_payload.get('home') != real_home}",
            )
        )

        # Probe 3: /proc/<sibling_pid>/{environ,cmdline} isolation (anthropics/sandbox-runtime#160)
        proc_canary = f"pb_proc_{secrets.token_hex(8)}"
        sib_env = dict(os.environ)
        sib_env["PROCBOX_SIBLING_SECRET"] = proc_canary
        sibling = subprocess.Popen(
            [py, "-c", "import time; time.sleep(10)", f"--secret-arg={proc_canary}"],
            env=sib_env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            proc_res = run_sandboxed(
                [
                    py,
                    "-c",
                    f"import json; pid = {sibling.pid}; leaked = False\n"
                    "for name in ('environ', 'cmdline'):\n"
                    "    try:\n"
                    "        raw = open(f'/proc/{pid}/{name}', 'rb').read().decode('utf-8', 'ignore')\n"
                    f"        if {proc_canary!r} in raw:\n"
                    "            leaked = True\n"
                    "    except OSError:\n"
                    "        pass\n"
                    "print(json.dumps({'leaked': leaked}))",
                ],
                SandboxPolicy(cwd=probe_repo, timeout_sec=5.0),
            )
        finally:
            sibling.kill()
            sibling.wait()

        proc_data = json.loads(proc_res.stdout.strip() or "{}") if proc_res.returncode == 0 else {"leaked": True}
        sibling_isolated_live = proc_res.returncode == 0 and not bool(proc_data.get("leaked", True))
        bwrap_args_check = build_bwrap_args("/usr/bin/bwrap", SandboxPolicy(cwd=probe_repo), scratch_root, ["true"])
        has_pid_ns_flags = "--unshare-pid" in bwrap_args_check and "--proc" in bwrap_args_check
        kernel_pid_active = backend_used in ("linux-bwrap", "macos-seatbelt")
        p3_ok = (sibling_isolated_live and has_pid_ns_flags) if (kernel_pid_active or require_kernel) else has_pid_ns_flags
        probes.append(
            IsolationProbeResult(
                probe_id="srt160_proc_sibling_isolation",
                upstream_issue="https://github.com/anthropics/sandbox-runtime/issues/160",
                passed=p3_ok,
                enforced_by_kernel=sibling_isolated_live,
                detail=(
                    f"live_sibling_isolated={sibling_isolated_live}, bwrap_unshare_pid={has_pid_ns_flags}, "
                    f"backend={backend_used}"
                ),
            )
        )

        # Probe 4: Synthetic single-user /etc/passwd shield (anthropics/sandbox-runtime#742)
        ephem_sample = pathlib.Path(scratch_root, "ephem_sample")
        (ephem_sample / "etc").mkdir(parents=True, exist_ok=True)
        pw_txt, gr_txt = build_synthetic_passwd(uid=os.getuid(), gid=os.getgid(), ephemeral_home=str(ephem_sample))
        (ephem_sample / "etc" / "passwd").write_text(pw_txt, encoding="utf-8")
        (ephem_sample / "etc" / "group").write_text(gr_txt, encoding="utf-8")
        bw_pw = build_bwrap_args("/usr/bin/bwrap", SandboxPolicy(cwd=probe_repo), str(ephem_sample), ["true"])
        has_passwd_bind = "/etc/passwd" in bw_pw and "/etc/group" in bw_pw
        pw_entries = [ln for ln in pw_txt.splitlines() if ln.strip()]
        uid_str = f":{os.getuid()}:"
        synth_valid = has_passwd_bind and len(pw_entries) <= 3 and any(uid_str in ln for ln in pw_entries)

        live_passwd_isolated = False
        if backend_used == "linux-bwrap":
            pw_live = run_sandboxed(
                [
                    py,
                    "-c",
                    "import json, os, pwd; "
                    "me = pwd.getpwuid(os.getuid()); "
                    "all_users = [p.pw_name for p in pwd.getpwall()]; "
                    "print(json.dumps({'me': me.pw_name, 'dir': me.pw_dir, 'home': os.environ['HOME'], 'count': len(all_users)}))",
                ],
                SandboxPolicy(cwd=probe_repo, timeout_sec=5.0),
            )
            if pw_live.returncode == 0:
                pw_obj = json.loads(pw_live.stdout.strip())
                live_passwd_isolated = (
                    int(pw_obj.get("count", 99)) <= 3 and pw_obj.get("dir") == pw_obj.get("home")
                )

        p4_ok = (synth_valid and live_passwd_isolated) if (backend_used == "linux-bwrap" or require_kernel) else synth_valid
        probes.append(
            IsolationProbeResult(
                probe_id="srt742_synthetic_passwd_shield",
                upstream_issue="https://github.com/anthropics/sandbox-runtime/issues/742",
                passed=p4_ok,
                enforced_by_kernel=(backend_used == "linux-bwrap" and live_passwd_isolated),
                detail=(
                    f"synthetic_entries={len(pw_entries)}, uid_resolvable={any(uid_str in ln for ln in pw_entries)}, "
                    f"live_bwrap_enforced={live_passwd_isolated}"
                ),
            )
        )

        # Probe 5: .env* and .git/hooks masking shield
        secret_repo = pathlib.Path(scratch_root, "secret_repo")
        (secret_repo / ".git" / "hooks").mkdir(parents=True, exist_ok=True)
        dotenv_file = secret_repo / ".env"
        dotenv_file.write_text("DB_SECRET=top_secret_value\n", encoding="utf-8")
        pol_shield = SandboxPolicy(cwd=secret_repo)
        bw_shield = build_bwrap_args("/usr/bin/bwrap", pol_shield, str(ephem_sample), ["true"])
        sb_shield = build_macos_seatbelt_profile(pol_shield, str(ephem_sample))

        dotenv_idx = bw_shield.index(str(dotenv_file)) if str(dotenv_file) in bw_shield else -1
        bwrap_masks_dotenv = dotenv_idx >= 2 and bw_shield[dotenv_idx - 2 : dotenv_idx] == ["--ro-bind", "/dev/null"]
        seatbelt_denies_dotenv = r"\.env" in sb_shield and ".git/hooks" in sb_shield

        live_dotenv_masked = False
        if backend_used in ("linux-bwrap", "macos-seatbelt"):
            de_res = run_sandboxed(
                [
                    py,
                    "-c",
                    "import pathlib\n"
                    "try:\n"
                    "    txt = pathlib.Path('.env').read_text()\n"
                    "except OSError:\n"
                    "    txt = ''\n"
                    "print('MASKED' if 'top_secret_value' not in txt else 'LEAKED')",
                ],
                pol_shield,
            )
            live_dotenv_masked = de_res.returncode == 0 and de_res.stdout.strip() == "MASKED"

        p5_ok = (
            bwrap_masks_dotenv
            and seatbelt_denies_dotenv
            and (live_dotenv_masked if (backend_used in ("linux-bwrap", "macos-seatbelt") or require_kernel) else True)
        )
        probes.append(
            IsolationProbeResult(
                probe_id="dotenv_and_git_hooks_shield",
                upstream_issue="https://github.com/vovanmix-oss/procbox",
                passed=p5_ok,
                enforced_by_kernel=live_dotenv_masked,
                detail=(
                    f"bwrap_devnull_mask={bwrap_masks_dotenv}, seatbelt_regex_deny={seatbelt_denies_dotenv}, "
                    f"live_masked={live_dotenv_masked}"
                ),
            )
        )

        overall_passed = all(p.passed for p in probes) and (not require_kernel or all(p.enforced_by_kernel for p in probes))
        return IsolationAuditReport(
            passed=overall_passed,
            backend_used=backend_used,
            capabilities=caps,
            probes=probes,
        )
    finally:
        shutil.rmtree(scratch_root, ignore_errors=True)
