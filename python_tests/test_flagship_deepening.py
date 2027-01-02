from __future__ import annotations

import asyncio
import json
import os
import pathlib

import pytest
from hypothesis import given, settings, strategies as st

import procbox
from procbox import (
    IsolationAuditReport,
    SandboxPolicy,
    audit_isolation,
    build_bwrap_args,
    build_macos_seatbelt_profile,
    build_synthetic_passwd,
    run_sandboxed_async,
)
from procbox.cli import run_cli


def test_version_and_synthetic_passwd_builder(tmp_path: pathlib.Path) -> None:
    assert procbox.__version__ == "0.1.2"

    pw, gr = build_synthetic_passwd(uid=1001, gid=1002, ephemeral_home="/tmp/pb-home")
    pw_lines = [ln for ln in pw.splitlines() if ln.strip()]
    gr_lines = [ln for ln in gr.splitlines() if ln.strip()]
    assert len(pw_lines) == 3
    assert len(gr_lines) == 3
    assert "sandbox:x:1001:1002:procbox:/tmp/pb-home:/bin/sh" in pw_lines
    assert "sandbox:x:1002:" in gr_lines

    pw_root, gr_root = build_synthetic_passwd(uid=0, gid=0, ephemeral_home="/tmp/root-home")
    assert len([ln for ln in pw_root.splitlines() if ln.strip()]) == 2
    assert len([ln for ln in gr_root.splitlines() if ln.strip()]) == 2
    assert "root:x:0:0:root:/tmp/root-home:/bin/sh" in pw_root

    ephem = tmp_path / "ephem"
    (ephem / "etc").mkdir(parents=True)
    (ephem / "etc" / "passwd").write_text(pw, encoding="utf-8")
    (ephem / "etc" / "group").write_text(gr, encoding="utf-8")

    bw = build_bwrap_args("/usr/bin/bwrap", SandboxPolicy(cwd=tmp_path), str(ephem), ["id"])
    pw_idx = bw.index("/etc/passwd")
    gr_idx = bw.index("/etc/group")
    assert bw[pw_idx - 2 : pw_idx] == ["--ro-bind", str(ephem / "etc" / "passwd")]
    assert bw[gr_idx - 2 : gr_idx] == ["--ro-bind", str(ephem / "etc" / "group")]

    bw_no_pw = build_bwrap_args(
        "/usr/bin/bwrap",
        SandboxPolicy(cwd=tmp_path, synthesize_passwd=False),
        str(ephem),
        ["id"],
    )
    assert "/etc/passwd" not in bw_no_pw

    sb = build_macos_seatbelt_profile(SandboxPolicy(cwd=tmp_path), str(ephem))
    assert "(allow process-info* (target self))" in sb


def test_audit_isolation_and_cli_self_test(tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]) -> None:
    report = audit_isolation(cwd=tmp_path)
    assert isinstance(report, IsolationAuditReport)
    assert report.passed is True
    assert len(report.probes) == 5
    probe_ids = [p.probe_id for p in report.probes]
    assert probe_ids == [
        "srt139_sigkill_zero_dotfile_leak",
        "env_secret_and_hijack_scrub",
        "srt160_proc_sibling_isolation",
        "srt742_synthetic_passwd_shield",
        "dotenv_and_git_hooks_shield",
    ]
    assert all(p.passed for p in report.probes)

    rc_json = run_cli(["--self-test", "--json"])
    assert rc_json == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["passed"] is True
    assert len(payload["probes"]) == 5

    rc_txt = run_cli(["--self-test"])
    assert rc_txt == 0
    txt = capsys.readouterr().out
    assert "procbox isolation self-test: PASSED" in txt
    assert "[PASS] srt139_sigkill_zero_dotfile_leak" in txt


def test_async_runner_via_asyncio_run(tmp_path: pathlib.Path) -> None:
    res = asyncio.run(
        run_sandboxed_async(["python3", "-c", "import os; print(os.getuid())"], SandboxPolicy(cwd=tmp_path))
    )
    assert res.returncode == 0
    assert int(res.stdout.strip()) == os.getuid()


@settings(max_examples=80, deadline=None)
@given(
    uid=st.integers(min_value=0, max_value=2_000_000),
    gid=st.integers(min_value=0, max_value=2_000_000),
    home_seg=st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789_-:", min_size=1, max_size=24),
)
def test_hypothesis_synthetic_passwd_colon_and_uid_invariants(uid: int, gid: int, home_seg: str) -> None:
    pw, gr = build_synthetic_passwd(uid=uid, gid=gid, ephemeral_home=f"/tmp/{home_seg}")
    for line in pw.splitlines():
        fields = line.split(":")
        assert len(fields) == 7
    for line in gr.splitlines():
        fields = line.split(":")
        assert len(fields) == 4
    assert any(line.split(":")[2] == str(uid) for line in pw.splitlines())
