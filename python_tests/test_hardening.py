from __future__ import annotations

import json
import math
import pathlib
import socket

import pytest
from hypothesis import given, settings, strategies as st

from procbox.cli import run_cli
from procbox.policy import SandboxPolicy, build_bwrap_args, build_macos_seatbelt_profile, scrub_environment
from procbox.proxy import DomainAllowlistProxy, host_matches_allowlist, is_blocked_ip
from procbox.runner import run_sandboxed


def test_runner_validates_argv_and_timeout() -> None:
    with pytest.raises(ValueError, match="at least one command"):
        run_sandboxed([])
    with pytest.raises(ValueError, match="timeout_sec"):
        run_sandboxed(["true"], SandboxPolicy(timeout_sec=0))
    with pytest.raises(ValueError, match="timeout_sec"):
        run_sandboxed(["true"], SandboxPolicy(timeout_sec=math.nan))


def test_proxy_rejects_malformed_connect_port() -> None:
    proxy = DomainAllowlistProxy(["example.com"])
    proxy.start()
    try:
        for bad_target in ("example.com:abc", "example.com:0", "example.com:99999"):
            with socket.create_connection(("127.0.0.1", proxy.port), timeout=2.0) as s:
                s.sendall(f"CONNECT {bad_target} HTTP/1.1\r\nHost: {bad_target}\r\n\r\n".encode("ascii"))
                resp = s.recv(1024)
                assert b"400 Bad Request" in resp
    finally:
        proxy.close()


def test_cli_json_and_parity_flags(tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert run_cli(["--probe"]) == 0
    probe_data = json.loads(capsys.readouterr().out)
    assert "os" in probe_data

    assert run_cli(["--json"]) == 2
    err_data = json.loads(capsys.readouterr().out)
    assert err_data["exitCode"] == 2

    assert run_cli(["--json", "--cwd", str(tmp_path), "--timeout", "0", "--", "true"]) == 2
    err_timeout = json.loads(capsys.readouterr().out)
    assert err_timeout["exitCode"] == 2

    assert run_cli(["--json", "--cwd", str(tmp_path), "--allow-read", str(tmp_path), "--allow-write", str(tmp_path), "--deny", str(tmp_path / "nope"), "--allow-local", "--no-protect-dotenv", "--no-protect-hooks", "--", "python3", "-c", "print('ok')"]) == 0
    out_json = json.loads(capsys.readouterr().out)
    assert out_json["stdout"].strip() == "ok"


def test_bwrap_and_seatbelt_policy_edges(tmp_path: pathlib.Path) -> None:
    (tmp_path / ".env").write_text("SECRET=1", encoding="utf-8")
    denied_dir = tmp_path / "secret_dir"
    denied_dir.mkdir()
    pol = SandboxPolicy(
        cwd=tmp_path,
        allow_read=[str(tmp_path)],
        allow_write=[str(tmp_path)],
        deny_paths=[str(denied_dir), str(tmp_path / ".env")],
        allowed_domains=["api.example.com"],
        allow_local_binding=True,
    )
    sb = build_macos_seatbelt_profile(pol, str(tmp_path / "home"))
    assert "localhost:*" in sb
    bw = build_bwrap_args("/usr/bin/bwrap", pol, str(tmp_path / "home"), ["true"])
    assert "--tmpfs" in bw
    assert "/dev/null" in bw
    assert "--unshare-net" not in bw
    env = scrub_environment({"OPENAI_API_KEY": "secret", "PATH": "/bin"}, str(tmp_path / "home"), proxy_url="http://127.0.0.1:8080")
    assert "OPENAI_API_KEY" not in env
    assert env["HTTPS_PROXY"] == "http://127.0.0.1:8080"


@settings(max_examples=120, deadline=None)
@given(
    sub=st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789-", min_size=1, max_size=12),
    octet=st.integers(min_value=0, max_value=255),
)
def test_hypothesis_allowlist_and_ssrf_ip_blocks(sub: str, octet: int) -> None:
    assert host_matches_allowlist(f"{sub}.example.com.", ["*.example.com"]) is True
    assert host_matches_allowlist("example.com", ["*.example.com"]) is False
    assert host_matches_allowlist(f"{sub}.evil.com", ["example.com"]) is False
    assert is_blocked_ip(f"10.0.0.{octet}") is True
    assert is_blocked_ip(f"169.254.169.{octet}") is True
    assert is_blocked_ip(f"::ffff:127.0.0.{octet}") is True
    assert is_blocked_ip("not-an-ip") is True
