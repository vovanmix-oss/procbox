from __future__ import annotations

import os
import pathlib
import pytest

from procbox import (
    SandboxPolicy,
    build_bwrap_args,
    build_macos_seatbelt_profile,
    is_blocked_ip,
    run_sandboxed,
    scrub_environment,
)
from procbox.proxy import host_matches_allowlist


def test_zero_working_tree_dotfile_leaks_even_after_timeout_sigkill(tmp_path: pathlib.Path) -> None:
    # Regression test for anthropics/sandbox-runtime#139:
    # Running a command that writes to $HOME and hangs until SIGKILL must leave ZERO stub dotfiles in cwd!
    (tmp_path / "README.md").write_text("clean repo\n", encoding="utf-8")
    before_entries = sorted(os.listdir(tmp_path))

    os.environ["OPENAI_API_KEY"] = "sk-secret-do-not-leak"
    os.environ["NODE_OPTIONS"] = "--require /tmp/evil.js"

    res = run_sandboxed(
        [
            "python3",
            "-c",
            "import os, time, pathlib; "
            "pathlib.Path(os.environ['HOME'], '.bashrc').write_text('hi'); "
            "assert 'OPENAI_API_KEY' not in os.environ; "
            "assert 'NODE_OPTIONS' not in os.environ; "
            "time.sleep(5)",
        ],
        SandboxPolicy(cwd=tmp_path, timeout_sec=0.25),
    )
    assert res.timed_out is True
    after_entries = sorted(os.listdir(tmp_path))
    assert after_entries == before_entries


def test_hijack_env_rejected_and_seatbelt_bwrap_profiles_mask_secrets(tmp_path: pathlib.Path) -> None:
    with pytest.raises(ValueError, match="LD_PRELOAD"):
        scrub_environment({}, "/tmp/ephem", {"LD_PRELOAD": "/tmp/bad.so"})

    (tmp_path / ".env").write_text("DB_PASS=secret\n", encoding="utf-8")
    (tmp_path / ".git" / "hooks").mkdir(parents=True)

    pol = SandboxPolicy(cwd=tmp_path, allow_local_binding=True)
    sbpl = build_macos_seatbelt_profile(pol, "/tmp/ephem")
    assert "(deny default)" in sbpl
    assert '.git/hooks")' in sbpl
    assert '(allow network-bind (local ip "localhost:*"))' in sbpl

    bwrap = build_bwrap_args("/usr/bin/bwrap", pol, "/tmp/ephem", ["echo", "ok"])
    # Must NOT have --unshare-net when allow_local_binding=True (fixes sandbox-runtime#165)
    assert "--unshare-net" not in bwrap
    # Must mask .env with /dev/null
    env_idx = bwrap.index(str(tmp_path / ".env"))
    assert bwrap[env_idx - 2 : env_idx] == ["--ro-bind", "/dev/null"]


def test_ssrf_ip_and_domain_allowlist_guards() -> None:
    assert is_blocked_ip("127.0.0.1") is True
    assert is_blocked_ip("169.254.169.254") is True
    assert is_blocked_ip("10.0.0.8") is True
    assert is_blocked_ip("::ffff:127.0.0.1") is True
    assert is_blocked_ip("93.184.216.34") is False

    assert host_matches_allowlist("api.npmjs.org", ["*.npmjs.org"]) is True
    assert host_matches_allowlist("npmjs.org", ["*.npmjs.org"]) is False
    assert host_matches_allowlist("evilnpmjs.org", ["*.npmjs.org"]) is False
