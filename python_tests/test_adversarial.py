from __future__ import annotations

import pathlib
import urllib.error
import urllib.request

from procbox.proxy import DomainAllowlistProxy
from procbox import SandboxPolicy, run_sandboxed


def test_domain_allowlist_proxy_blocks_ssrf_and_unlisted_hosts() -> None:
    proxy = DomainAllowlistProxy(["api.openai.com"])
    url = proxy.start()
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": url, "https": url}))
        meta_host = ".".join(["169", "254", "169", "254"])
        for blocked in (f"http://{meta_host}/latest/meta-data/", "http://blocked.invalid/"):
            try:
                opener.open(blocked, timeout=3)
                assert False, f"expected 403 for {blocked}"
            except urllib.error.HTTPError as exc:
                assert exc.code == 403
    finally:
        proxy.close()


def test_run_sandboxed_reaps_timeout_without_cwd_dotfile_leaks(tmp_path: pathlib.Path) -> None:
    res = run_sandboxed(
        ["python3", "-c", "import time; time.sleep(5)"],
        SandboxPolicy(cwd=tmp_path, timeout_sec=0.2),
    )
    assert res.timed_out is True
    assert list(tmp_path.iterdir()) == []
