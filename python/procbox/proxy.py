from __future__ import annotations

import ipaddress
import select
import socket
import threading
from urllib.parse import urlparse


def is_blocked_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def host_matches_allowlist(host: str, patterns: list[str]) -> bool:
    h = host.strip().lower().rstrip(".")
    for pat in patterns:
        p = pat.strip().lower().rstrip(".")
        if not p:
            continue
        if p.startswith("*."):
            suffix = p[1:]  # '.example.com'
            if h.endswith(suffix) and len(h) > len(suffix):
                return True
        elif h == p:
            return True
    return False


class DomainAllowlistProxy:
    """Zero-dependency loopback HTTP & HTTPS CONNECT proxy with DNS-rebinding / SSRF blocking."""

    def __init__(self, allowed_domains: list[str], *, block_private_ips: bool = True, allowed_ports: tuple[int, ...] = (80, 443)) -> None:
        self.allowed_domains = list(allowed_domains)
        self.block_private_ips = block_private_ips
        self.allowed_ports = set(allowed_ports)
        self._srv: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self.port: int = 0

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def start(self) -> str:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(32)
        srv.settimeout(0.2)
        self.port = srv.getsockname()[1]
        self._srv = srv
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()
        return self.url

    def close(self) -> None:
        self._stop.set()
        if self._srv is not None:
            try:
                self._srv.close()
            except Exception:
                pass
        if self._thread is not None:
            self._thread.join(timeout=1.0)

    def _resolve_and_verify(self, host: str, port: int) -> tuple[str, int] | None:
        if self.allowed_ports and port not in self.allowed_ports:
            return None
        if not host_matches_allowlist(host, self.allowed_domains):
            return None
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError:
            return None
        for _fam, _typ, _proto, _canon, sockaddr in infos:
            ip_str = str(sockaddr[0])
            if self.block_private_ips and is_blocked_ip(ip_str):
                return None
        return (str(infos[0][4][0]), port) if infos else None

    def _accept_loop(self) -> None:
        assert self._srv is not None
        while not self._stop.is_set():
            try:
                conn, _ = self._srv.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_client, args=(conn,), daemon=True).start()

    def _handle_client(self, client: socket.socket) -> None:
        with client:
            client.settimeout(5.0)
            try:
                data = b""
                while b"\r\n\r\n" not in data and len(data) < 65536:
                    chunk = client.recv(8192)
                    if not chunk:
                        break
                    data += chunk
                if not data:
                    return
                first_line = data.split(b"\r\n", 1)[0].decode("latin1")
                parts = first_line.split(" ")
                if len(parts) < 3:
                    return
                method, target = parts[0].upper(), parts[1]
                if method == "CONNECT":
                    if target.startswith("[") and "]" in target:
                        end_b = target.index("]")
                        host = target[1:end_b]
                        rest = target[end_b + 1 :]
                        port_s = rest[1:] if rest.startswith(":") else ""
                    else:
                        host, _, port_s = target.rpartition(":")
                        if not host:
                            host, port_s = target, ""
                    if port_s == "":
                        port = 443
                    elif not port_s.isdigit() or not (1 <= int(port_s) <= 65535):
                        client.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                        return
                    else:
                        port = int(port_s)
                    resolved = self._resolve_and_verify(host, port)
                    if resolved is None:
                        client.sendall(b"HTTP/1.1 403 Forbidden (Blocked by procbox policy)\r\n\r\n")
                        return
                    with socket.create_connection(resolved, timeout=5.0) as upstream:
                        client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        self._pump(client, upstream)
                else:
                    parsed = urlparse(target)
                    host = parsed.hostname or ""
                    port = parsed.port or 80
                    resolved = self._resolve_and_verify(host, port)
                    if resolved is None:
                        client.sendall(b"HTTP/1.1 403 Forbidden (Blocked by procbox policy)\r\nContent-Length: 0\r\n\r\n")
                        return
                    with socket.create_connection(resolved, timeout=5.0) as upstream:
                        upstream.sendall(data)
                        self._pump(client, upstream)
            except Exception:
                return

    def _pump(self, a: socket.socket, b: socket.socket) -> None:
        sockets = [a, b]
        while not self._stop.is_set():
            r, _, _ = select.select(sockets, [], [], 2.0)
            if not r:
                break
            for s in r:
                chunk = s.recv(16384)
                if not chunk:
                    return
                other = b if s is a else a
                other.sendall(chunk)
