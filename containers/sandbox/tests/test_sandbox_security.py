import asyncio
import pytest
import sys
import os

# Add sandbox/backend to sys.path so tests can import ssrf_guard and egress_proxy
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "backend")))

from ssrf_guard import _is_blocked_ip, _is_fast_path_blocked_hostname, is_target_allowed, resolve_validated_ip
from egress_proxy import start_egress_proxy


@pytest.mark.asyncio
async def test_ssrf_guard_blocked_ips():
    """Verify that private, loopback, reserved, and cloud metadata IPs are correctly blocked."""
    # Loopback
    assert _is_blocked_ip("127.0.0.1") is True
    assert _is_blocked_ip("::1") is True

    # RFC 1918 Private
    assert _is_blocked_ip("10.0.0.1") is True
    assert _is_blocked_ip("172.16.0.1") is True
    assert _is_blocked_ip("192.168.1.100") is True

    # Link-local / Cloud Metadata (169.254.169.254)
    assert _is_blocked_ip("169.254.169.254") is True
    assert _is_blocked_ip("fe80::1") is True

    # IPv4-mapped IPv6 private
    assert _is_blocked_ip("::ffff:127.0.0.1") is True
    assert _is_blocked_ip("::ffff:10.0.0.1") is True
    assert _is_blocked_ip("::ffff:169.254.169.254") is True

    # Public safe IPs
    assert _is_blocked_ip("8.8.8.8") is False
    assert _is_blocked_ip("1.1.1.1") is False


@pytest.mark.asyncio
async def test_ssrf_guard_fast_path_hostnames():
    """Verify fast path blocked hostnames."""
    assert _is_fast_path_blocked_hostname("localhost") is True
    assert _is_fast_path_blocked_hostname("::1") is True
    assert _is_fast_path_blocked_hostname("example.com") is False


@pytest.mark.asyncio
async def test_is_target_allowed():
    """Verify is_target_allowed blocks private targets and fast path hostnames."""
    assert await is_target_allowed("http://localhost:8000/foo") is False
    assert await is_target_allowed("http://127.0.0.1:8000/foo") is False
    assert await is_target_allowed("http://169.254.169.254/latest/meta-data/") is False
    assert await is_target_allowed("http://10.0.0.1/admin") is False
    assert await is_target_allowed("http://127.0.0.1/admin", allow_private_targets=True) is True


@pytest.mark.asyncio
async def test_resolve_validated_ip():
    """Verify resolve_validated_ip returns valid IP or None when blocked."""
    assert await resolve_validated_ip("localhost") is None
    assert await resolve_validated_ip("127.0.0.1") is None
    assert await resolve_validated_ip("169.254.169.254") is None


@pytest.mark.asyncio
async def test_egress_proxy_blocks_connect_to_private():
    """Verify egress proxy blocks CONNECT attempts to private or reserved IPs."""
    server = await start_egress_proxy(port=0)
    port = server.sockets[0].getsockname()[1]
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        # Attempt CONNECT to cloud metadata or private address
        writer.write(b"CONNECT 169.254.169.254:80 HTTP/1.1\r\nHost: 169.254.169.254:80\r\n\r\n")
        await writer.drain()
        response = await reader.read(1024)
        assert b"403 Forbidden" in response or b"Bad Gateway" in response or b"400 Bad Request" in response
        writer.close()
        await writer.wait_closed()
    finally:
        server.close()
        await server.wait_closed()


@pytest.mark.asyncio
async def test_egress_proxy_blocks_plain_http_to_private():
    """Verify egress proxy blocks plain HTTP requests targeting private/internal endpoints."""
    server = await start_egress_proxy(port=0)
    port = server.sockets[0].getsockname()[1]
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(b"GET http://10.0.0.1/admin HTTP/1.1\r\nHost: 10.0.0.1\r\n\r\n")
        await writer.drain()
        response = await reader.read(1024)
        assert b"403 Forbidden" in response or b"Bad Gateway" in response or b"400 Bad Request" in response
        writer.close()
        await writer.wait_closed()
    finally:
        server.close()
        await server.wait_closed()


@pytest.mark.asyncio
async def test_quic_and_websocket_ssrf_blocked():
    """Regression test ensuring synthetic HTTP/3 QUIC / WebSocket origins pointing to private IPs are blocked."""
    assert await is_target_allowed("https://10.0.0.1:443/quic-endpoint") is False
    assert await is_target_allowed("wss://127.0.0.1:8080/ws") is False
    assert await resolve_validated_ip("169.254.169.254") is None


@pytest.mark.asyncio
async def test_egress_proxy_handle_client_end_to_end():
    """Regression test specifically verifying egress_proxy imports cleanly and _handle_client executes properly."""
    import egress_proxy
    server = await egress_proxy.start_egress_proxy(port=0)
    port = server.sockets[0].getsockname()[1]
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(b"GET http://127.0.0.1:8000/test HTTP/1.1\r\nHost: 127.0.0.1:8000\r\n\r\n")
        await writer.drain()
        response = await reader.read(1024)
        assert b"403 Forbidden" in response or b"Bad Gateway" in response or b"400 Bad Request" in response
        writer.close()
        await writer.wait_closed()
    finally:
        server.close()
        await server.wait_closed()


@pytest.mark.asyncio
async def test_ssrf_guard_rejects_non_http_ws_schemes():
    for uri in ("file:///etc/passwd", "ftp://8.8.8.8/pub", "gopher://8.8.8.8:6379/_INFO", "javascript:alert(1)"):
        assert await is_target_allowed(uri) is False
        assert await is_target_allowed(uri, allow_private_targets=True) is False


@pytest.mark.asyncio
async def test_egress_proxy_ipv6_parsing_port_allowlist_header_cap_and_proxy_strip():
    import egress_proxy

    assert egress_proxy._parse_connect_target("[2001:db8::1]:443") == ("2001:db8::1", 443)
    assert egress_proxy._parse_connect_target("[::1]") == ("::1", 443)
    assert egress_proxy._strip_proxy_headers([b"Host: a.com\r\n", b"Proxy-Authorization: secret\r\n"]) == b"Host: a.com\r\n"

    server = await egress_proxy.start_egress_proxy(port=0)
    port = server.sockets[0].getsockname()[1]
    try:
        # 1. Bracketed IPv6 loopback must parse cleanly and return 403
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(b"CONNECT [::1]:443 HTTP/1.1\r\nHost: [::1]:443\r\n\r\n")
        await writer.drain()
        assert b"403 Forbidden" in await reader.read(1024)
        writer.close()
        await writer.wait_closed()

        # 2. Disallowed CONNECT port 25 -> 403
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(b"CONNECT 8.8.8.8:25 HTTP/1.1\r\nHost: 8.8.8.8:25\r\n\r\n")
        await writer.drain()
        assert b"403 Forbidden" in await reader.read(1024)
        writer.close()
        await writer.wait_closed()

        # 3. Oversized headers -> 431
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(b"GET http://8.8.8.8/ HTTP/1.1\r\n")
        for idx in range(110):
            writer.write(f"X-Pad-{idx}: value\r\n".encode())
        writer.write(b"\r\n")
        await writer.drain()
        assert b"431 Request Header Fields Too Large" in await reader.read(1024)
        writer.close()
        await writer.wait_closed()
    finally:
        server.close()
        await server.wait_closed()


def test_egress_proxy_semaphore_works_across_fresh_event_loops():
    import egress_proxy

    async def spin_once():
        srv = await egress_proxy.start_egress_proxy(port=0)
        p = srv.sockets[0].getsockname()[1]
        r, w = await asyncio.open_connection("127.0.0.1", p)
        w.write(b"CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        await w.drain()
        resp = await r.read(1024)
        w.close()
        await w.wait_closed()
        srv.close()
        await srv.wait_closed()
        return resp

    assert b"403 Forbidden" in asyncio.run(spin_once())
    assert b"403 Forbidden" in asyncio.run(spin_once())


def test_sandbox_resource_caps_and_setup_host_firewall_script():
    from pathlib import Path

    scan_src = (
        Path(__file__).resolve().parents[1] / "backend" / "phishing_sandbox_scan.py"
    ).read_text(encoding="utf-8")
    assert "MAX_CUMULATIVE_DOWNLOAD_BYTES = 25 * 1024 * 1024" in scan_src
    assert "MAX_DOM_HTML_BYTES = 10 * 1024 * 1024" in scan_src
    assert '"service_workers": "block"' in scan_src
    assert "0o664" not in scan_src

    fw_src = (
        Path(__file__).resolve().parents[3] / "scripts" / "setup_host_firewall.sh"
    ).read_text(encoding="utf-8")
    assert "ip6tables" in fw_src
    assert "--sandbox-subnet" in fw_src
