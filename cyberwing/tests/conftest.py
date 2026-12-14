"""Pytest session setup — enforces Invariant 1 (zero network egress).

WP0 acceptance requires the suite to pass with all egress blocked except
localhost. Linux network namespaces (`unshare`) don't exist on macOS, so we
enforce the same guarantee in-process: monkeypatch `socket.socket.connect` to
reject any address that isn't loopback (127.0.0.1 / ::1 / localhost) or a unix
socket. A test that reaches the internet fails loudly instead of passing on a
capability the product forbids.
"""
import ipaddress
import socket

import pytest

_ALLOWED_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}


def _is_loopback(host: str) -> bool:
    if host in _ALLOWED_HOSTS:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


@pytest.fixture(scope="session", autouse=True)
def _block_network_egress():
    real_connect = socket.socket.connect
    real_connect_ex = socket.socket.connect_ex

    def guard(host) -> None:
        if isinstance(host, tuple):
            addr = str(host[0])
            if not _is_loopback(addr):
                raise OSError(
                    f"[OFFLINE-GUARD] Blocked non-localhost egress to {addr!r}. "
                    "Cyrex Invariant 1: zero network egress except localhost."
                )

    def patched_connect(self, address):
        guard(address)
        return real_connect(self, address)

    def patched_connect_ex(self, address):
        guard(address)
        return real_connect_ex(self, address)

    socket.socket.connect = patched_connect
    socket.socket.connect_ex = patched_connect_ex
    try:
        yield
    finally:
        socket.socket.connect = real_connect
        socket.socket.connect_ex = real_connect_ex
