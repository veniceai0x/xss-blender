from __future__ import annotations

import ipaddress
import socket
import urllib.request
from urllib.parse import urljoin, urlparse


class ScopeError(ValueError):
    pass


def _validate_host(host: str) -> None:
    if host == "localhost":
        addresses = {
            item[4][0]
            for item in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        }
        if not addresses or any(
            not ipaddress.ip_address(address).is_loopback for address in addresses
        ):
            raise ScopeError("localhost does not resolve exclusively to loopback")
        return
    try:
        address = ipaddress.ip_address(host)
    except ValueError as error:
        raise ScopeError("Only localhost or loopback IP literals are allowed") from error
    if not address.is_loopback:
        raise ScopeError("Only loopback targets are allowed")


def ensure_loopback_url(url: str) -> None:
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"}:
        raise ScopeError("Only HTTP and HTTPS loopback URLs are allowed")
    if parsed.username is not None or parsed.password is not None:
        raise ScopeError("Credentials in URLs are not allowed")
    if not parsed.hostname:
        raise ScopeError("A target host is required")
    _validate_host(parsed.hostname)


class LoopbackRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urljoin(req.full_url, newurl)
        ensure_loopback_url(target)
        return super().redirect_request(req, fp, code, msg, headers, target)


class LoopbackHttpClient:
    def __init__(self, timeout: float = 10) -> None:
        self.timeout = timeout
        self.opener = urllib.request.build_opener(LoopbackRedirectHandler())

    def request(
        self,
        method: str,
        url: str,
        data: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, bytes]:
        ensure_loopback_url(url)
        request = urllib.request.Request(
            url,
            data=data,
            headers=headers or {},
            method=method,
        )
        with self.opener.open(request, timeout=self.timeout) as response:
            return response.status, response.read()
