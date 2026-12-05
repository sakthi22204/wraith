"""Localhost-only HTTP header-injecting proxy.

Secrets must not appear in tool argv or /proc cmdline. For HTTP targets, tools
can send requests through this proxy; the proxy injects configured headers and
forwards to the origin. It binds 127.0.0.1 on an ephemeral port, accepts only
local connections, and injects only the configured headers.

HTTPS CONNECT tunneling cannot inject headers into encrypted traffic. Callers
must use tool-native file/env/header-file mechanisms for HTTPS when available;
otherwise they should refuse rather than put secrets in argv.
"""
from __future__ import annotations

import asyncio
from typing import Dict, Iterable, Optional, Tuple
from urllib.parse import urlsplit


class HeaderInjectingProxy:
    def __init__(self, headers: Dict[str, str], bind_host: str = "127.0.0.1",
                 allowed_peers: Optional[Iterable[str]] = None):
        # Normalize to strings; drop CRLF to prevent header injection into proxy stream.
        self.headers = {}
        for k, v in (headers or {}).items():
            if not k or v is None:
                continue
            ks = str(k).replace("\r", "").replace("\n", "")
            vs = str(v).replace("\r", "").replace("\n", "")
            if ":" in ks or not ks:
                continue
            self.headers[ks] = vs
        self.bind_host = bind_host
        self.allowed_peers = set(allowed_peers or ())
        self._server: Optional[asyncio.AbstractServer] = None
        self.port: Optional[int] = None

    async def start(self) -> "HeaderInjectingProxy":
        self._server = await asyncio.start_server(self._handle, self.bind_host, 0)
        sock = self._server.sockets[0]
        self.port = int(sock.getsockname()[1])
        return self

    async def close(self) -> None:
        if self._server is not None:
            self._server.close()
            try:
                await self._server.wait_closed()
            except Exception:
                pass
            self._server = None

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    async def __aenter__(self):
        await self.start()
        return self

    async def __aexit__(self, exc_type, exc, tb):
        await self.close()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            if self.allowed_peers:
                peer = writer.get_extra_info("peername")
                if not peer or str(peer[0]) not in self.allowed_peers:
                    return
            request_line = await asyncio.wait_for(reader.readline(), timeout=30)
            if not request_line:
                return
            parts = request_line.decode("latin1", errors="replace").rstrip("\r\n").split(" ")
            if len(parts) != 3:
                return
            method, target, version = parts[0].upper(), parts[1], parts[2]

            headers = await self._read_headers(reader)
            if method == "CONNECT":
                await self._handle_connect(target, reader, writer)
                return

            body = b""
            cl = headers.get("content-length")
            if cl is not None:
                try:
                    n = max(0, int(cl))
                except Exception:
                    n = 0
                if n:
                    body = await asyncio.wait_for(reader.readexactly(n), timeout=60)
            elif headers.get("transfer-encoding", "").lower() == "chunked":
                body = await self._read_chunked(reader)

            await self._forward_http(method, target, version, headers, body, writer)
        except Exception:
            pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def _read_headers(self, reader: asyncio.StreamReader) -> Dict[str, str]:
        headers: Dict[str, str] = {}
        while True:
            line = await asyncio.wait_for(reader.readline(), timeout=30)
            if line in (b"\r\n", b"\n", b""):
                break
            decoded = line.decode("latin1", errors="replace")
            if ":" in decoded:
                k, v = decoded.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        return headers

    async def _read_chunked(self, reader: asyncio.StreamReader) -> bytes:
        chunks = []
        while True:
            size_line = await asyncio.wait_for(reader.readline(), timeout=30)
            if not size_line:
                break
            size_str = size_line.split(b";", 1)[0].strip()
            try:
                size = int(size_str, 16)
            except Exception:
                break
            if size == 0:
                # consume trailers terminator
                while True:
                    line = await asyncio.wait_for(reader.readline(), timeout=30)
                    if line in (b"\r\n", b"\n", b""):
                        break
                break
            chunks.append(await asyncio.wait_for(reader.readexactly(size), timeout=60))
            await asyncio.wait_for(reader.readexactly(2), timeout=30)  # CRLF
        return b"".join(chunks)

    def _inject(self, headers: Dict[str, str]) -> Dict[str, str]:
        out = dict(headers)
        for k, v in self.headers.items():
            lk = k.lower()
            # Do not override Host; do override or set auth/cookie/custom headers.
            if lk == "host":
                continue
            out[lk] = v
        return out

    async def _forward_http(self, method: str, target: str, version: str, headers: Dict[str, str], body: bytes, writer: asyncio.StreamWriter) -> None:
        # Absolute-form proxy request: GET http://host/path HTTP/1.1
        if target.startswith("http://") or target.startswith("https://"):
            parsed = urlsplit(target)
            scheme = parsed.scheme
            host = parsed.hostname or ""
            port = parsed.port or (443 if scheme == "https" else 80)
            path = parsed.path or "/"
            if parsed.query:
                path += "?" + parsed.query
        else:
            host = headers.get("host", "")
            if ":" in host:
                h, p = host.rsplit(":", 1)
                try:
                    port = int(p)
                    host = h
                except Exception:
                    port = 80
            else:
                port = 80
            path = target
            scheme = "http"

        if scheme == "https":
            # Cannot inject into encrypted request.
            writer.write(b"HTTP/1.1 501 Not Implemented\r\nContent-Length: 0\r\n\r\n")
            await writer.drain()
            return

        out_headers = self._inject(headers)
        out_headers["host"] = f"{host}:{port}" if port not in (80, 443) else host
        out_headers["connection"] = "close"
        if body:
            out_headers["content-length"] = str(len(body))
            out_headers.pop("transfer-encoding", None)
        else:
            out_headers.pop("content-length", None)
            out_headers.pop("transfer-encoding", None)

        try:
            r, w = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=30)
        except Exception as e:
            msg = b"Bad Gateway"
            writer.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: " + str(len(msg)).encode() + b"\r\n\r\n" + msg)
            await writer.drain()
            return

        try:
            req = f"{method} {path} HTTP/1.1\r\n".encode("latin1")
            for k, v in out_headers.items():
                req += f"{k}: {v}\r\n".encode("latin1", errors="replace")
            req += b"\r\n"
            if body:
                req += body
            w.write(req)
            await w.drain()

            # Stream response back as-is.
            while True:
                chunk = await asyncio.wait_for(r.read(65536), timeout=60)
                if not chunk:
                    break
                writer.write(chunk)
                await writer.drain()
        finally:
            try:
                w.close()
                await w.wait_closed()
            except Exception:
                pass

    async def _handle_connect(self, target: str, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        # HTTPS CONNECT: cannot inject headers safely without MITM. Refuse explicitly.
        writer.write(b"HTTP/1.1 501 Not Implemented\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        await writer.drain()
