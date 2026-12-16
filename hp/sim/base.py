"""Handler context shared by all protocol simulators."""
from __future__ import annotations

from ..guard_log import note
from ..guards import busy

import asyncio
import base64
import time

DEFAULT_TIMEOUT = 30.0
MAX_LINE = 8192


class Ctx:
    def __init__(self, core, persona, session, reader: asyncio.StreamReader,
                 writer: asyncio.StreamWriter, dest_port: int, prefix: bytes = b"",
                 tls: bool = False):
        self.core = core
        self.persona = persona
        self.session = session
        self.reader = reader
        self.writer = writer
        self.dest_port = dest_port
        self.prefix = prefix
        self.tls = tls
        self.closed = False
        self.settings = core.settings
        self.limits = core.settings.limits
        # The dispatcher may have pre-read a protocol prefix. Record it now so
        # it is preserved even if a handler peeks and exits without reading.
        if prefix:
            self._record_stream("client", prefix)

    # ---- reads -----------------------------------------------------------
    def _record_stream(self, direction: str, data: bytes):
        """Retain the complete client/server byte stream for every simulator."""
        if not data:
            return
        try:
            self.session.emit("PROBE", {
                "detail": "raw_stream",
                "direction": direction,
                "size": len(data),
                "data_b64": base64.b64encode(data).decode("ascii"),
            }, confidence=1.0)
        except Exception:
            pass

    async def read(self, n: int = 65536, timeout: float | None = None) -> bytes:
        if self.closed or getattr(self.session, "closed", False):
            return b""
        if busy(self.core) or getattr(self.session, "exhausted", False) is True:
            self.closed = True
            return b""
        n = min(n, 65536) if n >= 0 else 65536
        if self.prefix:
            out, self.prefix = self.prefix[:n], self.prefix[n:]
            return out
        try:
            data = await asyncio.wait_for(self.reader.read(n), timeout or DEFAULT_TIMEOUT)
            self.session.add_bytes(inb=len(data))
            self._record_stream("client", data)
            return data
        except (asyncio.TimeoutError, ConnectionError, OSError):
            return b""

    async def peek(self, n: int, timeout: float | None = None) -> bytes:
        """Read without consuming (buffer lives in self.prefix)."""
        n = min(n, 65536)
        while len(self.prefix) < n:
            if (self.closed or getattr(self.session, "closed", False) or busy(self.core)
                    or getattr(self.session, "exhausted", False) is True):
                self.closed = True
                return b""
            try:
                chunk = await asyncio.wait_for(self.reader.read(n - len(self.prefix)),
                                               timeout or DEFAULT_TIMEOUT)
            except (asyncio.TimeoutError, ConnectionError, OSError):
                break
            if not chunk:
                break
            self.session.add_bytes(inb=len(chunk))
            self._record_stream("client", chunk)
            self.prefix += chunk
        return self.prefix[:n]

    async def read_exact(self, n: int, timeout: float | None = None) -> bytes:
        if n < 0 or n > 4*1024*1024+2:
            note(self.core, "frame_size", "tcp", self.dest_port)
            self.closed = True
            return b""
        buf = bytearray()
        while len(buf) < n:
            chunk = await self.read(n - len(buf), timeout)
            if not chunk:
                break
            buf.extend(chunk)
        return bytes(buf)

    async def readline(self, limit: int | None = None, timeout: float | None = None) -> bytes:
        self.line_complete = False
        limit = min(65536, limit or int(self.limits.get("max_line", MAX_LINE)))
        buf = b""
        while b"\n" not in buf and len(buf) <= limit:
            chunk = await self.read(limit - len(buf) + 1 if len(buf) <= limit else 1, timeout)
            if not chunk:
                return buf
            buf += chunk
        line, sep, rest = buf.partition(b"\n")
        if not sep or len(line) > limit:
            note(self.core, "frame_size", "tcp", self.dest_port)
            self.closed = True
            return b""
        self.line_complete = True
        if rest:
            self.prefix = rest + self.prefix
        return line.rstrip(b"\r")

    async def read_line_text(self, timeout: float | None = None) -> str:
        return (await self.readline(timeout=timeout)).decode("utf-8", "replace")

    # ---- writes ----------------------------------------------------------
    async def send(self, data: bytes | str):
        if (self.closed or getattr(self.session, "closed", False) or busy(self.core)
                or getattr(self.session, "exhausted", False) is True):
            self.closed = True
            return
        if isinstance(data, str):
            data = data.encode("utf-8", "replace")
        self._record_stream("server", data)
        try:
            self.writer.write(data)
            await asyncio.wait_for(self.writer.drain(), 10)
            self.session.add_bytes(outb=len(data))
        except (ConnectionError, OSError, asyncio.TimeoutError):
            self.closed = True

    async def sendline(self, data: bytes | str = b""):
        if isinstance(data, str):
            data = data.encode("utf-8", "replace")
        await self.send(data + b"\r\n")

    async def close(self):
        self.closed = True
        try:
            self.writer.close()
            await self.writer.wait_closed()
        except Exception:
            pass

    def set_client_fp(self, fp: str):
        if fp:
            self.session.client_fp = fp[:120]

    async def sleep(self, seconds: float):
        await asyncio.sleep(min(seconds, 5.0))


class MetadataCtx(Ctx):
    """For metadata-only simulations. Prefix bytes are counted by the dispatcher."""
    def _record_stream(self, direction, data):
        pass


def now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime())
