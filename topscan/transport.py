# SPDX-FileCopyrightText: 2026 TopScan project contributors
# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

from dataclasses import dataclass
import secrets
import time
from typing import Protocol

from .protocol import NativeFrame, NativeFrameStream, encode_frame


class ByteTransport(Protocol):
    def open(self) -> None: ...
    def close(self) -> None: ...
    def write(self, data: bytes) -> None: ...
    def read(self, timeout: float) -> bytes: ...


@dataclass(frozen=True)
class Exchange:
    request: NativeFrame
    response: NativeFrame
    elapsed: float


class TopScanClient:
    """Sequential native-frame client over an injected byte transport."""

    def __init__(self, transport: ByteTransport, *, timeout: float = 5.0) -> None:
        if timeout <= 0:
            raise ValueError("timeout must be positive")
        self.transport = transport
        self.timeout = timeout
        self._stream = NativeFrameStream()
        self._open = False

    def open(self) -> None:
        if not self._open:
            self.transport.open()
            self._open = True

    def close(self) -> None:
        if self._open:
            self.transport.close()
            self._open = False

    def exchange(self, body: bytes, *, token: int | None = None) -> Exchange:
        if not self._open:
            raise RuntimeError("client is not open")
        body = bytearray(body)
        if len(body) < 8:
            raise ValueError("request body is too short")
        token = secrets.randbits(32) if token is None else token
        body[4:8] = token.to_bytes(4, "little")
        request_raw = encode_frame(body)
        request = NativeFrame(token, bytes(body), request_raw)
        started = time.monotonic()
        self.transport.write(request_raw)
        deadline = started + self.timeout
        while time.monotonic() < deadline:
            chunk = self.transport.read(max(0.0, deadline - time.monotonic()))
            if not chunk:
                continue
            for response in self._stream.feed(chunk):
                if response.token == token:
                    return Exchange(request, response, time.monotonic() - started)
        raise TimeoutError(f"no response for token 0x{token:08x}")

    def version(self) -> Exchange:
        return self.exchange(version_body())

    def identification(self) -> Exchange:
        return self.exchange(identification_body())


def version_body() -> bytes:
    return (20).to_bytes(4, "little") + b"\0" * 4 + b"\xff" * 4 + b"\0" * 4 + (0x0B).to_bytes(4, "little")

def identification_body() -> bytes:
    return (44).to_bytes(4, "little") + b"\0" * 4 + b"\xff" * 4 + b"\0" * 8 + b"J2534-1:ArtiDiag VCI" + b"\0" * 4
