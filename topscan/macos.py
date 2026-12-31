# SPDX-FileCopyrightText: 2026 TopScan project contributors
# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations
from dataclasses import dataclass
import os
import re
import select
import subprocess
from pathlib import Path

from .protocol import NativeFrame, parse_frame


@dataclass(frozen=True)
class VersionExchange:
    response: NativeFrame


class MacOSVersionClient:
    """Safe adapter for the verified Objective-C version utility.

    The utility accepts only a Bluetooth address and the established version
    operation; it cannot send arbitrary native or vehicle frames. This seam is
    intentionally version-only until diagnostic wire semantics are proven.
    """

    def __init__(self, address: str, *, utility: str | Path = "tools/rfcomm_version", timeout: float = 5.0) -> None:
        self.address = address
        self.utility = str(utility)
        self.timeout = timeout
        self._opened = False

    def open(self) -> None:
        self._opened = True

    def close(self) -> None:
        self._opened = False

    def version(self) -> VersionExchange:
        if not self._opened:
            raise RuntimeError("transport is not open")
        result = subprocess.run(
            [self.utility, self.address, str(self.timeout)],
            check=False,
            capture_output=True,
            text=True,
            timeout=self.timeout + 2,
        )
        output = result.stdout + result.stderr
        match = re.search(r"RX_FRAME .*?hex=([0-9a-f ]+)", output)
        if result.returncode or not match:
            raise RuntimeError(f"RFCOMM version query failed: {output[-500:]}")
        raw = bytes.fromhex(match.group(1))
        return VersionExchange(parse_frame(raw))

class MacOSRFCOMMTransport:
    """Persistent binary RFCOMM transport for TopScanClient.

    One bridge process owns one RFCOMM channel for the complete J2534 session.
    stdout is length-prefixed binary only; diagnostics stay on stderr.
    """

    def __init__(self, address: str, *, bridge: str | Path = "tools/rfcomm_bridge",
                 timeout: float = 5.0) -> None:
        if timeout <= 0:
            raise ValueError("timeout must be positive")
        self.address, self.bridge, self.timeout = address, str(bridge), timeout
        self._process: subprocess.Popen[bytes] | None = None

    def open(self) -> None:
        if self._process is not None:
            return
        self._process = subprocess.Popen(
            [self.bridge, self.address], stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        ready = self._read_exact(4, self.timeout)
        if ready != b"\0\0\0\0":
            self.close()
            raise OSError("RFCOMM bridge did not become ready")

    def close(self) -> None:
        process, self._process = self._process, None
        if process is None:
            return
        if process.stdin:
            process.stdin.close()
        try:
            process.wait(timeout=self.timeout)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()

    def write(self, data: bytes) -> None:
        if self._process is None or self._process.stdin is None:
            raise RuntimeError("RFCOMM transport is not open")
        self._process.stdin.write(len(data).to_bytes(4, "little") + data)
        self._process.stdin.flush()

    def read(self, timeout: float) -> bytes:
        if self._process is None or self._process.stdout is None:
            raise RuntimeError("RFCOMM transport is not open")
        if not select.select([self._process.stdout], [], [], timeout)[0]:
            return b""
        prefix = self._read_exact(4, timeout)
        length = int.from_bytes(prefix, "little")
        if length < 20 or length > 0x10000:
            raise OSError("RFCOMM bridge returned invalid frame length")
        return self._read_exact(length, timeout)
    def _read_exact(self, count: int, timeout: float) -> bytes:
        if count == 0:
            return b""
        assert self._process is not None and self._process.stdout is not None
        out = bytearray()
        while len(out) < count:
            if not select.select([self._process.stdout], [], [], timeout)[0]:
                raise TimeoutError("RFCOMM bridge read timed out")
            chunk = os.read(self._process.stdout.fileno(), count - len(out))
            if not chunk:
                raise OSError("RFCOMM bridge closed")
            out.extend(chunk)
        return bytes(out)
