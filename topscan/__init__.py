# SPDX-FileCopyrightText: 2026 TopScan project contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Independent TopScan protocol components.

Live Bluetooth I/O remains macOS-specific; packet construction and decoding are
portable and safe to exercise offline.
"""

from .protocol import NativeFrame, NativeFrameStream, encode_frame
from .physical_lifecycle import PhysicalJ2534Backend

__all__ = ["NativeFrame", "NativeFrameStream", "encode_frame", "PhysicalJ2534Backend"]
