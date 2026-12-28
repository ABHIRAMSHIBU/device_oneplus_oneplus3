#!/usr/bin/env python3
"""Expand the legacy Qualcomm client's seven Binder call frames for Android 12."""
import hashlib
import struct
import sys
from pathlib import Path

ORIGINAL = "7763d4b7abea8a5dc2d817f10edab0d7d40ab2437fe94461156bfc8d86922e4e"
PATCHED = "2782aa3b3aec9504b82af8a32eae83601a528dc3ac477343e49f040b720b855f"

# Each request and reply needs 120 bytes. Move the request up 16 bytes and
# the saved registers and frame pointer up 32, preserving frame-relative
# stack guards and the existing unwind information.
FRAMES = (
    (0xb99c, 0xba50, 272, 112),
    (0xbc08, 0xbd78, 320, 128),
    (0xbd78, 0xbe34, 272, 112),
    (0xbe34, 0xbef0, 272, 112),
    (0xbef0, 0xbfac, 272, 112),
    (0xbfac, 0xc080, 288, 112),
    (0xc080, 0xc130, 272, 112),
)

def patch(path):
    data = bytearray(path.read_bytes())
    digest = hashlib.sha256(data).hexdigest()
    if digest == PATCHED:
        return
    if digest != ORIGINAL:
        raise ValueError("Unsupported libperipheral_client.so version")
    for start, end, frame, request in FRAMES:
        for address in range(start, end, 4):
            offset = address - 0x3000  # First ELF load segment virtual address.
            word = struct.unpack_from("<I", data, offset)[0]
            opcode = word & 0xffc003e0
            if opcode in (0x910003e0, 0xd10003e0):  # ADD/SUB involving SP
                immediate = (word >> 10) & 4095
                register = word & 31
                if (register == 31 and immediate == frame) or (
                        register == 29 and immediate == frame - 16):
                    word += 32 << 10
                elif register in (0, 2) and immediate == request:
                    word += 16 << 10
            elif opcode in (0xa90003e0, 0xa94003e0):  # STP/LDP
                if ((word >> 15) & 127) * 8 >= 224:
                    word += 4 << 15
            elif opcode in (0xf90003e0, 0xf94003e0):  # STR/LDR
                if ((word >> 10) & 4095) * 8 >= 224:
                    word += 4 << 10
            struct.pack_into("<I", data, offset, word)
    if hashlib.sha256(data).hexdigest() != PATCHED:
        raise ValueError("Unexpected patched library hash")
    path.write_bytes(data)

if __name__ == "__main__":
    patch(Path(sys.argv[1]))
