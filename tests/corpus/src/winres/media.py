#!/usr/bin/env python3
"""Writes the files winres.rc and winres_lang.rc compile in (the winres family): an icon of two
images, a cursor, a bitmap and a WAVE sound, small and the same on every run.

Usage: media.py DIR
"""

import pathlib
import struct
import sys


def dib(width: int, height: int, bits: int, pixels: bytes, palette: bytes = b"") -> bytes:
    """A BITMAPINFOHEADER and what follows it. An icon's or cursor's height counts its AND mask too."""
    return struct.pack("<IiiHHIIiiII", 40, width, height, 1, bits, 0, len(pixels), 0, 0, 0, 0) + palette + pixels


def icon_image(size: int) -> bytes:
    """A 32-bit image with its AND mask, rows padded to four bytes."""
    xor = bytearray()
    for y in range(size):
        for x in range(size):
            xor += bytes((x * 255 // size, y * 255 // size, 0x80, 0xff))
    mask = bytes(((size + 31) // 32 * 4) * size)
    return dib(size, size * 2, 32, bytes(xor) + mask)


def group(kind: int, images: list[tuple[int, bytes, int, int]]) -> bytes:
    """An ICO (kind 1) or CUR (kind 2) file: the directory, then each image."""
    out = struct.pack("<HHH", 0, kind, len(images))
    offset = 6 + 16 * len(images)
    for size, data, planes_or_x, bits_or_y in images:
        out += struct.pack("<BBBBHHII", size % 256, size % 256, 0, 0, planes_or_x, bits_or_y, len(data), offset)
        offset += len(data)
    return out + b"".join(data for _, data, _, _ in images)


def cursor_image() -> bytes:
    """A 32x32 monochrome image: a black and white palette, then the XOR and AND masks."""
    xor = b"".join(struct.pack(">I", (0xffffffff >> y) & 0xffffffff) for y in range(32))
    mask = b"".join(struct.pack(">I", ~(0xffffffff >> y) & 0xffffffff) for y in range(32))
    return dib(32, 64, 1, xor + mask, palette=b"\x00\x00\x00\x00\xff\xff\xff\x00")


def bitmap() -> bytes:
    """An 8x8 24-bit BMP file."""
    rows = b"".join(bytes((x * 32, y * 32, 0x40)) for y in range(8) for x in range(8))
    info = dib(8, 8, 24, rows)
    return b"BM" + struct.pack("<IHHI", 14 + len(info), 0, 0, 14 + 40) + info


def wave() -> bytes:
    """A RIFF WAVE of 64 samples, 8-bit mono at 8 kHz."""
    samples = bytes((128 + (i % 16) * 8) % 256 for i in range(64))
    fmt = struct.pack("<HHIIHH", 1, 1, 8000, 8000, 1, 8)
    body = b"WAVE" + b"fmt " + struct.pack("<I", len(fmt)) + fmt + b"data" + struct.pack("<I", len(samples)) + samples
    return b"RIFF" + struct.pack("<I", len(body)) + body


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    out = pathlib.Path(sys.argv[1])
    (out / "icon.ico").write_bytes(group(1, [(16, icon_image(16), 1, 32), (32, icon_image(32), 1, 32)]))
    (out / "cursor.cur").write_bytes(group(2, [(32, cursor_image(), 4, 4)]))  # the hot spot at 4,4
    (out / "bitmap.bmp").write_bytes(bitmap())
    (out / "sound.wav").write_bytes(wave())
    return 0


if __name__ == "__main__":
    sys.exit(main())
