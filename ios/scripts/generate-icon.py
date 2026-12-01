#!/usr/bin/env python3
"""Generate an original opaque app icon using only the Python standard library."""
import math
from pathlib import Path
import struct
import zlib

SIZE = 1024

def rounded_rect(x, y, left, top, right, bottom, radius):
    dx = max(left + radius - x, 0, x - (right - radius))
    dy = max(top + radius - y, 0, y - (bottom - radius))
    return left <= x <= right and top <= y <= bottom and dx * dx + dy * dy <= radius * radius

def chunk(kind, data):
    return struct.pack('!I', len(data)) + kind + data + struct.pack('!I', zlib.crc32(kind + data) & 0xffffffff)

def generate():
    image = bytearray()
    for y in range(SIZE):
        image.append(0)
        for x in range(SIZE):
            glow = max(0.0, 1.0 - math.hypot(x - 240, y - 180) / 1000)
            color = (int(9 + 8 * glow), int(30 + 31 * glow), int(48 + 38 * glow))
            outer = rounded_rect(x, y, 174, 202, 850, 762, 140)
            inner = rounded_rect(x, y, 208, 236, 816, 728, 108)
            tail = 700 < y < 834 and 245 < x < 360 and x < 360 - (y - 700) * 0.72
            if (outer and not inner) or tail:
                color = (123, 231, 214)
            if (abs((x - 512) / 169) ** 0.68 + abs((y - 476) / 199) ** 0.68) <= 1:
                color = (212, 255, 247)
            image.extend(color)
    png = b'\x89PNG\r\n\x1a\n'
    png += chunk(b'IHDR', struct.pack('!IIBBBBB', SIZE, SIZE, 8, 2, 0, 0, 0))
    png += chunk(b'IDAT', zlib.compress(bytes(image), 9)) + chunk(b'IEND', b'')
    destination = Path(__file__).resolve().parents[1] / 'Resources/Assets.xcassets/AppIcon.appiconset/AppIcon.png'
    destination.write_bytes(png)
    print(destination)

if __name__ == '__main__':
    generate()
