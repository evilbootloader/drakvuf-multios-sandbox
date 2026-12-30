"""CAPE's hash of a program's icon, `pe.icon_fuzzy`: two programs with pictures that look alike have the same.

CAPE (parse_pe.py, `get_icon_info`) makes the largest icon 8 by 8 pixels,
those two colours, and hashes which of the two each pixel has. It leaves the
picture work to Pillow, which is not among this program's libraries. The steps
are done here as Pillow does them, to the last bit, since a hash is the same
or it is not: the reading of an icon (IcoImagePlugin, BmpImagePlugin), the
bilinear reduction in fixed point (Resample.c), the choice of two colours by
median cut (Quant.c). Compared with Pillow 13 on some thousand made-up icons of
every kind (2026-12-30), and the same for all but those higher than they are
wide, which Windows does not have; test_icon_hash.py keeps some of them with
Pillow's answers. The hashes that `mimics_icon` knows are CAPE's of 2015 and
after: one made with a Pillow of then need not be what CAPE gets today.

What an icon says of itself is the sample's word: sizes are bounded before
anything is read by them, and what is not whole has no hash.
"""
from __future__ import annotations

import hashlib
import struct
import zlib
from typing import List, NamedTuple, Optional, Tuple

ICON, GROUP_ICON = 3, 14        # RT_ICON, RT_GROUP_ICON
#: Windows draws none larger, and a group's entry has a byte for each side
MAX_SIDE = 256
MAX_ICONS = 256
SIDE = 8
_PNG = b"\x89PNG\r\n\x1a\n"
_SHIFT = 22                     # Resample.c, PRECISION_BITS
Pixel = Tuple[int, int, int, int]


class _Picture(NamedTuple):
    width: int
    height: int
    pixels: List[Pixel]         # rows from the top, red, green, blue, alpha
    nearest: bool = False       # Pillow does not mix the colours of a palette


def icon_fuzzy(pe) -> Optional[str]:
    """The hash of the largest icon of a pefile.PE; None where it has none, or none that can be read."""
    try:
        found = _largest(pe)
        picture = _read(*found) if found else None
        return hashlib.md5(bytes(_two_colours(_small(picture)))).hexdigest() if picture else None
    except (AttributeError, IndexError, ValueError, struct.error, zlib.error):
        return None


def _resources(pe, kind: int) -> list:
    root = getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None)
    return next((e.directory.entries for e in getattr(root, "entries", ()) if e.id == kind), [])


def _data(pe, entry) -> bytes:
    at = entry.directory.entries[0].data.struct
    return pe.get_data(at.OffsetToData, at.Size)


def _largest(pe) -> Optional[Tuple[bytes, int]]:
    """(image, bits a pixel) of the largest icon of the first group, the last of several."""
    groups = _resources(pe, GROUP_ICON)
    if not groups:
        return None
    group = _data(pe, groups[0])
    _, _, count = struct.unpack_from("<HHH", group)
    best, chosen = (0, 0, 0), None
    for i in range(min(count, MAX_ICONS)):
        width, height, _, _, _, bits, _, number = struct.unpack_from("<BBBBHHIH", group, 6 + 14 * i)
        if width >= best[0] and height >= best[1] and bits >= best[2]:
            best, chosen = (width, height, bits), number
    for entry in _resources(pe, ICON):
        if entry.id == chosen:
            return _data(pe, entry), best[2]
    return None


def _read(data: bytes, bits: int) -> Optional[_Picture]:
    return _read_png(data) if data[:8] == _PNG else _read_dib(data, bits)


def _read_dib(data: bytes, said: int) -> Optional[_Picture]:
    """The colours of a bitmap without its file header, bottom row first, and
    under them which pixels are drawn: a bit each, or, `said` 32, the fourth byte."""
    size, width, height, _, bits, packed = struct.unpack_from("<IiiHHI", data)
    height //= 2
    if not 0 < width <= MAX_SIDE or not 0 < height <= MAX_SIDE or packed or bits not in (1, 4, 8, 16, 24, 32) or size < 40:
        return None
    at, palette = size, []
    if bits <= 8:
        colours = struct.unpack_from("<I", data, 32)[0] or 1 << bits
        if colours > 256:
            return None
        palette = [(data[i + 2], data[i + 1], data[i]) for i in range(at, at + 4 * colours, 4)]
        at += 4 * colours
        palette += [(0, 0, 0)] * (256 - len(palette))
    stride = (width * bits + 31) // 32 * 4
    mask_stride = (width + 31) // 32 * 4
    mask = len(data) - mask_stride * height
    if at + stride * height > len(data) or mask < 0:
        return None
    pixels: List[Pixel] = []
    for y in range(height - 1, -1, -1):
        row = data[at + stride * y:at + stride * (y + 1)]
        if bits <= 8:
            each = 8 // bits
            line = [palette[row[x // each] >> (8 - bits * (x % each + 1)) & (1 << bits) - 1] for x in range(width)]
        elif bits == 16:
            values = struct.unpack_from(f"<{width}H", row)
            line = [tuple((v >> shift & 31) * 255 // 31 for shift in (10, 5, 0)) for v in values]
        else:
            step = bits // 8
            line = [(row[x + 2], row[x + 1], row[x]) for x in range(0, width * step, step)]
        if said == 32:
            # The fourth byte of each four of the picture, whatever it has a pixel
            alpha = data[at + 4 * width * y + 3:at + 4 * width * (y + 1):4]
        else:
            drawn = data[mask + mask_stride * y:mask + mask_stride * (y + 1)]
            alpha = [0 if drawn[x >> 3] >> (7 - x % 8) & 1 else 255 for x in range(width)]
        if len(alpha) < width:
            return None
        pixels += [(*colour, a) for colour, a in zip(line, alpha)]
    return _Picture(width, height, pixels)


def _read_png(data: bytes) -> Optional[_Picture]:
    at, packed, palette, header = 8, b"", b"", None
    while at + 8 <= len(data):
        size, kind = struct.unpack_from(">I4s", data, at)
        body = data[at + 8:at + 8 + size]
        at += size + 12
        if kind == b"IHDR":
            header = struct.unpack(">IIBBBBB", body)
        elif kind == b"PLTE":
            palette = body
        elif kind == b"IDAT":
            packed += body
        elif kind == b"IEND":
            break
    if header is None:
        return None
    width, height, depth, colour, _, _, interlaced = header
    bands = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}.get(colour)
    if not 0 < width <= MAX_SIDE or not 0 < height <= MAX_SIDE or interlaced or not bands \
            or depth != 8 and (colour != 3 or depth not in (1, 2, 4)):
        return None
    stride = (width * bands * depth + 7) // 8
    raw = zlib.decompressobj().decompress(packed, (stride + 1) * height)
    if len(raw) < (stride + 1) * height:
        return None
    above, pixels = bytearray(stride), []
    for y in range(height):
        row = _unfiltered(raw[(stride + 1) * y], raw[(stride + 1) * y + 1:(stride + 1) * (y + 1)], above, bands)
        above = row
        if colour == 3:
            each = 8 // depth
            row = [row[x // each] >> (8 - depth * (x % each + 1)) & (1 << depth) - 1 for x in range(width)]
            pixels += [(*palette[3 * i:3 * i + 3], 255) if 3 * i + 3 <= len(palette) else (0, 0, 0, 255) for i in row]
        elif colour in (0, 4):
            pixels += [(row[x],) * 3 + (row[x + 1] if colour == 4 else 255,) for x in range(0, stride, bands)]
        else:
            pixels += [(*row[x:x + 3], row[x + 3] if colour == 6 else 255) for x in range(0, stride, bands)]
    return _Picture(width, height, pixels, nearest=colour == 3)


def _unfiltered(how: int, row: bytes, above: bytearray, step: int) -> bytearray:
    out = bytearray(row)
    if how > 4:
        raise ValueError(how)
    for i in range(len(out)) if how else ():
        left, up = out[i - step] if i >= step else 0, above[i]
        if how == 1:
            add = left
        elif how == 2:
            add = up
        elif how == 3:
            add = (left + up) // 2
        else:
            corner = above[i - step] if i >= step else 0
            guess = left + up - corner
            add = min((abs(guess - left), 0, left), (abs(guess - up), 1, up), (abs(guess - corner), 2, corner))[2]
        out[i] = out[i] + add & 0xFF
    return out


def _weights(size: int) -> List[Tuple[int, List[int]]]:
    """For each of the 8 pixels made of `size`: the first it is made of, and how much of each."""
    out, scale = [], size / SIDE
    reach = max(scale, 1.0)
    for i in range(SIDE):
        centre = (i + 0.5) * scale
        first, last = max(int(centre - reach + 0.5), 0), min(int(centre + reach + 0.5), size)
        weights = [max(1.0 - abs((x - centre + 0.5) * (1.0 / reach)), 0.0) for x in range(first, last)]
        total = sum(weights)
        out.append((first, [int(0.5 + w / total * (1 << _SHIFT)) for w in weights]))
    return out


def _mixed(line: List[Pixel], weights) -> List[Pixel]:
    out = []
    for first, parts in weights:
        sums = [1 << _SHIFT - 1] * 4
        for part, pixel in zip(parts, line[first:first + len(parts)]):
            for band in range(4):
                sums[band] += pixel[band] * part
        out.append(tuple(min(s >> _SHIFT, 255) for s in sums))
    return out


def _small(picture: _Picture) -> List[Tuple[int, int, int]]:
    width, height, pixels, nearest = picture
    if (width, height) == (SIDE, SIDE):
        return [p[:3] for p in pixels]
    if nearest:
        return [pixels[int((y + 0.5) * height / SIDE) * width + int((x + 0.5) * width / SIDE)][:3] for y in range(SIDE) for x in range(SIDE)]
    # A colour counts for as much as it is seen
    seen = [tuple(_product(c, p[3]) for c in p[:3]) + (p[3],) for p in pixels]
    rows = [seen[width * y:width * (y + 1)] for y in range(height)]
    if width != SIDE:
        weights = _weights(width)
        rows = [_mixed(row, weights) for row in rows]
    if height != SIDE:
        weights = _weights(height)
        rows = [list(row) for row in zip(*(_mixed(list(column), weights) for column in zip(*rows)))]
    return [p[:3] if p[3] in (0, 255) else tuple(min(255 * c // p[3], 255) for c in p[:3]) for row in rows for p in row]


def _product(a: int, b: int) -> int:
    product = a * b + 128
    return (product >> 8) + product >> 8


def _two_colours(pixels: List[Tuple[int, int, int]]) -> List[int]:
    """0 for a pixel that has the darker of the two colours, 1 for the other."""
    spread = [(max(p[band] for p in pixels) - min(p[band] for p in pixels)) * weight for band, weight in enumerate((77, 150, 29))]
    axis = spread.index(max(spread))
    values = sorted((p[axis] for p in pixels), reverse=True)
    # The brighter half, and all that are as bright as its last; never all of them
    last = values[len(values) // 2]
    if last == values[-1]:
        last = min((v for v in values if v > values[-1]), default=None)
    if last is None:
        return [0] * len(pixels)
    halves = [[p for p in pixels if p[axis] >= last], [p for p in pixels if p[axis] < last]]
    colours = [tuple(int(0.5 + sum(p[band] for p in half) / len(half)) for band in range(3)) for half in halves]
    chosen = []
    for p in pixels:
        own = 0 if p[axis] >= last else 1
        far = [sum((a - b) ** 2 for a, b in zip(p, colour)) for colour in colours]
        chosen.append(own if far[own] <= far[1 - own] else 1 - own)
    grey = [19595 * r + 38470 * g + 7471 * b + 0x8000 >> 16 for r, g, b in colours]
    lowest = min(grey[c] for c in chosen)
    return [0 if grey[c] == lowest else 1 for c in chosen]
