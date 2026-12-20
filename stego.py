"""Optional PNG LSB steganography transport container for VeriTrust.

Steganography is NEVER a security boundary: only an already X25519+AES-GCM
encrypted disclosure envelope and Ed25519-signed receipt should be embedded.
If a carrier is recompressed (e.g. JPEG) or cropped, extraction fails safely.
"""

import hashlib
import io
import math
import struct

import numpy as np
from PIL import Image, ImageDraw

_MAGIC = b"VTSTEG01"
_HEADER_FMT = ">8sI32s"          # magic (8B) + payload len (4B) + sha256 (32B)
_HEADER_LEN = struct.calcsize(_HEADER_FMT)


def _ensure_carrier(payload_len: int, carrier_png_bytes: bytes | None = None) -> Image.Image:
    total_bits = (_HEADER_LEN + payload_len) * 8
    needed_pixels = math.ceil(total_bits / 3)
    if carrier_png_bytes:
        img = Image.open(io.BytesIO(carrier_png_bytes)).convert("RGB")
        w, h = img.size
        if w * h < needed_pixels:
            scale = math.ceil(math.sqrt(needed_pixels / (w * h)))
            img = img.resize((w * scale, h * scale), Image.Resampling.BICUBIC)
        return img

    side = max(256, math.ceil(math.sqrt(needed_pixels)) + 8)
    img = Image.new("RGB", (side, side), color=(10, 14, 23))
    draw = ImageDraw.Draw(img)
    # Subtle geometric VeriTrust carrier pattern (purely visual)
    step = max(24, side // 12)
    for x in range(0, side, step):
        draw.line([(x, 0), (x, side)], fill=(17, 24, 39), width=1)
    for y in range(0, side, step):
        draw.line([(0, y), (side, y)], fill=(17, 24, 39), width=1)
    cx, cy, r = side // 2, side // 2, side // 5
    draw.ellipse([(cx - r, cy - r), (cx + r, cy + r)], outline=(69, 240, 174), width=2)
    return img


def embed_payload(payload_bytes: bytes, carrier_png_bytes: bytes | None = None) -> bytes:
    """Embed `payload_bytes` into a lossless PNG carrier using 1-bit RGB LSB."""
    if not isinstance(payload_bytes, (bytes, bytearray)) or not payload_bytes:
        raise ValueError("payload_bytes must be non-empty bytes")
    data = bytes(payload_bytes)
    digest = hashlib.sha256(data).digest()
    frame = struct.pack(_HEADER_FMT, _MAGIC, len(data), digest) + data

    img = _ensure_carrier(len(data), carrier_png_bytes)
    arr = np.array(img, dtype=np.uint8)
    flat = arr.reshape(-1)

    bits = np.unpackbits(np.frombuffer(frame, dtype=np.uint8))
    if len(bits) > len(flat):
        raise ValueError("carrier image too small for payload")

    flat[:len(bits)] = (flat[:len(bits)] & 0xFE) | bits
    out_img = Image.fromarray(flat.reshape(arr.shape))
    buf = io.BytesIO()
    out_img.save(buf, format="PNG", optimize=False)
    return buf.getvalue()


def extract_payload(stego_png_bytes: bytes) -> bytes:
    """Extract and integrity-check payload bytes from a steganographic PNG."""
    if not stego_png_bytes:
        raise ValueError("empty image")
    try:
        img = Image.open(io.BytesIO(stego_png_bytes))
        if img.format and img.format.upper() != "PNG":
            raise ValueError("steganographic carrier must be a lossless PNG image")
        arr = np.array(img.convert("RGB"), dtype=np.uint8)
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError(f"could not decode PNG carrier: {exc}") from exc

    flat = arr.reshape(-1)
    header_bits = _HEADER_LEN * 8
    if len(flat) < header_bits:
        raise ValueError("image too small to contain VeriTrust steganographic header")

    hdr_bytes = np.packbits(flat[:header_bits] & 1).tobytes()
    magic, length, expected_sha = struct.unpack(_HEADER_FMT, hdr_bytes)
    if magic != _MAGIC:
        raise ValueError("no VeriTrust steganographic payload found in this PNG")

    total_bits = (_HEADER_LEN + length) * 8
    if length == 0 or total_bits > len(flat):
        raise ValueError("corrupt or truncated steganographic payload length")

    payload = np.packbits(flat[header_bits:total_bits] & 1).tobytes()
    if hashlib.sha256(payload).digest() != expected_sha:
        raise ValueError("steganographic payload failed integrity check (carrier modified)")
    return payload
