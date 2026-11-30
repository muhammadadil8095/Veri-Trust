"""Invisible forensic watermark for raster disclosure artifacts.

Purpose: attribute a LEAKED COPY to the disclosure receipt it came from. It is a
deterrent and an investigative aid, not a security control.

Method: keyed spread-spectrum embedding in the 8x8 block DCT of the luminance
channel. A 48-bit payload (32-bit receipt number + 16-bit keyed tag) is spread
over all blocks; each bit gets its own set of blocks and a keyed +/-1 carrier.
Detection correlates the carrier with the received coefficients.

Measured robustness is reported by the tests, not assumed. Expected:
  survives : JPEG recompression (quality >= 60), mild noise, PNG<->JPEG
  does NOT : cropping, rescaling, rotation, or heavy filtering (no resync)
Screenshots usually rescale or crop, so treat a failed detection as
"inconclusive", never as proof a copy is not from this system.
The visible watermark (disclosure.py) remains the first line of attribution.
"""

import hashlib
import hmac

import numpy as np
from PIL import Image
from scipy.fft import dctn, idctn

BLOCK = 8
PAYLOAD_BITS = 48
NUMBER_BITS = 32
TAG_BITS = PAYLOAD_BITS - NUMBER_BITS
COEFFS = ((2, 3), (3, 2), (3, 3))     # mid-frequency: survives JPEG, low visibility
ALPHA = 12.0                           # strength; measured: survives JPEG q>=60, ~39 dB
MIN_BLOCKS_PER_BIT = 80
LOW, HIGH = 8.0, 247.0                 # headroom so +/- changes are not clipped


def _tag(key, number):
    mac = hmac.new(key, b"veritrust-wm-tag" + number.to_bytes(4, "big"),
                   hashlib.sha256).digest()
    return int.from_bytes(mac[:2], "big")


def _payload_bits(key, number):
    if not 0 <= number < 2 ** NUMBER_BITS:
        raise ValueError("receipt number must fit in 32 bits")
    value = (number << TAG_BITS) | _tag(key, number)
    return np.array([(value >> (PAYLOAD_BITS - 1 - i)) & 1
                     for i in range(PAYLOAD_BITS)], dtype=np.int8)


def _rng(key):
    seed = hmac.new(key, b"veritrust-wm-carrier", hashlib.sha256).digest()
    return np.random.default_rng(int.from_bytes(seed[:8], "big"))


def _layout(key, n_blocks):
    """Keyed block->bit assignment and +/-1 carrier per block and coefficient."""
    rng = _rng(key)
    assignment = rng.permutation(n_blocks) % PAYLOAD_BITS
    carrier = rng.choice([-1.0, 1.0], size=(n_blocks, len(COEFFS)))
    return assignment, carrier


def _to_blocks(plane):
    h, w = plane.shape
    nby, nbx = h // BLOCK, w // BLOCK
    cropped = plane[: nby * BLOCK, : nbx * BLOCK]
    blocks = cropped.reshape(nby, BLOCK, nbx, BLOCK).transpose(0, 2, 1, 3)
    return blocks.reshape(nby * nbx, BLOCK, BLOCK), nby, nbx


def _from_blocks(blocks, nby, nbx):
    grid = blocks.reshape(nby, nbx, BLOCK, BLOCK).transpose(0, 2, 1, 3)
    return grid.reshape(nby * BLOCK, nbx * BLOCK)


def capacity_ok(image):
    w, h = image.size
    return (h // BLOCK) * (w // BLOCK) >= PAYLOAD_BITS * MIN_BLOCKS_PER_BIT


def embed(image, key, receipt_number):
    """Return a watermarked RGB copy of `image` (a PIL image)."""
    if not isinstance(key, (bytes, bytearray)) or len(key) < 16:
        raise ValueError("key must be at least 16 bytes")
    if not capacity_ok(image):
        raise ValueError("image too small to carry the watermark reliably")
    ycc = np.asarray(image.convert("YCbCr"), dtype=np.float64)
    y = LOW + ycc[..., 0] * ((HIGH - LOW) / 255.0)
    h, w = y.shape
    blocks, nby, nbx = _to_blocks(y)
    coefs = dctn(blocks, axes=(1, 2), norm="ortho")

    bits = _payload_bits(bytes(key), receipt_number)
    assignment, carrier = _layout(bytes(key), len(blocks))
    sign = 2.0 * bits[assignment] - 1.0
    for j, (u, v) in enumerate(COEFFS):
        coefs[:, u, v] += ALPHA * sign * carrier[:, j]

    marked = _from_blocks(idctn(coefs, axes=(1, 2), norm="ortho"), nby, nbx)
    out = ycc.copy()
    out[: marked.shape[0], : marked.shape[1], 0] = marked
    out[..., 0] = np.clip(out[..., 0], 0, 255)
    out = np.clip(np.rint(out), 0, 255).astype(np.uint8)
    return Image.fromarray(out, mode="YCbCr").convert("RGB")


def detect(image, key):
    """Return {"found": bool, "receipt_number": int|None, "margin": float}.

    found=True only if the keyed 16-bit tag validates (false-positive rate on an
    unmarked image is about 1 in 65,536). found=False means "inconclusive".
    """
    ycc = np.asarray(image.convert("YCbCr"), dtype=np.float64)
    blocks, _, _ = _to_blocks(ycc[..., 0])
    if len(blocks) < PAYLOAD_BITS * 8:
        return {"found": False, "receipt_number": None, "margin": 0.0}
    coefs = dctn(blocks, axes=(1, 2), norm="ortho")
    assignment, carrier = _layout(bytes(key), len(blocks))

    stat = np.zeros(len(blocks))
    for j, (u, v) in enumerate(COEFFS):
        stat += coefs[:, u, v] * carrier[:, j]
    corr = np.bincount(assignment, weights=stat, minlength=PAYLOAD_BITS)
    counts = np.bincount(assignment, minlength=PAYLOAD_BITS)
    mean_corr = corr / np.maximum(counts, 1)

    bits = (mean_corr > 0).astype(np.int64)
    value = 0
    for b in bits:
        value = (value << 1) | int(b)
    number = value >> TAG_BITS
    tag = value & ((1 << TAG_BITS) - 1)
    margin = float(np.min(np.abs(mean_corr)) / (ALPHA * len(COEFFS)))
    found = tag == _tag(bytes(key), number)
    return {"found": bool(found),
            "receipt_number": number if found else None,
            "margin": round(margin, 3)}


def psnr(a, b):
    x = np.asarray(a.convert("RGB"), dtype=np.float64)
    z = np.asarray(b.convert("RGB"), dtype=np.float64)
    mse = np.mean((x - z) ** 2)
    return float("inf") if mse == 0 else float(10 * np.log10(255.0 ** 2 / mse))
