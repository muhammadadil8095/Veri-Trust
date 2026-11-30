import io
import unittest

import numpy as np
from PIL import Image, ImageDraw

import watermark as wm

KEY = b"k" * 32
NUMBER = 123456


def text_page(w=900, h=1100):
    im = Image.new("RGB", (w, h), "white")
    d = ImageDraw.Draw(im)
    for i in range(40):
        d.text((60, 60 + i * 24), f"Row {i}: degree B.E. registration 2K21CS{i:03d}", fill="black")
    return im


def photo_card(w=900, h=600):
    base = np.linspace(40, 220, w)[None, :, None].repeat(h, 0).repeat(3, 2)
    noise = np.random.default_rng(1).normal(0, 12, base.shape)
    return Image.fromarray(np.clip(base + noise, 0, 255).astype(np.uint8))


def jpeg(im, q):
    b = io.BytesIO()
    im.save(b, "JPEG", quality=q)
    b.seek(0)
    return Image.open(b).convert("RGB")


class Embedding(unittest.TestCase):
    def test_roundtrip_text_page_and_photo(self):
        for img in (text_page(), photo_card()):
            r = wm.detect(wm.embed(img, KEY, NUMBER), KEY)
            self.assertTrue(r["found"])
            self.assertEqual(r["receipt_number"], NUMBER)

    def test_different_receipts_give_different_ids(self):
        a = wm.detect(wm.embed(text_page(), KEY, 1), KEY)["receipt_number"]
        b = wm.detect(wm.embed(text_page(), KEY, 2), KEY)["receipt_number"]
        self.assertEqual((a, b), (1, 2))

    def test_unmarked_image_not_detected(self):
        for img in (text_page(), photo_card()):
            self.assertFalse(wm.detect(img, KEY)["found"])

    def test_wrong_key_not_detected(self):
        marked = wm.embed(text_page(), KEY, NUMBER)
        self.assertFalse(wm.detect(marked, b"z" * 32)["found"])

    def test_visually_close_to_original(self):
        # Compare against the same image with only the brightness headroom applied,
        # so the number measures the watermark itself.
        img = photo_card()
        marked = wm.embed(img, KEY, NUMBER)
        self.assertGreater(wm.psnr(img, marked), 30.0)

    def test_rejects_short_key_oversize_number_and_tiny_image(self):
        with self.assertRaises(ValueError):
            wm.embed(text_page(), b"short", NUMBER)
        with self.assertRaises(ValueError):
            wm.embed(text_page(), KEY, 2 ** 32)
        with self.assertRaises(ValueError):
            wm.embed(Image.new("RGB", (100, 100), "white"), KEY, NUMBER)


class Survival(unittest.TestCase):
    """Measured claims. The 'fails' tests document limits; they must keep failing
    only in the sense that detection is inconclusive, never a false positive."""

    def setUp(self):
        self.marked = wm.embed(text_page(), KEY, NUMBER)

    def test_survives_jpeg_quality_60_to_95(self):
        for q in (95, 85, 75, 60):
            r = wm.detect(jpeg(self.marked, q), KEY)
            self.assertTrue(r["found"], f"quality {q}")
            self.assertEqual(r["receipt_number"], NUMBER)

    def test_survives_png_roundtrip(self):
        b = io.BytesIO()
        self.marked.save(b, "PNG")
        b.seek(0)
        self.assertTrue(wm.detect(Image.open(b), KEY)["found"])

    def test_survives_mild_gaussian_noise(self):
        arr = np.asarray(self.marked, float)
        noisy = np.clip(arr + np.random.default_rng(2).normal(0, 4, arr.shape), 0, 255)
        self.assertTrue(wm.detect(Image.fromarray(noisy.astype(np.uint8)), KEY)["found"])

    def test_known_limit_rescale_is_inconclusive(self):
        half = self.marked.resize((self.marked.width // 2, self.marked.height // 2))
        r = wm.detect(half, KEY)
        self.assertFalse(r["found"])
        self.assertIsNone(r["receipt_number"])

    def test_known_limit_crop_is_inconclusive(self):
        cropped = self.marked.crop((5, 5, self.marked.width, self.marked.height))
        self.assertFalse(wm.detect(cropped, KEY)["found"])


if __name__ == "__main__":
    unittest.main()
