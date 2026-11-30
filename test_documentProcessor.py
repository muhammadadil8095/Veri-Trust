"""Unit tests for documentProcessor.py upload validation, PDF extraction, and OCR handling."""

import io
import unittest
from unittest.mock import patch

from PIL import Image

import documentProcessor


class DocumentProcessorTests(unittest.TestCase):
    def test_empty_file_rejected(self):
        with self.assertRaises(ValueError):
            documentProcessor.process_scan(b"", "academic_document")

    def test_unsupported_format_rejected(self):
        with self.assertRaises(ValueError):
            documentProcessor.process_scan(b"plain text file not an image", "academic_document")

    def test_corrupt_png_rejected(self):
        with self.assertRaises(ValueError):
            documentProcessor.process_scan(b"\x89PNG\r\n\x1a\ncorrupt-payload", "academic_document")

    def test_valid_png_reports_clear_error_when_tesseract_missing(self):
        buf = io.BytesIO()
        Image.new("RGB", (120, 40), color=(255, 255, 255)).save(buf, format="PNG")
        with patch.object(documentProcessor, "_tesseract_available", return_value=False):
            with self.assertRaises(RuntimeError) as ctx:
                documentProcessor.process_scan(buf.getvalue(), "academic_document")
            self.assertIn("Tesseract", str(ctx.exception))

    def test_valid_jpg_with_mocked_ocr_extracts_fields(self):
        buf = io.BytesIO()
        Image.new("RGB", (120, 40), color=(255, 255, 255)).save(buf, format="JPEG")
        sample_text = (
            "Student Name: Asha Rao\n"
            "Degree: B.E. Computer Science\n"
            "University: VTU\n"
            "Graduation Year: 2024\n"
            "CGPA: 8.6\n"
        )
        with patch.object(documentProcessor, "_tesseract_available", return_value=True), \
             patch.object(documentProcessor, "ocr_text", return_value=sample_text):
            res = documentProcessor.process_scan(buf.getvalue(), "academic_document")
        self.assertEqual(res["extraction_method"], "image_ocr")
        self.assertTrue(res["ocr_available"])
        self.assertEqual(res["fields"]["student_name"], "Asha Rao")
        self.assertEqual(res["fields"]["degree"], "B.E. Computer Science")
        self.assertEqual(res["fields"]["graduation_year"], 2024)
        self.assertEqual(res["fields"]["cgpa"], 8.6)
        self.assertEqual(len(res["file_sha256"]), 64)

    def test_digital_pdf_extracts_text_without_tesseract(self):
        sample_text = "Student Name: Asha Rao\nRegistration No: 1VT20CS001\nGraduation Year: 2024\n"
        with patch.object(documentProcessor, "_tesseract_available", return_value=False), \
             patch.object(documentProcessor, "_extract_pdf_text", return_value=sample_text):
            res = documentProcessor.process_scan(b"%PDF-1.4\n%fake-pdf", "academic_document")
        self.assertEqual(res["extraction_method"], "pdf_text")
        self.assertFalse(res["ocr_available"])
        self.assertEqual(res["fields"]["student_name"], "Asha Rao")
        self.assertEqual(res["fields"]["registration_number"], "1VT20CS001")
        self.assertEqual(res["fields"]["graduation_year"], 2024)

    def test_scanned_pdf_without_tesseract_raises_clear_error(self):
        with patch.object(documentProcessor, "_tesseract_available", return_value=False), \
             patch.object(documentProcessor, "_extract_pdf_text", return_value=""):
            with self.assertRaises(RuntimeError) as ctx:
                documentProcessor.process_scan(b"%PDF-1.4\n%scanned-pdf", "academic_document")
            self.assertIn("scanned document", str(ctx.exception).lower())


if __name__ == "__main__":
    unittest.main()
