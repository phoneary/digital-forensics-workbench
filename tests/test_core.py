from __future__ import annotations

import struct
import tempfile
import unittest
from pathlib import Path

from forensics_workbench.hashing import hash_file, compare_files, evidence_record
from forensics_workbench.disk_image import parse_mbr, parse_ntfs_boot_sector, inspect_disk_image
from forensics_workbench.carving import carve_files
from forensics_workbench.jpeg_forensics import analyze_jpeg
from forensics_workbench.image_forgery import detect_copy_move_candidates
from PIL import Image, ImageDraw
from generate_demo import make_minimal_jpeg, make_minimal_png


class CoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def test_hash_and_compare(self):
        a = self.root / "a.txt"
        b = self.root / "b.txt"
        a.write_bytes(b"forensic evidence")
        b.write_bytes(b"forensic evidence")
        hashes = hash_file(a)
        self.assertEqual(len(hashes["sha256"]), 64)
        self.assertTrue(compare_files(a, b)["byte_for_byte_identical"])
        self.assertEqual(evidence_record(a)["file_size_bytes"], len(b"forensic evidence"))

    def test_mbr_and_ntfs_boot(self):
        mbr = bytearray(512)
        entry = bytearray(16)
        entry[4] = 0x07
        struct.pack_into("<I", entry, 8, 2048)
        struct.pack_into("<I", entry, 12, 1000)
        mbr[446:462] = entry
        mbr[510:512] = b"\x55\xaa"
        parsed = parse_mbr(bytes(mbr))
        self.assertTrue(parsed["signature_ok"])
        self.assertEqual(parsed["partitions"][0]["start_lba"], 2048)

        boot = bytearray(512)
        boot[3:11] = b"NTFS    "
        struct.pack_into("<H", boot, 11, 512)
        boot[13] = 8
        struct.pack_into("<Q", boot, 40, 1000)
        struct.pack_into("<Q", boot, 48, 4)
        struct.pack_into("<Q", boot, 56, 8)
        struct.pack_into("<b", boot, 64, -10)
        result = parse_ntfs_boot_sector(bytes(boot))
        self.assertEqual(result["mft_record_size_bytes"], 1024)

    def test_jpeg_parser(self):
        jpeg_path = self.root / "sample.jpg"
        jpeg_path.write_bytes(make_minimal_jpeg())
        result = analyze_jpeg(jpeg_path)
        self.assertTrue(result["has_soi"])
        self.assertTrue(result["has_eoi"])
        self.assertEqual(result["dimensions"]["width"], 1)
        self.assertEqual(result["scan_count"], 1)

    def test_carving(self):
        image = self.root / "sample.img"
        output = self.root / "carved"
        jpeg = make_minimal_jpeg()
        png = make_minimal_png()
        pdf = b"%PDF-1.4\nsynthetic\n%%EOF"
        image.write_bytes(b"\x00" * 200 + jpeg + b"\x00" * 100 + png + b"\x00" * 100 + pdf)
        results = carve_files(image, output, ("jpg", "png", "pdf"))
        self.assertEqual({x["file_type"] for x in results}, {"JPG", "PNG", "PDF"})
        self.assertEqual(len(results), 3)

    def test_copy_move_candidate_finder(self):
        path = self.root / "copy_move.png"
        image = Image.new("L", (160, 80), color=235)
        draw = ImageDraw.Draw(image)
        # Create a textured patch and copy it to a separate location.
        for y in range(8, 40, 4):
            for x in range(8, 40, 4):
                value = (x * 13 + y * 7) % 180
                draw.rectangle((x, y, x + 3, y + 3), fill=value)
        patch = image.crop((8, 8, 40, 40))
        image.paste(patch, (88, 8))
        image.save(path)
        result = detect_copy_move_candidates(path, block_size=16, stride=8, min_matches=3)
        self.assertGreaterEqual(len(result["candidate_displacements"]), 1)
        self.assertEqual(result["candidate_displacements"][0]["translation_pixels"]["dx"], 80)

    def test_inspect_demo_image(self):
        size = 3 * 1024 * 1024
        image = bytearray(size)
        entry = bytearray(16)
        entry[4] = 0x07
        struct.pack_into("<I", entry, 8, 2048)
        struct.pack_into("<I", entry, 12, size // 512 - 2048)
        image[446:462] = entry
        image[510:512] = b"\x55\xaa"
        boot = bytearray(512)
        boot[3:11] = b"NTFS    "
        struct.pack_into("<H", boot, 11, 512)
        boot[13] = 8
        struct.pack_into("<Q", boot, 40, size // 512 - 2048)
        struct.pack_into("<Q", boot, 48, 4)
        struct.pack_into("<Q", boot, 56, 8)
        struct.pack_into("<b", boot, 64, -10)
        image[2048 * 512:2049 * 512] = boot
        path = self.root / "disk.img"
        path.write_bytes(image)
        result = inspect_disk_image(path)
        self.assertEqual(len(result["partition_details"]), 1)
        self.assertEqual(result["partition_details"][0]["filesystem_details"]["filesystem"], "NTFS")


if __name__ == "__main__":
    unittest.main(verbosity=2)
