import contextlib
import io
import json
import os
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path

import reverse


def build_pe(imports=None, rwx=False):
    """Hand-build a minimal PE32+ file with one .text and one .idata section."""
    imports = imports or {"KERNEL32.dll": ["VirtualAlloc", "GetProcAddress", "CreateRemoteThread"]}
    file_align, section_rva, idata_rva = 0x200, 0x1000, 0x2000
    # Build the import section content at a known RVA.
    blob = bytearray()
    descriptor_size = 20 * (len(imports) + 1)
    blob += b"\x00" * descriptor_size
    descriptors = []
    for dll, functions in imports.items():
        name_rva = idata_rva + len(blob)
        blob += dll.encode() + b"\x00"
        while len(blob) % 8:
            blob += b"\x00"
        hint_rvas = []
        for function in functions:
            hint_rvas.append(idata_rva + len(blob))
            blob += b"\x00\x00" + function.encode() + b"\x00"
            if len(blob) % 2:
                blob += b"\x00"
        while len(blob) % 8:
            blob += b"\x00"
        thunk_rva = idata_rva + len(blob)
        for rva in hint_rvas:
            blob += struct.pack("<Q", rva)
        blob += struct.pack("<Q", 0)
        descriptors.append(struct.pack("<IIIII", thunk_rva, 0, 0, name_rva, thunk_rva))
    for index, descriptor in enumerate(descriptors):
        blob[index * 20:(index + 1) * 20] = descriptor
    blob = bytes(blob)

    text = bytes(range(256)) * 2
    optional_size = 112 + 16 * 16
    headers_size = 0x40 + 4 + 20 + optional_size + 2 * 40
    text_raw = (headers_size + file_align - 1) // file_align * file_align
    idata_raw = text_raw + len(text)
    dos = bytearray(0x40)
    dos[:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)
    coff = struct.pack("<HHIIIHH", 0x8664, 2, 1700000000, 0, 0, optional_size, 0x22)
    optional = bytearray(optional_size)
    struct.pack_into("<H", optional, 0, 0x20B)
    struct.pack_into("<I", optional, 16, section_rva)
    struct.pack_into("<Q", optional, 24, 0x140000000)
    struct.pack_into("<H", optional, 68, 3)
    struct.pack_into("<I", optional, 108, 16)
    struct.pack_into("<II", optional, 112 + 8, idata_rva, len(blob))
    text_flags = 0x60000020 | (0x80000000 if rwx else 0)
    sections = struct.pack("<8sIIIIIIHHI", b".text", len(text), section_rva, len(text), text_raw, 0, 0, 0, 0, text_flags)
    sections += struct.pack("<8sIIIIIIHHI", b".idata", len(blob), idata_rva, len(blob), idata_raw, 0, 0, 0, 0, 0x40000040)
    image = bytearray(bytes(dos) + b"PE\x00\x00" + coff + bytes(optional) + sections)
    image += b"\x00" * (text_raw - len(image))
    return bytes(image) + text + blob


def build_elf(rwx_stack=False):
    """Hand-build a minimal ELF64 with .text, .dynstr, .dynsym, .dynamic and .shstrtab sections."""
    shstr = b"\x00.text\x00.dynstr\x00.dynsym\x00.dynamic\x00.shstrtab\x00"
    names = {n: shstr.index(n.encode()) for n in (".text", ".dynstr", ".dynsym", ".dynamic", ".shstrtab")}
    dynstr = b"\x00libc.so.6\x00ptrace\x00system\x00"
    dynsym = struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0)
    dynsym += struct.pack("<IBBHQQ", dynstr.index(b"ptrace"), 0x12, 0, 0, 0, 0)
    dynsym += struct.pack("<IBBHQQ", dynstr.index(b"system"), 0x12, 0, 0, 0, 0)
    dynamic = struct.pack("<qQ", 1, dynstr.index(b"libc.so.6")) + struct.pack("<qQ", 0, 0)
    text = b"\x90" * 64
    header_size, phentsize = 64, 56
    offset = header_size + phentsize
    parts, offsets = {}, {}
    for key, blob in ((".text", text), (".dynstr", dynstr), (".dynsym", dynsym),
                      (".dynamic", dynamic), (".shstrtab", shstr)):
        offsets[key] = offset
        parts[key] = blob
        offset += len(blob)
    shoff = (offset + 7) // 8 * 8
    gnu_stack_flags = 7 if rwx_stack else 6
    header = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    header += struct.pack("<HHIQQQIHHHHHH", 2, 62, 1, 0x401000, header_size, shoff, 0, 64, phentsize, 1, 64, 6, 5)
    program = struct.pack("<IIQQQQQQ", 0x6474E551, gnu_stack_flags, 0, 0, 0, 0, 0, 16)

    def section(name, kind, flags, key, link=0, entsize=0):
        return struct.pack("<IIQQQQIIQQ", names[name] if name else 0, kind, flags, 0,
                           offsets[key], len(parts[key]), link, 0, 8, entsize)
    table = struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    table += section(".text", 1, 6, ".text")
    table += section(".dynstr", 3, 2, ".dynstr")
    table += section(".dynsym", 11, 2, ".dynsym", link=2, entsize=24)
    table += section(".dynamic", 6, 3, ".dynamic", link=2, entsize=16)
    table += section(".shstrtab", 3, 0, ".shstrtab")
    body = b"".join(parts[k] for k in (".text", ".dynstr", ".dynsym", ".dynamic", ".shstrtab"))
    return header + program + body + b"\x00" * (shoff - offset) + table


class ReverseTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def write(self, name, data):
        path = os.path.join(self.tmp.name, name)
        with open(path, "wb") as handle:
            handle.write(data)
        return path

    def test_entropy_and_hashes(self):
        self.assertEqual(reverse.entropy(b""), 0.0)
        self.assertEqual(reverse.entropy(b"\x00" * 100), 0.0)
        self.assertAlmostEqual(reverse.entropy(bytes(range(256))), 8.0, places=2)
        self.assertEqual(reverse.file_hashes(b"abc")["sha256"],
                         "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")

    def test_pe_structure_imports_and_hints(self):
        report, _ = reverse.analyze(self.write("sample.exe", build_pe()))
        pe = report["pe"]
        self.assertEqual((pe["format"], pe["machine"], pe["kind"]), ("PE32+", "x86-64", "executable"))
        self.assertEqual([s["name"] for s in pe["sections"]], [".text", ".idata"])
        self.assertEqual(pe["imports"]["KERNEL32.dll"], ["VirtualAlloc", "GetProcAddress", "CreateRemoteThread"])
        self.assertEqual(pe["compile_timestamp"], "2023-11-14T22:13:20+00:00")
        hints = pe["capability_hints"]
        self.assertIn("process injection", hints)
        self.assertIn("dynamic API resolution", hints)
        self.assertEqual(len(pe["imphash"]), 32)
        self.assertEqual(pe["overlay_bytes"], 0)

    def test_pe_notes_and_overlay(self):
        data = build_pe({"KERNEL32.dll": ["ExitProcess"]}, rwx=True) + b"OVERLAY!"
        report, _ = reverse.analyze(self.write("rwx.exe", data))
        notes = " ".join(report["pe"]["notes"])
        self.assertIn("RWX", notes)
        self.assertIn("Tiny import table", notes)
        self.assertEqual(report["pe"]["overlay_bytes"], 8)

    def test_truncated_or_invalid_pe_does_not_crash(self):
        self.assertEqual(reverse.parse_pe(b"MZ" + b"\x00" * 100)["error"], "MZ header without a valid PE signature")
        good = build_pe()
        for cut in range(2, 700, 7):
            self.assertIsInstance(reverse.parse_pe(good[:cut]) or {}, dict)
        elf = build_elf()
        for cut in range(4, len(elf), 11):
            reverse.parse_elf(elf[:cut])
        report, _ = reverse.analyze(self.write("bad.bin", b"MZ" + os.urandom(300)))
        self.assertIn("pe", report)

    def test_elf_parsing(self):
        report, _ = reverse.analyze(self.write("sample.elf", build_elf(rwx_stack=True)))
        elf = report["elf"]
        self.assertEqual((elf["format"], elf["machine"], elf["type"]), ("ELF64", "x86-64", "executable"))
        self.assertEqual(elf["needed_libraries"], ["libc.so.6"])
        self.assertEqual(elf["imported_symbols"], ["ptrace", "system"])
        self.assertIn(".text", [s["name"] for s in elf["sections"]])
        self.assertIn("anti-debugging", elf["capability_hints"])
        self.assertIn("process execution", elf["capability_hints"])
        notes = " ".join(elf["notes"])
        self.assertIn("Executable stack", notes)
        self.assertIn("stripped", notes)

    def test_strings_and_iocs(self):
        data = (b"\x00\x01http://evil.example.com/a.php\x00C:\\Users\\Public\\run.exe\x00"
                b"HKEY_CURRENT_USER\\Software\\Run\x00192.168.10.5\x00user@example.org\x00"
                + "https://wide.example.net/x".encode("utf-16le") + b"\x00\x00")
        report, _ = reverse.analyze(self.write("blob.bin", data))
        iocs = report["iocs"]
        self.assertIn("http://evil.example.com/a.php", iocs["urls"])
        self.assertIn("https://wide.example.net/x", iocs["urls"])
        self.assertEqual(iocs["ipv4"], ["192.168.10.5"])
        self.assertIn("user@example.org", iocs["emails"])
        self.assertTrue(iocs["registry_keys"])
        self.assertTrue(iocs["windows_paths"])
        self.assertGreaterEqual(report["strings"]["utf16_count"], 1)

    def test_zip_and_pdf_flags(self):
        path = os.path.join(self.tmp.name, "doc.docx")
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("word/document.xml", "<x/>")
            archive.writestr("word/vbaProject.bin", b"macro")
        report, _ = reverse.analyze(path)
        self.assertEqual(report["zip"]["kind"], "Word document (OOXML)")
        self.assertTrue(report["zip"]["flags"])
        pdf = self.write("a.pdf", b"%PDF-1.7\n/OpenAction << /JS (x) >> /Launch")
        report, _ = reverse.analyze(pdf)
        self.assertTrue(report["pdf"]["flags"])

    def test_type_detection(self):
        self.assertEqual(reverse.detect_type(b"\x7fELF" + b"\x00" * 20), "ELF executable")
        self.assertEqual(reverse.detect_type(b"#!/bin/sh\n"), "script with shebang")
        self.assertEqual(reverse.detect_type(b"random"), "unknown / raw data")

    def test_hexdump_and_range_parsing(self):
        self.assertEqual(reverse.hexdump(b"ABC\x00", 0, 4), "00000000  " + "41 42 43 00".ljust(47) + "  ABC.")
        self.assertEqual(reverse.parse_range("0x10:32"), (16, 32))
        for bad in ("10", "0:0", "0:99999", "-1:4", "a:b"):
            with self.subTest(bad=bad), self.assertRaises(reverse.argparse.ArgumentTypeError):
                reverse.parse_range(bad)

    def test_cli_text_json_and_overwrite_protection(self):
        path = self.write("sample.exe", build_pe())
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(reverse.main([path, "--strings", "3", "--hexdump", "0:32"]), 0)
        text = out.getvalue()
        for expected in ("PE32+", "KERNEL32.dll", "Capability hints", "Hex dump", "4d 5a"):
            self.assertIn(expected, text)
        out = io.StringIO()
        report_path = Path(self.tmp.name) / "r.json"
        with contextlib.redirect_stdout(out):
            self.assertEqual(reverse.main([path, "--json", "-o", str(report_path)]), 0)
        self.assertEqual(json.loads(out.getvalue())["pe"]["format"], "PE32+")
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(reverse.main([path, "-o", str(report_path)]), 2)
            self.assertEqual(reverse.main([os.path.join(self.tmp.name, "missing")]), 2)

    def test_file_is_never_executed_or_modified(self):
        path = self.write("script.sh", b"#!/bin/sh\ntouch " + os.path.join(self.tmp.name, "pwned").encode() + b"\n")
        os.chmod(path, 0o755)
        before = Path(path).read_bytes()
        reverse.analyze(path)
        self.assertFalse(os.path.exists(os.path.join(self.tmp.name, "pwned")))
        self.assertEqual(Path(path).read_bytes(), before)


if __name__ == "__main__":
    unittest.main()
