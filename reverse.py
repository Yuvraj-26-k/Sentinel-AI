"""Sentinel reverse: static file triage for reverse engineering. Standard library only.

Everything here is static analysis. Files are only READ as bytes; nothing is executed,
loaded, emulated or decompressed (archives are listed, never extracted).

Reports: hashes, file type, entropy, PE and ELF structure (sections, imports, exports of
interest), capability hints from imported APIs, extracted strings, IOCs (URLs, IPs, emails,
registry keys, paths), PDF and Office/ZIP red flags, and an optional hex dump.

Capability hints are heuristics. Legitimate software uses the same APIs; treat them as leads.
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import math
import os
import re
import struct
import sys
import zipfile
from collections import Counter
from datetime import datetime, timezone

MAX_FILE = 128 * 1024 * 1024
HIGH_ENTROPY = 7.2

PE_MACHINES = {0x14C: "x86", 0x8664: "x86-64", 0x1C0: "ARM", 0xAA64: "ARM64", 0x200: "IA-64"}
ELF_MACHINES = {3: "x86", 62: "x86-64", 40: "ARM", 183: "AArch64", 8: "MIPS", 243: "RISC-V", 20: "PowerPC"}
ELF_TYPES = {1: "relocatable", 2: "executable", 3: "shared object / PIE", 4: "core"}
SEGMENT_TYPES = {1: "LOAD", 2: "DYNAMIC", 3: "INTERP", 4: "NOTE", 6: "PHDR", 0x6474E551: "GNU_STACK"}

API_HINTS = {
    "process injection": {"VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "QueueUserAPC",
                          "NtQueueApcThread", "SetThreadContext", "NtUnmapViewOfSection", "ptrace"},
    "dynamic API resolution": {"LoadLibraryA", "LoadLibraryW", "GetProcAddress", "LdrLoadDll", "dlopen", "dlsym"},
    "memory permission changes": {"VirtualProtect", "VirtualAlloc", "NtProtectVirtualMemory", "mprotect"},
    "anti-debugging": {"IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
                       "OutputDebugStringA", "ptrace"},
    "registry or service persistence": {"RegSetValueExA", "RegSetValueExW", "RegCreateKeyExA",
                                        "RegCreateKeyExW", "CreateServiceA", "CreateServiceW"},
    "networking": {"InternetOpenA", "InternetOpenUrlA", "URLDownloadToFileA", "URLDownloadToFileW",
                   "WSAStartup", "WinHttpOpen", "HttpSendRequestA", "socket", "connect", "getaddrinfo"},
    "process execution": {"CreateProcessA", "CreateProcessW", "ShellExecuteA", "ShellExecuteW", "WinExec",
                          "execve", "system", "popen", "fork"},
    "cryptography": {"CryptEncrypt", "CryptDecrypt", "CryptAcquireContextA", "CryptAcquireContextW",
                     "BCryptEncrypt"},
    "input capture": {"SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState", "GetKeyState"},
}

IOC_PATTERNS = {
    "urls": re.compile(r"https?://[^\s\"'<>\\]{4,200}", re.I),
    "emails": re.compile(r"\b[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63})+\b"),
    "registry_keys": re.compile(r"HK(?:EY_LOCAL_MACHINE|EY_CURRENT_USER|LM|CU)\\[^\x00\r\n]{3,120}", re.I),
    "windows_paths": re.compile(r"\b[A-Za-z]:\\(?:[^\\/:*?\"<>|\r\n\x00]{1,60}\\){0,6}[^\\/:*?\"<>|\r\n\x00]{0,60}"),
    "domains": re.compile(r"\b(?:[a-z0-9-]{1,63}\.)+(?:com|net|org|io|ru|cn|info|biz|xyz|top|cc|tk|onion)\b", re.I),
}
IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
BASE64_BLOB = re.compile(r"[A-Za-z0-9+/]{60,}={0,2}")


def entropy(data):
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return round(-sum(c / total * math.log2(c / total) for c in counts.values()), 3)


def block_entropy_summary(data, block=4096, limit=4096):
    blocks = [data[i:i + block] for i in range(0, min(len(data), block * limit), block)]
    values = [entropy(b) for b in blocks if len(b) >= 256]
    if not values:
        return {"blocks": 0}
    return {"blocks": len(values), "min": min(values), "max": max(values),
            "high_entropy_fraction": round(sum(v >= HIGH_ENTROPY for v in values) / len(values), 3)}


def file_hashes(data):
    return {name: hashlib.new(name, data).hexdigest() for name in ("md5", "sha1", "sha256")}


def detect_type(data):
    head = data[:16]
    if head[:2] == b"MZ":
        return "PE/DOS executable (MZ)"
    if head[:4] == b"\x7fELF":
        return "ELF executable"
    if head[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe",
                    b"\xca\xfe\xba\xbe"):
        return "Mach-O or Java class (fat/universal)"
    if head[:4] == b"PK\x03\x04":
        return "ZIP container (JAR, APK, OOXML or plain ZIP)"
    if head[:4] == b"%PDF":
        return "PDF document"
    if head[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        return "OLE2 compound file (legacy Office)"
    if head[:2] == b"\x1f\x8b":
        return "gzip archive"
    if head[:6] == b"7z\xbc\xaf\x27\x1c" or head[:4] == b"Rar!":
        return "7z/RAR archive"
    if head[:2] == b"#!":
        return "script with shebang"
    return "unknown / raw data"


def extract_strings(data, min_len=5, limit=5000):
    found = []
    for match in re.finditer(b"[\\x20-\\x7e]{%d,}" % min_len, data):
        found.append(match.group().decode("ascii"))
        if len(found) >= limit:
            break
    wide = []
    for match in re.finditer(b"(?:[\\x20-\\x7e]\\x00){%d,}" % min_len, data):
        wide.append(match.group().decode("utf-16le"))
        if len(wide) >= limit:
            break
    return found, wide


def extract_iocs(strings):
    text = "\n".join(strings)[:8 * 1024 * 1024]
    iocs = {}
    for name, pattern in IOC_PATTERNS.items():
        values = sorted(set(m.group().rstrip(".,);]") for m in pattern.finditer(text)))
        if values:
            iocs[name] = values[:50]
    addresses = []
    for candidate in set(IPV4.findall(text)):
        try:
            address = ipaddress.ip_address(candidate)
        except ValueError:
            continue
        if not address.is_unspecified:
            addresses.append(candidate)
    if addresses:
        iocs["ipv4"] = sorted(addresses)[:50]
    blobs = BASE64_BLOB.findall(text)
    if blobs:
        iocs["base64_blobs"] = {"count": len(blobs), "longest": max(len(b) for b in blobs)}
    return iocs


def cstring(data, offset, limit=256):
    if not 0 <= offset < len(data):
        return ""
    end = data.find(b"\x00", offset, offset + limit)
    end = offset + limit if end == -1 else end
    return data[offset:end].decode("latin-1")


def capability_hints(names):
    names = set(names)
    return {label: sorted(names & apis) for label, apis in API_HINTS.items() if names & apis}


def imphash(imports):
    parts = []
    for dll, functions in imports.items():
        base = dll.lower()
        for extension in (".dll", ".ocx", ".sys"):
            if base.endswith(extension):
                base = base[:-len(extension)]
        parts += [f"{base}.{function.lower()}" for function in functions]
    return hashlib.md5(",".join(parts).encode()).hexdigest() if parts else None


def _parse_pe(data):
    if data[:2] != b"MZ" or len(data) < 0x40:
        return None
    offset = struct.unpack_from("<I", data, 0x3C)[0]
    if offset + 24 > len(data) or data[offset:offset + 4] != b"PE\x00\x00":
        return {"error": "MZ header without a valid PE signature"}
    machine, count, stamp, _, _, optional_size, characteristics = struct.unpack_from("<HHIIIHH", data, offset + 4)
    optional = offset + 24
    if optional + 2 > len(data):
        return {"error": "truncated optional header"}
    magic = struct.unpack_from("<H", data, optional)[0]
    if magic not in (0x10B, 0x20B):
        return {"error": f"unknown optional header magic 0x{magic:x}"}
    plus = magic == 0x20B
    entry = struct.unpack_from("<I", data, optional + 16)[0]
    image_base = struct.unpack_from("<Q" if plus else "<I", data, optional + (24 if plus else 28))[0]
    subsystem = struct.unpack_from("<H", data, optional + 68)[0]
    directory_count = struct.unpack_from("<I", data, optional + (108 if plus else 92))[0]
    directory = optional + (112 if plus else 96)
    sections, table = [], optional + optional_size
    for index in range(min(count, 96)):
        base = table + index * 40
        if base + 40 > len(data):
            break
        name, vsize, vaddr, rsize, rptr, _, _, _, _, flags = struct.unpack_from("<8sIIIIIIHHI", data, base)
        raw = data[rptr:rptr + rsize] if rptr < len(data) else b""
        sections.append({
            "name": name.rstrip(b"\x00").decode("latin-1"), "virtual_address": vaddr, "virtual_size": vsize,
            "raw_size": rsize, "raw_offset": rptr, "entropy": entropy(raw),
            "flags": "".join(c for c, bit in (("R", 0x40000000), ("W", 0x80000000), ("X", 0x20000000)) if flags & bit),
        })

    def rva_to_offset(rva):
        for section in sections:
            span = max(section["virtual_size"], section["raw_size"])
            if section["virtual_address"] <= rva < section["virtual_address"] + span:
                return section["raw_offset"] + rva - section["virtual_address"]
        return rva if rva < (sections[0]["virtual_address"] if sections else 0) else None

    imports = {}
    if directory_count > 1 and directory + 16 <= len(data):
        import_rva = struct.unpack_from("<I", data, directory + 8)[0]
        position = rva_to_offset(import_rva) if import_rva else None
        step = 8 if plus else 4
        for _ in range(512):
            if position is None or position + 20 > len(data):
                break
            original, _, _, name_rva, first = struct.unpack_from("<IIIII", data, position)
            if not (original or name_rva or first):
                break
            dll = cstring(data, rva_to_offset(name_rva) or 0, 128)
            thunk = rva_to_offset(original or first)
            functions = []
            while thunk is not None and thunk + step <= len(data) and len(functions) < 4096:
                value = struct.unpack_from("<Q" if plus else "<I", data, thunk)[0]
                if value == 0:
                    break
                if value >> (63 if plus else 31):
                    functions.append(f"ord{value & 0xFFFF}")
                else:
                    name_offset = rva_to_offset(value & 0x7FFFFFFF)
                    functions.append(cstring(data, name_offset + 2, 128) if name_offset else "?")
                thunk += step
            imports[dll or "?"] = functions
            position += 20
    all_functions = [f for fs in imports.values() for f in fs]
    last_end = max((s["raw_offset"] + s["raw_size"] for s in sections), default=0)
    notes = []
    if any(s["entropy"] >= HIGH_ENTROPY and "X" in s["flags"] for s in sections):
        notes.append("Executable section with very high entropy: possible packing or encryption.")
    if any("W" in s["flags"] and "X" in s["flags"] for s in sections):
        notes.append("Section is both writable and executable (RWX).")
    if len(all_functions) <= 5 and imports:
        notes.append("Tiny import table: common with packers that resolve APIs at runtime.")
    if not imports:
        notes.append("No import table found (stripped, packed or malformed).")
    stamp_text = None
    if 86400 < stamp < 4102444800:
        stamp_text = datetime.fromtimestamp(stamp, timezone.utc).isoformat(timespec="seconds")
    return {
        "format": "PE32+" if plus else "PE32", "machine": PE_MACHINES.get(machine, hex(machine)),
        "kind": "DLL" if characteristics & 0x2000 else "executable" if characteristics & 0x2 else "object/other",
        "compile_timestamp": stamp_text, "timestamp_note": "Can be forged or zeroed.",
        "image_base": hex(image_base), "entry_point_rva": hex(entry), "subsystem": subsystem,
        "sections": sections, "imports": imports, "import_count": len(all_functions),
        "imphash": imphash(imports), "capability_hints": capability_hints(all_functions),
        "overlay_bytes": max(0, len(data) - last_end) if sections else 0, "notes": notes,
    }


def _parse_elf(data):
    if data[:4] != b"\x7fELF" or len(data) < 52:
        return None
    wide, little = data[4] == 2, data[5] == 1
    p = "<" if little else ">"
    if wide:
        e_type, machine, _, entry, phoff, shoff, _, _, phentsize, phnum, shentsize, shnum, shstrndx = \
            struct.unpack_from(p + "HHIQQQIHHHHHH", data, 16)
    else:
        e_type, machine, _, entry, phoff, shoff, _, _, phentsize, phnum, shentsize, shnum, shstrndx = \
            struct.unpack_from(p + "HHIIIIIHHHHHH", data, 16)
    notes, segments, sections = [], [], []
    for index in range(min(phnum, 64)):
        base = phoff + index * phentsize
        if base + (56 if wide else 32) > len(data):
            break
        if wide:
            kind, flags, offset, vaddr, _, filesz, memsz, _ = struct.unpack_from(p + "IIQQQQQQ", data, base)
        else:
            kind, offset, vaddr, _, filesz, memsz, flags, _ = struct.unpack_from(p + "IIIIIIII", data, base)
        perms = "".join(c for c, bit in (("R", 4), ("W", 2), ("X", 1)) if flags & bit)
        segments.append({"type": SEGMENT_TYPES.get(kind, hex(kind)), "perms": perms, "offset": offset,
                         "vaddr": hex(vaddr), "file_size": filesz, "mem_size": memsz})
        if kind == 0x6474E551 and flags & 1:
            notes.append("Executable stack (GNU_STACK is RWX).")
        if kind == 1 and flags & 2 and flags & 1:
            notes.append("LOAD segment is both writable and executable.")
    raw_sections = []
    for index in range(min(shnum, 128)):
        base = shoff + index * shentsize
        if base + (64 if wide else 40) > len(data):
            break
        if wide:
            fields = struct.unpack_from(p + "IIQQQQIIQQ", data, base)
        else:
            fields = struct.unpack_from(p + "IIIIIIIIII", data, base)
        raw_sections.append(dict(name=fields[0], type=fields[1], flags=fields[2], addr=fields[3],
                                 offset=fields[4], size=fields[5], link=fields[6], entsize=fields[9]))
    names_section = raw_sections[shstrndx] if shstrndx < len(raw_sections) else None
    for item in raw_sections:
        name = cstring(data, names_section["offset"] + item["name"], 64) if names_section else ""
        item["resolved"] = name
        body = data[item["offset"]:item["offset"] + item["size"]] if item["type"] != 8 else b""
        sections.append({"name": name, "type": item["type"], "size": item["size"],
                         "entropy": entropy(body) if body else 0.0,
                         "flags": "".join(c for c, bit in (("W", 1), ("A", 2), ("X", 4)) if item["flags"] & bit)})
    needed, imported = [], []
    for item in raw_sections:
        if item["type"] == 6 and item["link"] < len(raw_sections):
            strings = raw_sections[item["link"]]
            width = 16 if wide else 8
            for pos in range(item["offset"], min(item["offset"] + item["size"], len(data)) - width + 1, width):
                tag, value = struct.unpack_from(p + ("qQ" if wide else "iI"), data, pos)
                if tag == 0:
                    break
                if tag == 1:
                    needed.append(cstring(data, strings["offset"] + value, 128))
        if item["type"] == 11 and item["link"] < len(raw_sections):
            strings = raw_sections[item["link"]]
            width = 24 if wide else 16
            for pos in range(item["offset"] + width, min(item["offset"] + item["size"], len(data)) - width + 1, width):
                if wide:
                    name_index, _, _, shndx, _, _ = struct.unpack_from(p + "IBBHQQ", data, pos)
                else:
                    name_index, _, _, _, _, shndx = struct.unpack_from(p + "IIIBBH", data, pos)
                if shndx == 0 and name_index:
                    imported.append(cstring(data, strings["offset"] + name_index, 128))
                if len(imported) >= 1000:
                    break
    if not any(s["name"] == ".symtab" for s in sections):
        notes.append("No .symtab: the binary is stripped.")
    if any(s["entropy"] >= HIGH_ENTROPY and "X" in s["flags"] for s in sections):
        notes.append("Executable section with very high entropy: possible packing.")
    return {
        "format": "ELF64" if wide else "ELF32", "endianness": "little" if little else "big",
        "type": ELF_TYPES.get(e_type, hex(e_type)), "machine": ELF_MACHINES.get(machine, hex(machine)),
        "entry_point": hex(entry), "segments": segments, "sections": sections,
        "needed_libraries": needed, "imported_symbols": sorted(set(imported))[:300],
        "capability_hints": capability_hints(imported), "notes": notes,
    }


def parse_pe(data):
    try:
        return _parse_pe(data)
    except (struct.error, IndexError, ValueError, OverflowError):
        return {"error": "truncated or malformed PE headers"}


def parse_elf(data):
    try:
        return _parse_elf(data)
    except (struct.error, IndexError, ValueError, OverflowError):
        return {"error": "truncated or malformed ELF headers"}


def inspect_zip(path):
    try:
        with zipfile.ZipFile(path) as archive:
            names = archive.namelist()
    except (zipfile.BadZipFile, OSError):
        return {"error": "not a readable ZIP archive"}
    flags = []
    lowered = [n.lower() for n in names]
    if "androidmanifest.xml" in lowered:
        kind = "Android APK"
    elif "meta-inf/manifest.mf" in lowered:
        kind = "Java JAR"
    elif any(n.startswith("word/") for n in lowered):
        kind = "Word document (OOXML)"
    elif any(n.startswith("xl/") for n in lowered):
        kind = "Excel workbook (OOXML)"
    else:
        kind = "ZIP archive"
    if any(n.endswith("vbaproject.bin") for n in lowered):
        flags.append("Contains a VBA macro project (vbaProject.bin).")
    if any(n.endswith((".exe", ".dll", ".scr", ".bat", ".ps1", ".js", ".vbs")) for n in lowered):
        flags.append("Contains executable or script files.")
    return {"kind": kind, "entry_count": len(names), "entries": names[:50], "flags": flags}


def inspect_pdf(data):
    keys = ("/JavaScript", "/JS", "/OpenAction", "/AA", "/Launch", "/EmbeddedFile", "/URI", "/AcroForm")
    counts = {key: data.count(key.encode()) for key in keys if data.count(key.encode())}
    risky = [k for k in counts if k in ("/JavaScript", "/JS", "/OpenAction", "/Launch", "/EmbeddedFile")]
    return {"keyword_counts": counts,
            "flags": [f"Contains {', '.join(risky)}: review for active content."] if risky else []}


def analyze(path, min_len=5, string_limit=100):
    size = os.path.getsize(path)
    if size > MAX_FILE:
        raise ValueError(f"file is larger than the {MAX_FILE // (1024 * 1024)} MiB limit")
    with open(path, "rb") as handle:
        data = handle.read()
    ascii_strings, wide_strings = extract_strings(data, min_len)
    report = {
        "file": os.path.basename(path), "size": size, "hashes": file_hashes(data),
        "type": detect_type(data), "entropy": entropy(data[:8 * 1024 * 1024]),
        "entropy_blocks": block_entropy_summary(data),
        "strings": {"ascii_count": len(ascii_strings), "utf16_count": len(wide_strings),
                    "ascii_sample": ascii_strings[:string_limit], "utf16_sample": wide_strings[:string_limit]},
        "iocs": extract_iocs(ascii_strings + wide_strings),
    }
    pe, elf = parse_pe(data), parse_elf(data)
    if pe is not None:
        report["pe"] = pe
    if elf is not None:
        report["elf"] = elf
    if data[:4] == b"PK\x03\x04":
        report["zip"] = inspect_zip(path)
    if data[:4] == b"%PDF":
        report["pdf"] = inspect_pdf(data)
    if data[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" and (b"VBA" in data or b"Macros" in data):
        report["ole_note"] = "Legacy Office file mentions VBA/Macros: review for macros."
    return report, data


def hexdump(data, start, length):
    lines = []
    chunk = data[start:start + length]
    for index in range(0, len(chunk), 16):
        row = chunk[index:index + 16]
        hexes = " ".join(f"{b:02x}" for b in row).ljust(47)
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in row)
        lines.append(f"{start + index:08x}  {hexes}  {text}")
    return "\n".join(lines)


def parse_range(value):
    try:
        start, length = value.split(":")
        start, length = int(start, 0), int(length, 0)
        if start < 0 or not 0 < length <= 4096:
            raise ValueError
    except ValueError:
        raise argparse.ArgumentTypeError("use START:LENGTH, e.g. 0x0:256 (length 1-4096)")
    return start, length


def to_text(report):
    lines = [f"File: {report['file']}  ({report['size']} bytes)", f"Type: {report['type']}",
             f"SHA-256: {report['hashes']['sha256']}", f"SHA-1:   {report['hashes']['sha1']}",
             f"MD5:     {report['hashes']['md5']}", f"Entropy: {report['entropy']} / 8.0"]
    blocks = report["entropy_blocks"]
    if blocks.get("blocks"):
        lines.append(f"Block entropy: min {blocks['min']}, max {blocks['max']}, "
                     f"{blocks['high_entropy_fraction'] * 100:.0f}% of blocks >= {HIGH_ENTROPY}")
    pe = report.get("pe")
    if pe and "error" in pe:
        lines.append(f"PE: {pe['error']}")
    elif pe:
        lines += ["", f"{pe['format']} {pe['kind']} for {pe['machine']}, entry RVA {pe['entry_point_rva']}, "
                      f"image base {pe['image_base']}",
                  f"Compile timestamp: {pe['compile_timestamp']} ({pe['timestamp_note']})",
                  f"Imphash: {pe['imphash']}  Overlay: {pe['overlay_bytes']} bytes", "Sections:"]
        lines += [f"  {s['name']:<8} {s['flags']:<3} raw {s['raw_size']:>8}  entropy {s['entropy']}"
                  for s in pe["sections"]]
        lines.append(f"Imports ({pe['import_count']} functions from {len(pe['imports'])} DLLs):")
        lines += [f"  {dll}: {', '.join(fs[:12])}{' ...' if len(fs) > 12 else ''}" for dll, fs in pe["imports"].items()]
    elf = report.get("elf")
    if elf and "error" in elf:
        lines.append(f"ELF: {elf['error']}")
    elif elf:
        lines += ["", f"{elf['format']} {elf['type']} for {elf['machine']} ({elf['endianness']}-endian), "
                      f"entry {elf['entry_point']}", "Sections:"]
        lines += [f"  {s['name']:<18} {s['flags']:<3} size {s['size']:>8}  entropy {s['entropy']}"
                  for s in elf["sections"] if s["name"]]
        if elf["needed_libraries"]:
            lines.append("Needed libraries: " + ", ".join(elf["needed_libraries"]))
        if elf["imported_symbols"]:
            lines.append(f"Imported symbols ({len(elf['imported_symbols'])}): "
                         + ", ".join(elf["imported_symbols"][:30]))
    for section in ("pe", "elf"):
        data = report.get(section) or {}
        if data.get("capability_hints"):
            lines += ["", "Capability hints (heuristic, not proof of malice):"]
            lines += [f"  {label}: {', '.join(apis)}" for label, apis in data["capability_hints"].items()]
        for note in data.get("notes", []):
            lines.append(f"Note: {note}")
    for key in ("zip", "pdf"):
        if key in report:
            lines += ["", f"{key.upper()}: " + json.dumps({k: v for k, v in report[key].items() if k != "entries"})]
    if "ole_note" in report:
        lines.append(report["ole_note"])
    if report["iocs"]:
        lines += ["", "Indicators found in strings:"]
        for name, values in report["iocs"].items():
            shown = values if isinstance(values, dict) else ", ".join(values[:8]) + (" ..." if len(values) > 8 else "")
            lines.append(f"  {name}: {shown}")
    strings = report["strings"]
    lines += ["", f"Strings: {strings['ascii_count']} ASCII, {strings['utf16_count']} UTF-16 "
                  f"(first {len(strings['ascii_sample'])} ASCII shown with --strings)"]
    return "\n".join(lines)


def build_parser():
    parser = argparse.ArgumentParser(prog="reverse", description="Static file triage. Never executes the file.")
    parser.add_argument("file")
    parser.add_argument("--min-len", type=int, default=5, help="minimum string length (default 5)")
    parser.add_argument("--strings", type=int, default=0, metavar="N", help="print the first N ASCII strings")
    parser.add_argument("--hexdump", type=parse_range, metavar="START:LEN", help="hex dump a region, e.g. 0x0:256")
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    parser.add_argument("-o", "--output", help="write a JSON report (must not exist)")
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    if not 3 <= args.min_len <= 64:
        print("error: --min-len must be 3-64", file=sys.stderr)
        return 2
    try:
        report, data = analyze(args.file, args.min_len, max(args.strings, 100))
        if args.output:
            with open(args.output, "x", encoding="utf-8") as handle:
                json.dump(report, handle, indent=2)
    except FileExistsError as error:
        print(f"error: refusing to overwrite {error.filename}", file=sys.stderr)
        return 2
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, indent=2))
        return 0
    print(to_text(report))
    if args.strings:
        print("\nASCII strings:")
        for text in report["strings"]["ascii_sample"][:args.strings]:
            print("  " + "".join(c if c.isprintable() else "?" for c in text))
    if args.hexdump:
        print("\nHex dump:\n" + hexdump(data, *args.hexdump))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
