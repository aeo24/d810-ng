"""Build a minimal PE64 from an extracted function dump.

Usage:
    python build_test_binary.py <func_name>.func.json [output.exe]

Creates a PE64 binary that preserves original virtual addresses so IDA
can load it and d810-ng can deobfuscate the function with all qword_xxx
globals resolving correctly.

No external dependencies - builds the PE from raw structs.
"""

import json
import struct
import sys


# ---------------------------------------------------------------------------
# PE constants
# ---------------------------------------------------------------------------
IMAGE_FILE_MACHINE_AMD64 = 0x8664
IMAGE_FILE_MACHINE_I386 = 0x014C

IMAGE_FILE_EXECUTABLE_IMAGE = 0x0002
IMAGE_FILE_LARGE_ADDRESS_AWARE = 0x0020
IMAGE_FILE_DLL = 0x2000

IMAGE_SUBSYSTEM_WINDOWS_CUI = 3

IMAGE_SCN_CNT_CODE = 0x00000020
IMAGE_SCN_CNT_INITIALIZED_DATA = 0x00000040
IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_READ = 0x40000000
IMAGE_SCN_MEM_WRITE = 0x80000000

SECTION_ALIGNMENT = 0x1000
FILE_ALIGNMENT = 0x200


def align_up(val, alignment):
    return (val + alignment - 1) & ~(alignment - 1)


def align_down(val, alignment):
    return val & ~(alignment - 1)


def build_dos_header():
    """Minimal DOS header with e_lfanew pointing to PE signature."""
    dos = bytearray(64)
    struct.pack_into("<2s", dos, 0, b"MZ")
    # e_lfanew at offset 0x3C -> points to PE header at offset 64
    struct.pack_into("<I", dos, 0x3C, 64)
    return dos


def build_pe_headers(image_base, num_sections, size_of_code, size_of_image,
                     entry_rva, is_64=True):
    """Build PE signature + COFF header + Optional header."""
    buf = bytearray()

    # PE signature
    buf += b"PE\x00\x00"

    # COFF header (20 bytes)
    machine = IMAGE_FILE_MACHINE_AMD64 if is_64 else IMAGE_FILE_MACHINE_I386
    characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_LARGE_ADDRESS_AWARE
    size_of_optional = 240 if is_64 else 224
    coff = struct.pack("<HHIIIHH",
                       machine,
                       num_sections,
                       0,  # TimeDateStamp
                       0,  # PointerToSymbolTable
                       0,  # NumberOfSymbols
                       size_of_optional,
                       characteristics)
    buf += coff

    # headers_size = DOS(64) + PE_sig(4) + COFF(20) + Optional + sections
    headers_raw = 64 + 4 + 20 + size_of_optional + num_sections * 40
    size_of_headers = align_up(headers_raw, FILE_ALIGNMENT)

    if is_64:
        # PE32+ Optional Header
        opt = bytearray(240)
        struct.pack_into("<H", opt, 0, 0x020B)          # Magic (PE32+)
        struct.pack_into("<I", opt, 16, size_of_code)    # SizeOfCode
        struct.pack_into("<I", opt, 28, entry_rva)       # AddressOfEntryPoint
        struct.pack_into("<Q", opt, 24, image_base)      # ImageBase
        struct.pack_into("<I", opt, 32, SECTION_ALIGNMENT)  # SectionAlignment
        struct.pack_into("<I", opt, 36, FILE_ALIGNMENT)  # FileAlignment
        struct.pack_into("<H", opt, 40, 6)               # MajorOperatingSystemVersion
        struct.pack_into("<H", opt, 42, 0)               # MinorOperatingSystemVersion
        struct.pack_into("<H", opt, 48, 6)               # MajorSubsystemVersion
        struct.pack_into("<I", opt, 56, size_of_image)   # SizeOfImage
        struct.pack_into("<I", opt, 60, size_of_headers)  # SizeOfHeaders
        struct.pack_into("<H", opt, 68, IMAGE_SUBSYSTEM_WINDOWS_CUI)
        struct.pack_into("<H", opt, 70, 0x8160)          # DllCharacteristics (ASLR+DEP+HIGHENTROPYVA)
        struct.pack_into("<Q", opt, 72, 0x100000)        # SizeOfStackReserve
        struct.pack_into("<Q", opt, 80, 0x1000)          # SizeOfStackCommit
        struct.pack_into("<Q", opt, 88, 0x100000)        # SizeOfHeapReserve
        struct.pack_into("<Q", opt, 96, 0x1000)          # SizeOfHeapCommit
        struct.pack_into("<I", opt, 108, 16)             # NumberOfRvaAndSizes
        # Data directories: 16 entries * 8 bytes = 128 bytes (all zeros = no imports/exports)
        buf += opt
    else:
        opt = bytearray(224)
        struct.pack_into("<H", opt, 0, 0x010B)          # Magic (PE32)
        struct.pack_into("<I", opt, 16, size_of_code)
        struct.pack_into("<I", opt, 28, entry_rva)
        struct.pack_into("<I", opt, 28, image_base & 0xFFFFFFFF)
        struct.pack_into("<I", opt, 32, SECTION_ALIGNMENT)
        struct.pack_into("<I", opt, 36, FILE_ALIGNMENT)
        struct.pack_into("<H", opt, 40, 6)
        struct.pack_into("<I", opt, 56, size_of_image)
        struct.pack_into("<I", opt, 60, size_of_headers)
        struct.pack_into("<H", opt, 68, IMAGE_SUBSYSTEM_WINDOWS_CUI)
        struct.pack_into("<I", opt, 96, 16)
        buf += opt

    return buf, size_of_headers


def build_section_header(name, virtual_size, virtual_address, raw_size,
                         raw_offset, characteristics):
    """Build a 40-byte IMAGE_SECTION_HEADER."""
    hdr = bytearray(40)
    name_bytes = name.encode("ascii")[:8].ljust(8, b"\x00")
    hdr[0:8] = name_bytes
    struct.pack_into("<I", hdr, 8, virtual_size)       # VirtualSize
    struct.pack_into("<I", hdr, 12, virtual_address)   # VirtualAddress
    struct.pack_into("<I", hdr, 16, raw_size)          # SizeOfRawData
    struct.pack_into("<I", hdr, 20, raw_offset)        # PointerToRawData
    struct.pack_into("<I", hdr, 36, characteristics)   # Characteristics
    return hdr


def build_pe(dump, output_path):
    """Build a minimal PE64/PE32 from the extracted function dump."""
    arch = dump["arch"]
    is_64 = arch["is_64bit"]
    func = dump["function"]
    globals_list = dump.get("globals", [])

    func_start = func["start_ea"]
    func_size = func["size"]
    func_bytes = bytes.fromhex(func["bytes"])

    # -----------------------------------------------------------------------
    # Determine image base and section layout
    #
    # Strategy: pick the image base as the lowest VA aligned down to 64K.
    # Then compute RVAs for each region relative to that base.
    # -----------------------------------------------------------------------
    all_vas = [func_start]
    for g in globals_list:
        all_vas.append(g["ea"])

    # Image base: align the lowest VA down to 0x10000 boundary
    min_va = min(all_vas)
    image_base = min_va & ~0xFFFF  # 64K aligned

    # Build section list: .text for code, .rdata for each data region
    sections = []

    # .text section containing the function
    # Align DOWN so the function lands at its exact VA within the section
    func_rva = func_start - image_base
    text_rva = align_down(func_rva, SECTION_ALIGNMENT)
    text_offset = func_rva - text_rva
    text_data = b"\x00" * text_offset + func_bytes
    sections.append({
        "name": ".text",
        "rva": text_rva,
        "data": text_data,
        "chars": IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
    })

    # Data sections for globals
    for i, g in enumerate(globals_list):
        g_rva = g["ea"] - image_base
        # Align DOWN so the global lands at its exact VA within the section
        g_rva_aligned = align_down(g_rva, SECTION_ALIGNMENT)
        offset_within = g_rva - g_rva_aligned
        g_bytes = bytes.fromhex(g["bytes"])

        # Pad the start so the global lands at its exact offset within the section
        padded = b"\x00" * offset_within + g_bytes

        sec_name = ".rdata" if i == 0 else f".rd{i}"
        if len(sec_name) > 8:
            sec_name = sec_name[:8]

        sections.append({
            "name": sec_name,
            "rva": g_rva_aligned,
            "data": padded,
            "chars": IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
        })

    # Deduplicate/merge sections that ended up at the same aligned RVA
    merged = {}
    for sec in sections:
        rva = sec["rva"]
        if rva in merged:
            existing = merged[rva]
            # Overlay: both sections start at the same RVA, merge their data
            combined = bytearray(max(len(existing["data"]), len(sec["data"])))
            combined[:len(existing["data"])] = existing["data"]
            # Write new section's data on top (non-zero bytes win)
            new_data = sec["data"]
            for j in range(len(new_data)):
                if new_data[j] != 0 or combined[j] == 0:
                    combined[j] = new_data[j]
            existing["data"] = bytes(combined)
            existing["chars"] |= sec["chars"]
        else:
            merged[rva] = sec
    sections = [merged[rva] for rva in sorted(merged.keys())]

    num_sections = len(sections)

    # Entry point = function start
    entry_rva = func_start - image_base

    # -----------------------------------------------------------------------
    # Calculate file layout
    # -----------------------------------------------------------------------
    # First pass: figure out size_of_headers
    dos_header = build_dos_header()
    pe_headers, size_of_headers = build_pe_headers(
        image_base, num_sections, func_size, 0, entry_rva, is_64
    )

    # Assign file offsets to sections
    file_offset = size_of_headers
    for sec in sections:
        raw_size = align_up(len(sec["data"]), FILE_ALIGNMENT)
        sec["raw_offset"] = file_offset
        sec["raw_size"] = raw_size
        sec["virtual_size"] = len(sec["data"])
        file_offset += raw_size

    # Compute SizeOfImage (highest RVA + size, section-aligned)
    last_sec = sections[-1]
    size_of_image = align_up(
        last_sec["rva"] + last_sec["virtual_size"],
        SECTION_ALIGNMENT
    )

    # Rebuild PE headers with correct SizeOfImage
    pe_headers, size_of_headers = build_pe_headers(
        image_base, num_sections, func_size, size_of_image, entry_rva, is_64
    )

    # -----------------------------------------------------------------------
    # Assemble the PE
    # -----------------------------------------------------------------------
    pe = bytearray()

    # DOS header
    pe += dos_header

    # PE headers (signature + COFF + optional)
    pe += pe_headers

    # Section headers
    for sec in sections:
        pe += build_section_header(
            sec["name"],
            sec["virtual_size"],
            sec["rva"],
            sec["raw_size"],
            sec["raw_offset"],
            sec["chars"],
        )

    # Pad to size_of_headers
    pe += b"\x00" * (size_of_headers - len(pe))

    # Section data
    for sec in sections:
        assert len(pe) == sec["raw_offset"], \
            f"Offset mismatch: expected {sec['raw_offset']}, got {len(pe)}"
        data = sec["data"]
        padded = data + b"\x00" * (sec["raw_size"] - len(data))
        pe += padded

    # Write output
    with open(output_path, "wb") as f:
        f.write(pe)

    print(f"[+] Built PE{'64' if is_64 else '32'}: {output_path}")
    print(f"    Image base:  {image_base:#x}")
    print(f"    Entry point: {image_base + entry_rva:#x} (RVA {entry_rva:#x})")
    print(f"    Sections:    {num_sections}")
    for sec in sections:
        print(f"      {sec['name']:8s}  VA {image_base + sec['rva']:#x}  "
              f"size {sec['virtual_size']:#x}  raw {sec['raw_offset']:#x}")
    print(f"    File size:   {len(pe)} bytes")


def main():
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <func.json> [output.exe]")
        sys.exit(1)

    json_path = sys.argv[1]
    with open(json_path) as f:
        dump = json.load(f)

    if len(sys.argv) >= 3:
        output_path = sys.argv[2]
    else:
        output_path = json_path.replace(".func.json", ".test.exe")
        if output_path == json_path:
            output_path = json_path + ".exe"

    build_pe(dump, output_path)


if __name__ == "__main__":
    main()
