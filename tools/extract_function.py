"""IDAPython script: extract a function + referenced globals for standalone testing.

Usage in IDA:
    1. Place cursor on the function you want to extract
    2. Run this script: File -> Script file... -> extract_function.py
    3. It saves a JSON dump to <idb_dir>/<func_name>.func.json

The JSON can then be fed to build_test_binary.py to create a minimal
PE64 that IDA can load and d810-ng can deobfuscate.
"""

import json
import os

import ida_bytes
import ida_funcs
import ida_idaapi
import ida_kernwin
import ida_nalt
import ida_name
import ida_segment
import ida_ua
import ida_xref
import idautils


def get_function_bytes(func):
    """Read raw bytes for an IDA function."""
    start = func.start_ea
    size = func.end_ea - func.start_ea
    return ida_bytes.get_bytes(start, size)


def collect_data_refs(func):
    """Collect all data references (globals) from instructions in the function."""
    refs = {}
    for head in idautils.Heads(func.start_ea, func.end_ea):
        for xref in idautils.XrefsFrom(head, ida_xref.XREF_DATA):
            target = xref.to
            if func.start_ea <= target < func.end_ea:
                continue
            seg = ida_segment.getseg(target)
            if seg is None:
                continue
            if target not in refs:
                refs[target] = None
    return refs


def read_global_data(refs, max_size=128):
    """Read the actual bytes for each referenced global address."""
    globals_list = []
    for ea in sorted(refs.keys()):
        item_size = ida_bytes.get_item_size(ea)
        if item_size == 0:
            item_size = 8
        size = min(item_size, max_size)
        raw = ida_bytes.get_bytes(ea, size)
        if raw is None:
            continue
        name = ida_name.get_ea_name(ea) or f"unk_{ea:X}"
        globals_list.append({
            "ea": ea,
            "size": size,
            "name": name,
            "bytes": raw.hex(),
            "seg_name": ida_segment.get_segm_name(ida_segment.getseg(ea)) or "",
        })
    return globals_list


def merge_adjacent_regions(regions, gap=0x100):
    """Merge regions that are within `gap` bytes of each other to reduce sections."""
    if not regions:
        return []
    sorted_r = sorted(regions, key=lambda r: r["ea"])
    merged = [sorted_r[0].copy()]
    for r in sorted_r[1:]:
        prev = merged[-1]
        prev_end = prev["ea"] + prev["size"]
        if r["ea"] <= prev_end + gap:
            new_end = r["ea"] + r["size"]
            if new_end > prev_end:
                gap_start = prev["ea"] + prev["size"]
                gap_size = new_end - gap_start
                gap_bytes = ida_bytes.get_bytes(gap_start, gap_size)
                if gap_bytes:
                    prev["bytes"] += gap_bytes.hex()
                    prev["size"] = new_end - prev["ea"]
                    prev["name"] = prev["name"] + "+" + r["name"]
                else:
                    merged.append(r.copy())
        else:
            merged.append(r.copy())
    return merged


def get_arch_info():
    """Get architecture info from the IDB."""
    info = ida_idaapi.get_inf_structure()
    is_64 = info.is_64bit()
    is_be = info.is_be()
    procname = info.procname
    filetype = info.filetype
    return {
        "is_64bit": is_64,
        "is_big_endian": is_be,
        "processor": procname,
        "filetype": filetype,
        "bits": 64 if is_64 else 32,
    }


def extract_function(ea=None):
    """Main extraction routine. Pass ea=None to use cursor position."""
    if ea is None:
        ea = ida_kernwin.get_screen_ea()

    func = ida_funcs.get_func(ea)
    if func is None:
        print(f"[!] No function at {ea:#x}")
        return None

    func_name = ida_funcs.get_func_name(func.start_ea) or f"sub_{func.start_ea:X}"
    func_bytes = get_function_bytes(func)
    if func_bytes is None:
        print(f"[!] Could not read bytes for {func_name}")
        return None

    print(f"[*] Extracting {func_name} @ {func.start_ea:#x} - {func.end_ea:#x} "
          f"({func.end_ea - func.start_ea} bytes)")

    data_refs = collect_data_refs(func)
    print(f"[*] Found {len(data_refs)} data references")

    globals_list = read_global_data(data_refs)
    print(f"[*] Read {len(globals_list)} global data items")

    merged_globals = merge_adjacent_regions(globals_list)
    print(f"[*] Merged into {len(merged_globals)} data regions")

    arch = get_arch_info()

    func_seg = ida_segment.getseg(func.start_ea)
    func_seg_name = ida_segment.get_segm_name(func_seg) if func_seg else ".text"

    dump = {
        "format_version": 1,
        "arch": arch,
        "function": {
            "name": func_name,
            "start_ea": func.start_ea,
            "end_ea": func.end_ea,
            "size": func.end_ea - func.start_ea,
            "bytes": func_bytes.hex(),
            "segment": func_seg_name,
        },
        "globals": merged_globals,
    }

    idb_path = ida_nalt.get_input_file_path()
    if idb_path:
        out_dir = os.path.dirname(idb_path)
    else:
        out_dir = os.getcwd()
    out_path = os.path.join(out_dir, f"{func_name}.func.json")
    with open(out_path, "w") as f:
        json.dump(dump, f, indent=2)
    print(f"[+] Saved to {out_path}")

    for g in globals_list:
        val_hex = g["bytes"][:16]
        print(f"    {g['name']:40s} @ {g['ea']:#x}  ({g['size']} bytes)  = {val_hex}...")

    return out_path


if __name__ == "__main__":
    extract_function()
