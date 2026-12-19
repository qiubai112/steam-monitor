"""Zero-seed IPC resolver: steamclient64.dll in, ipc/steamclient/<sha>.toml out.

Emits the IPC TOML schema the client parses in IPCLoader.cpp:
per-interface [Name] (interface_id, vtable_rva) plus per-method
[Name.Method] (method_index, funcHash, wrapper_rva, fencepost, argc).

funcHash / fencepost values are wire constants the wrapper writes into the
outgoing IPC buffer (4-byte appends). They are NOT build-stable and Steam
re-rolls them between builds. They are recovered from each wrapper on every
run: find the two `mov dword ptr [..], imm32` writes followed by calls to the
same append helper; first immediate = funcHash, second = fencepost. Resolution
chain per interface, all asserted unique (FAIL loudly):

  RTTI TypeDescriptor name (pinned, e.g. .?AVIClientUserMap@@)
    -> Complete Object Locator (sig == 1, pTD == TD)
      -> vtable: the address X whose qword at X-8 == COL VA
        -> wrapper: qword at X + method_index * 8, must be a pdata entry.
           Its logical extent includes contiguous chained-unwind prologue
           fragments; within HASH_WINDOW, the two outgoing-buffer constants
           are recovered from the append calls.

Usage:
    python3 tools/resolve_ipc.py resolve --dll <dll>
        --out-dir ipc/ [--verify <ground-truth.toml>]
"""

import argparse
import hashlib
import struct
import sys
import tomllib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import importlib.util

spec = importlib.util.spec_from_file_location(
    "rp", Path(__file__).parent / "resolve_patterns.py")
rp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rp)

HASH_WINDOW = 0x400

# iface -> interface_id, RTTI TypeDescriptor name, and method layout:
# (method, method_index, argc). Wire constants are recovered per binary.
IPC_IFACES = {
    "IClientUser": {
        "id": 1,
        "td": b".?AVIClientUserMap@@",
        "methods": [
            ("GetSteamID", 10, 0),
            ("GetAppOwnershipTicketExtendedData", 105, 2),
            ("RequestEncryptedAppTicket", 120, 2),
            ("GetEncryptedAppTicket", 121, 1),
        ],
    },
    "IClientUtils": {
        "id": 4,
        "td": b".?AVIClientUtilsMap@@",
        "methods": [
            ("GetAppID", 19, 0),
            ("GetAPICallResult", 24, 3),
        ],
    },
}

# The stable 1792618285 build predates the beta profile above: its IClientUser
# vtable has one fewer entry, so the method indices differ. Pin layout to the
# exact binary hash; wire constants are still extracted from the binary.
STABLE_1792618285_SHA = "253e0a11a4415b38c78a42f7bdd6ecc426455f06c1ba6453a48090df3142dbbc"
STABLE_1792618285 = {
    "IClientUser": {
        "id": 1, "td": b".?AVIClientUserMap@@", "methods": [
            ("GetSteamID", 10, 0),
            ("GetAppOwnershipTicketExtendedData", 104, 2),
            ("RequestEncryptedAppTicket", 119, 2),
            ("GetEncryptedAppTicket", 120, 1),
        ],
    },
    "IClientUtils": {
        "id": 4, "td": b".?AVIClientUtilsMap@@", "methods": [
            ("GetAppID", 19, 0),
            ("GetAPICallResult", 24, 3),
        ],
    },
}


def profiles_for_sha(sha):
    return STABLE_1792618285 if sha == STABLE_1792618285_SHA else IPC_IFACES


def image_base(buf) -> int:
    e = struct.unpack_from("<I", buf, 0x3C)[0]
    return struct.unpack_from("<Q", buf, e + 48)[0]


def data_spans(img):
    """(rva, size) of data sections that can host RTTI (order-stable)."""
    return [(va, max(vsz, rawsz)) for name, va, vsz, _raw, rawsz in img.secs
            if name in (b".rdata", b".data")]


def span_bytes(img, rva, size):
    """Contiguous bytes for [rva, rva+size), crossing sections if needed."""
    out = bytearray()
    cur = rva
    while len(out) < size:
        o = img.rva2off(cur)
        if o is None:
            return None
        end = cur + 1
        while end < rva + size and img.rva2off(end) == o + (end - cur):
            end += 1
        out += bytes(img.buf[o:o + (end - cur)])
        cur = end
    return bytes(out)


def _u32(img, rva):
    o = img.rva2off(rva)
    if o is None:
        return None
    return struct.unpack_from("<I", img.buf, o)[0]


def _u64(img, rva):
    o = img.rva2off(rva)
    if o is None:
        return None
    return struct.unpack_from("<Q", img.buf, o)[0]


def find_td(img, spans, name: bytes):
    """RVA of the TypeDescriptor whose mangled name matches (name at +16)."""
    cands = set()
    for rva, size in spans:
        blob = span_bytes(img, rva, size)
        if blob is None:
            continue
        off = 0
        key = bytes(name) + b"\x00"
        while True:
            i = blob.find(key, off)
            if i < 0:
                break
            cands.add(rva + i - 16)
            off = i + 1
    if len(cands) != 1:
        return None
    return next(iter(cands))


def find_vtable(img, spans, td_rva, base):
    """The one address X whose qword at X-8 is the VA of a COL for td."""
    cols = set()
    for rva, size in spans:
        blob = span_bytes(img, rva, size)
        if blob is None:
            continue
        for i in range(0, len(blob) - 4, 4):
            if struct.unpack_from("<I", blob, i)[0] != td_rva:
                continue
            col = rva + i - 12
            if _u32(img, col) == 1:
                cols.add(col)
    if not cols:
        return None, "0 COL cands"
    want = {base + c for c in cols}
    match = set()
    for rva, size in spans:
        blob = span_bytes(img, rva, size)
        if blob is None:
            continue
        for i in range(0, len(blob) - 8, 8):
            if struct.unpack_from("<Q", blob, i)[0] in want:
                match.add(rva + i + 8)
    if len(match) != 1:
        return None, f"{len(match)} vtable cands"
    return next(iter(match)), None


def pdata_extents(img, entries):
    """Map each primary pdata entry to the end of its chained fragment group."""
    buf = img.buf
    try:
        e = struct.unpack_from("<I", buf, 0x3C)[0]
        if buf[e:e + 4] != b"PE\x00\x00":
            return {}
        dd = e + 24 + 112
        exc_rva, exc_sz = struct.unpack_from("<II", buf, dd + 8 * 3)
    except (struct.error, IndexError):
        return {}
    off = img.rva2off(exc_rva)
    if off is None:
        return {}
    ranges = {}
    for i in range(exc_sz // 12):
        begin, end, unwind = struct.unpack_from("<III", buf, off + i * 12)
        if begin:
            ranges[begin] = (end, unwind)
    out = {}
    for i, start in enumerate(entries):
        if start not in ranges:
            continue
        end, _unwind = ranges[start]
        j = i
        while j + 1 < len(entries):
            nxt = entries[j + 1]
            nxt_range = ranges.get(nxt)
            if nxt != end or nxt_range is None:
                break
            nxt_end, nxt_unwind = nxt_range
            uoff = img.rva2off(nxt_unwind)
            if uoff is None or uoff >= len(buf):
                break
            header = buf[uoff]
            version = header & 7
            flags = (header >> 3) & 0x1F
            if version != 1 or not (flags & 4):  # UNW_FLAG_CHAININFO
                break
            end = nxt_end
            j += 1
        out[start] = end
    return out


def extract_wire_constants(img, func_rva, end_rva):
    """Recover (funcHash, fencepost) from a wrapper's append-helper writes.

    Both constants are stored with `mov dword ptr [mem], imm32` and passed to
    the same out-of-line 4-byte append helper shortly afterwards. Restricting
    the scan to the wrapper's logical extent keeps adjacent functions out.
    """
    if end_rva is None or end_rva <= func_rva:
        return None, "empty wrapper extent"
    o = img.rva2off(func_rva)
    if o is None:
        return None, "wrapper RVA not mapped"
    code = bytes(img.buf[o:o + min(HASH_WINDOW, end_rva - func_rva)])
    groups = {}
    for i in range(len(code) - 6):
        if code[i] != 0xC7:
            continue
        modrm = code[i + 1]
        if modrm == 0x45:
            length, imm_off = 7, i + 3
        elif modrm == 0x44 and i + 2 < len(code) and code[i + 2] == 0x24:
            length, imm_off = 8, i + 4
        elif modrm == 0x85:
            length, imm_off = 11, i + 6
        elif modrm == 0x84 and i + 2 < len(code) and code[i + 2] == 0x24:
            length, imm_off = 11, i + 7
        else:
            continue
        if i + length > len(code):
            continue
        imm = struct.unpack_from("<I", code, imm_off)[0]
        if imm == 0:
            continue
        for j in range(i + length, min(i + length + 40, len(code) - 4)):
            if code[j] in (0xC3, 0xCC):
                break
            if code[j] == 0xE8:
                target = func_rva + j + 5 + struct.unpack_from("<i", code, j + 1)[0]
                groups.setdefault(target, []).append(imm)
                break
    pairs = [values for values in groups.values()
             if len(values) == 2 and values[0] != values[1]]
    if len(pairs) != 1:
        return None, f"{len(pairs)} append-helper constant pairs"
    funchash, fencepost = pairs[0]
    return (f"{funchash:08X}", f"{fencepost:08X}"), None


def resolve_iface(spec, img, spans, base, pdata, extents=None):
    td = find_td(img, spans, spec["td"])
    if td is None:
        return None, None, f'no TD {spec["td"]!r}'
    vt, err = find_vtable(img, spans, td, base)
    if err is not None:
        return None, None, err
    methods = {}
    for name, idx, _argc in spec["methods"]:
        f = _u64(img, vt + idx * 8)
        if f is None:
            return None, None, f"slot {idx} unreadable"
        f -= base
        if f not in pdata:
            return None, None, f"{name}: wrapper {f:#x} is not a pdata entry"
        end = extents.get(f) if extents is not None else None
        if end is None:
            pdata_starts = pdata.keys() if isinstance(pdata, dict) else pdata
            end = min((p for p in pdata_starts if p > f),
                      default=f + HASH_WINDOW)
        constants, err = extract_wire_constants(img, f, end)
        if err is not None:
            return None, None, f"{name}: wrapper {f:#x} {err}"
        methods[name] = (f, constants[0], constants[1])
    return vt, methods, None


def render_toml(resolved) -> str:
    parts = []
    for iface, spec, vt, methods in resolved:
        parts.append("\n".join(
            [f"[{iface}]", f'interface_id = {spec["id"]}',
             f'vtable_rva = "0x{vt:X}"']))
        for name, idx, argc in spec["methods"]:
            wrapper, funchash, fence = methods[name]
            parts.append("\n".join(
                [f"[{iface}.{name}]", f"method_index = {idx}",
                 f'funcHash = "0x{funchash.upper()}"',
                 f'wrapper_rva = "0x{wrapper:X}"',
                 f'fencepost = "0x{fence.upper()}"', f"argc = {argc}"]))
    head = "# MACHINE-GENERATED by tools/resolve_ipc.py - do not hand-edit"
    return head + "\n" + "\n\n".join(parts) + "\n"


def cmd_resolve(args):
    dll = Path(args.dll)
    img = rp.mp.Image(dll)
    spans = data_spans(img)
    if not spans:
        print("FAIL: no data sections")
        return 1
    base = image_base(img.buf)
    entries = sorted(img.pdata_entries())
    pdata = set(entries)
    extents = pdata_extents(img, entries)
    resolved, failed = [], []
    for iface, spec in profiles_for_sha(hashlib.sha256(img.buf).hexdigest()).items():
        vt, methods, err = resolve_iface(spec, img, spans, base, pdata, extents)
        if err is not None:
            failed.append((iface, err))
            print(f"FAIL {iface}: {err}")
        else:
            resolved.append((iface, spec, vt, methods))
            print(f"{iface}: vtable=0x{vt:X} " +
                  " ".join(f"{m}=0x{info[0]:X}" for m, info in methods.items()))
    if args.verify:
        truth = tomllib.load(open(args.verify, "rb"))
        for iface, spec, vt, methods in resolved:
            t = truth.get(iface, {})
            mark = "OK" if t.get("vtable_rva") == f"0x{vt:X}" else \
                f'MISMATCH truth={t.get("vtable_rva")}'
            print(f"{mark} {iface}.vtable_rva")
            for name, idx, _argc in spec["methods"]:
                tm = truth.get(iface, {}).get(name, {})
                mark = "OK" if tm.get("wrapper_rva") == \
                    f'0x{methods[name][0]:X}' else \
                    f'MISMATCH truth={tm.get("wrapper_rva")}'
                print(f"{mark} {iface}.{name}.wrapper_rva")
    if args.out_dir and not failed:
        from hashlib import sha256
        text = render_toml(resolved)
        out = Path(args.out_dir) / "steamclient" / f"{sha256(dll.read_bytes()).hexdigest()}.toml"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, newline="\n")
        print(f"wrote {out}")
    return 1 if failed else 0


def main() -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("resolve")
    r.add_argument("--dll", required=True)
    r.add_argument("--out-dir", default=None)
    r.add_argument("--verify", default=None)
    args = ap.parse_args()
    if args.cmd == "resolve":
        return cmd_resolve(args)
    return 1


if __name__ == "__main__":
    sys.exit(main())
