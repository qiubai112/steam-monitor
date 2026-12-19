import importlib.util
import struct
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "ri", Path(__file__).parent / ".." / "tools" / "resolve_ipc.py")
ri = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ri)


class FlatImg:
    """Flat addressable image: put() then rva2off()/buf work on real RVAs."""

    def __init__(self, base=0x1000):
        self.base = base
        self.buf = bytearray(0x20000)

    def put(self, rva, data):
        self.buf[rva - self.base:rva - self.base + len(data)] = bytes(data)

    def rva2off(self, rva):
        return rva - self.base


RDATA, RSZ = 0x2000, 0x4000
SPANS = [(RDATA, RSZ)]
TD = b".?AVIClientUserMap@@"
TD_RVA = RDATA + 0x100
COL_RVA = RDATA + 0x200
VT_RVA = 0x5000
WRAP = VT_RVA + 0x1000  # value held in the vtable slot, not its address
BASE = 0x140000000
APPEND = 0x18000


def wire_seq(rva, value, wide=False):
    """Emit mov [stack], imm32 + lea args + call append-helper."""
    if wide:
        head = b"\xC7\x84\x24\x80\x00\x00\x00" + struct.pack("<I", value)
        tail = b"\x48\x8D\x94\x24\x80\x00\x00\x00\x48\x8D\x4C\x24\x30"
    else:
        head = b"\xC7\x45\x30" + struct.pack("<I", value)
        tail = b"\x48\x8D\x55\x30\x48\x8D\x4D\xC0"
    call_rva = rva + len(head) + len(tail)
    call = b"\xE8" + struct.pack("<i", APPEND - (call_rva + 5))
    return head + tail + call


def mkimg(entries=(), with_td=True, with_col=True, col_sig=1,
          vt_slot_val=None, wrapper_hash=True, first="D6FC3200",
          second="D7058CA5"):
    img = FlatImg()
    if with_td:
        img.put(TD_RVA, b"\x00" * 16 + TD + b"\x00")
    if with_col:
        img.put(COL_RVA, struct.pack("<IIIII", col_sig, 0, 0, TD_RVA, 0x9999))
        img.put(VT_RVA - 8, struct.pack("<Q", BASE + COL_RVA))
    slotval = WRAP if vt_slot_val is None else vt_slot_val
    img.put(VT_RVA + 10 * 8, struct.pack("<Q", BASE + slotval))
    if wrapper_hash:
        # Second write is past a split-prologue boundary at WRAP+0x68.
        img.put(WRAP + 0x20, wire_seq(WRAP + 0x20, int(first, 16)))
        img.put(WRAP + 0x80, wire_seq(WRAP + 0x80, int(second, 16), wide=True))
    ctx_entries = list(entries) or [WRAP]
    return img, ctx_entries


class TestLocateTd(unittest.TestCase):
    def test_found(self):
        img, _ = mkimg()
        self.assertEqual(ri.find_td(img, SPANS, TD), TD_RVA)

    def test_absent(self):
        img, _ = mkimg(with_td=False)
        self.assertIsNone(ri.find_td(img, SPANS, TD))


class TestLocateVtable(unittest.TestCase):
    def test_found(self):
        img, _ = mkimg()
        self.assertEqual(
            ri.find_vtable(img, SPANS, TD_RVA, BASE),
            (VT_RVA, None))

    def test_no_col_fails(self):
        img, _ = mkimg(with_col=False)
        v, e = ri.find_vtable(img, SPANS, TD_RVA, BASE)
        self.assertIsNone(v)
        self.assertIn("0 COL", e)

    def test_bad_sig_col_ignored(self):
        img, _ = mkimg(col_sig=0)
        v, e = ri.find_vtable(img, SPANS, TD_RVA, BASE)
        self.assertIsNone(v)
        self.assertIn("0 COL", e)

    def test_no_ref_fails(self):
        img, _ = mkimg()
        img.put(VT_RVA - 8, struct.pack("<Q", 0xDEAD))
        v, e = ri.find_vtable(img, SPANS, TD_RVA, BASE)
        self.assertIsNone(v)
        self.assertIn("0 vtable", e)

    def test_two_refs_fail(self):
        img, _ = mkimg()
        img.put(VT_RVA + 0x800 - 8, struct.pack("<Q", BASE + COL_RVA))
        v, e = ri.find_vtable(img, SPANS, TD_RVA, BASE)
        self.assertIsNone(v)
        self.assertIn("2 vtable", e)


class TestWireConstants(unittest.TestCase):
    def test_ok(self):
        img, entries = mkimg()
        values, err = ri.extract_wire_constants(img, WRAP, WRAP + 0x100)
        self.assertIsNone(err)
        self.assertEqual(values, ("D6FC3200", "D7058CA5"))

    def test_missing_pair_fails(self):
        img, entries = mkimg(wrapper_hash=False)
        values, err = ri.extract_wire_constants(img, WRAP, WRAP + 0x100)
        self.assertIsNone(values)
        self.assertIn("0 append-helper constant pairs", err)

    def test_next_function_boundary_hides_second_write(self):
        img, entries = mkimg()
        values, err = ri.extract_wire_constants(img, WRAP, WRAP + 0x68)
        self.assertIsNone(values)
        self.assertIn("0 append-helper constant pairs", err)

    def test_extended_fragment_covers_second_write(self):
        img, entries = mkimg(entries=[WRAP, WRAP + 0x68])
        extents = ri.pdata_extents(img, entries)
        self.assertEqual(extents, {})
        values, err = ri.extract_wire_constants(img, WRAP, WRAP + 0x100)
        self.assertIsNone(err)
        self.assertEqual(values, ("D6FC3200", "D7058CA5"))

    def test_rerolled_constants_are_extracted(self):
        img, _ = mkimg(wrapper_hash=False)
        img.put(WRAP + 0x20, wire_seq(WRAP + 0x20, 0x09607EC0))
        img.put(WRAP + 0x80, wire_seq(WRAP + 0x80, 0x0AFF7152, wide=True))
        values, err = ri.extract_wire_constants(img, WRAP, WRAP + 0x100)
        self.assertIsNone(err)
        self.assertEqual(values, ("09607EC0", "0AFF7152"))

    def test_stable_profile_is_sha_specific(self):
        self.assertIs(ri.profiles_for_sha(ri.STABLE_1792618285_SHA), ri.STABLE_1792618285)
        self.assertIs(ri.profiles_for_sha("other"), ri.IPC_IFACES)


class TestPdataExtents(unittest.TestCase):
    def test_contiguous_chained_fragments_are_merged(self):
        class RvaImage:
            def __init__(self):
                self.buf = bytearray(0x5000)

            def rva2off(self, rva):
                return rva

        img = RvaImage()
        struct.pack_into("<I", img.buf, 0x3C, 0x80)
        img.buf[0x80:0x84] = b"PE\x00\x00"
        struct.pack_into("<II", img.buf, 0x80 + 24 + 112 + 24, 0x2000, 5 * 12)
        ranges = [
            (0x6000, 0x6068, 0x2100),
            (0x6068, 0x60FC, 0x2110),
            (0x60FC, 0x61C0, 0x2120),
            (0x61C0, 0x6280, 0x2130),
            (0x6300, 0x6380, 0x2140),
        ]
        for i, (begin, end, unwind) in enumerate(ranges):
            struct.pack_into("<III", img.buf, 0x2000 + i * 12, begin, end, unwind)
        img.buf[0x2100] = 1
        img.buf[0x2110] = 0x21  # version 1, UNW_FLAG_CHAININFO
        img.buf[0x2120] = 0x21
        img.buf[0x2130] = 1
        img.buf[0x2140] = 0x21  # chain flag, but gap from previous range

        entries = [r[0] for r in ranges]
        extents = ri.pdata_extents(img, entries)
        self.assertEqual(extents[0x6000], 0x61C0)
        self.assertEqual(extents[0x61C0], 0x6280)
        self.assertEqual(extents[0x6300], 0x6380)


class TestResolveIface(unittest.TestCase):
    SPEC = {"id": 1, "td": TD,
            "methods": [("GetSteamID", 10, 0)]}

    def test_happy_path(self):
        img, entries = mkimg()
        vt, methods, err = ri.resolve_iface(
            self.SPEC, img, SPANS, BASE, set(entries))
        self.assertIsNone(err)
        self.assertEqual(vt, VT_RVA)
        self.assertEqual(methods["GetSteamID"],
                         (WRAP, "D6FC3200", "D7058CA5"))

    def test_bad_slot_fails(self):
        img, entries = mkimg()
        img.put(VT_RVA + 10 * 8, struct.pack("<Q", BASE + 0x9999))
        vt, methods, err = ri.resolve_iface(
            self.SPEC, img, SPANS, BASE, set(entries))
        self.assertIsNone(vt)
        self.assertIn("not a pdata entry", err)

    def test_split_wrapper_uses_extent_and_extracts_values(self):
        img, entries = mkimg(first="09607EC0", second="0AFF7152")
        vt, methods, err = ri.resolve_iface(
            self.SPEC, img, SPANS, BASE, {WRAP, WRAP + 0x68},
            {WRAP: WRAP + 0x100})
        self.assertIsNone(err)
        self.assertEqual(vt, VT_RVA)
        self.assertEqual(methods["GetSteamID"],
                         (WRAP, "09607EC0", "0AFF7152"))

    def test_missing_constants_fails(self):
        img, entries = mkimg(wrapper_hash=False)
        vt, methods, err = ri.resolve_iface(
            self.SPEC, img, SPANS, BASE, set(entries),
            {WRAP: WRAP + 0x100})
        self.assertIsNone(vt)
        self.assertIn("append-helper constant pairs", err)


class TestRenderToml(unittest.TestCase):
    def test_schema_matches_upstream(self):
        spec = {"id": 1, "td": TD,
                "methods": [("GetSteamID", 10, 0)]}
        text = ri.render_toml([("IClientUser", spec, 0x1324AF0,
                                {"GetSteamID":
                                 (0x79F3C0, "D6FC3200", "D7058CA5")})])
        self.assertEqual(text, """\
# MACHINE-GENERATED by tools/resolve_ipc.py - do not hand-edit
[IClientUser]
interface_id = 1
vtable_rva = "0x1324AF0"

[IClientUser.GetSteamID]
method_index = 10
funcHash = "0xD6FC3200"
wrapper_rva = "0x79F3C0"
fencepost = "0xD7058CA5"
argc = 0
""")


if __name__ == "__main__":
    unittest.main()
