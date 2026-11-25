"""Synthetic, harmless PE32/PE32+ fixture generator for tests.

``build_pe(...)`` lays out a minimal image: headers, ``.text`` (a single ``ret``), ``.rdata`` (import/delay/export
tables and the requested strings), optional ``.rsrc`` (manifest and version resources) and any extra sections, then
an optional overlay and certificate table. The output is only ever parsed; nothing in the test-suite executes it.
"""
import struct

E_LFANEW = 0x80
COFF_OFF = E_LFANEW + 4
NSEC_OFF = COFF_OFF + 2
OPT_OFF = E_LFANEW + 24
HEADERS_SIZE = 0x400
TEXT = 0x60000020
RDATA = 0x40000040
DATA_RW = 0xC0000040
RWX = 0xE0000020


def align(v, a):
    return (v + a - 1) // a * a


class Blob:
    def __init__(self, rva):
        self.rva, self.data = rva, bytearray()

    def add(self, b, align_to=4):
        self.data += b"\0" * ((-len(self.data)) % align_to)
        off = len(self.data)
        self.data += b
        return off

    def at(self, off):
        return self.rva + off

    def patch(self, off, b):
        self.data[off:off + len(b)] = b


def _vs_node(key, value=b"", children=b"", wtype=0, vlen=None):
    k = key.encode("utf-16-le") + b"\0\0"
    body = k + b"\0" * ((-(6 + len(k))) % 4) + value
    body += b"\0" * ((-(6 + len(body))) % 4) + children
    vlen = len(value) if vlen is None else vlen
    node = struct.pack("<HHH", 6 + len(body), vlen, wtype) + body
    return node + b"\0" * ((-len(node)) % 4)


def version_resource(strings):
    entries = b"".join(_vs_node(k, v.encode("utf-16-le") + b"\0\0", wtype=1, vlen=len(v) + 1) for k, v in strings.items())
    table = _vs_node("040904B0", children=entries, wtype=1)
    sfi = _vs_node("StringFileInfo", children=table, wtype=1)
    fixed = struct.pack("<13I", 0xFEEF04BD, 0x00010000, 0x00010000, 0, 0x00010000, 0, 0x3F, 0, 0x40004, 1, 0, 0, 0)
    return _vs_node("VS_VERSION_INFO", fixed, sfi)


def _rsrc(rva, resources):
    """resources: {type_id: bytes}; one name (id 1) and language (0x409) per type."""
    blob = Blob(rva)
    types = sorted(resources)
    root = blob.add(struct.pack("<IIHHHH", 0, 0, 0, 0, 0, len(types)) + b"\0" * 8 * len(types))
    for i, t in enumerate(types):
        name_dir = blob.add(struct.pack("<IIHHHH", 0, 0, 0, 0, 0, 1) + b"\0" * 8)
        lang_dir = blob.add(struct.pack("<IIHHHH", 0, 0, 0, 0, 0, 1) + b"\0" * 8)
        data_ent = blob.add(b"\0" * 16)
        data = blob.add(resources[t])
        blob.patch(root + 16 + 8 * i, struct.pack("<II", t, 0x80000000 | name_dir))
        blob.patch(name_dir + 16, struct.pack("<II", 1, 0x80000000 | lang_dir))
        blob.patch(lang_dir + 16, struct.pack("<II", 0x409, data_ent))
        blob.patch(data_ent, struct.pack("<IIII", blob.at(data), len(resources[t]), 0, 0))
    return bytes(blob.data)


def build_pe(*, pe64=False, dll=False, imports=None, delay_imports=None, exports=None, export_name="fixture.dll",
             strings=(), utf16_strings=(), extra_sections=(), overlay=b"", certificate=b"", manifest=None, version=None,
             timestamp=0x65000000, subsystem=2, entry_rva=None, machine=None):
    sa, fa = 0x1000, 0x200
    psize = 8 if pe64 else 4
    flag = 1 << 63 if pe64 else 1 << 31
    pfmt = "<Q" if pe64 else "<I"
    text_rva, rdata_rva = 0x1000, 0x2000
    text = b"\xc3" + b"\xcc" * 15
    rd = Blob(rdata_rva)
    dirs = [(0, 0)] * 16

    if imports:
        desc = rd.add(b"\0" * 20 * (len(imports) + 1))
        for i, (dll_name, funcs) in enumerate(imports.items()):
            name = rd.add(dll_name.encode() + b"\0", 2)
            thunks = []
            for fn in funcs:
                if isinstance(fn, int):
                    thunks.append(flag | fn)
                else:
                    thunks.append(rd.at(rd.add(b"\0\0" + fn.encode() + b"\0", 2)))
            table = b"".join(struct.pack(pfmt, t) for t in thunks) + struct.pack(pfmt, 0)
            int_off, iat_off = rd.add(table, 8), rd.add(table, 8)
            rd.patch(desc + 20 * i, struct.pack("<IIIII", rd.at(int_off), 0, 0, rd.at(name), rd.at(iat_off)))
        dirs[1] = (rd.at(desc), 20 * (len(imports) + 1))
    if delay_imports:
        desc = rd.add(b"\0" * 32 * (len(delay_imports) + 1))
        for i, (dll_name, funcs) in enumerate(delay_imports.items()):
            name = rd.add(dll_name.encode() + b"\0", 2)
            hmod = rd.add(b"\0" * 8, 8)
            thunks = [rd.at(rd.add(b"\0\0" + fn.encode() + b"\0", 2)) for fn in funcs]
            table = b"".join(struct.pack(pfmt, t) for t in thunks) + struct.pack(pfmt, 0)
            int_off, iat_off = rd.add(table, 8), rd.add(table, 8)
            rd.patch(desc + 32 * i, struct.pack("<IIIIIIII", 1, rd.at(name), rd.at(hmod), rd.at(iat_off), rd.at(int_off), 0, 0, 0))
        dirs[13] = (rd.at(desc), 32 * (len(delay_imports) + 1))
    if exports:
        names = sorted(exports)
        edir = rd.add(b"\0" * 40)
        dll_name = rd.add(export_name.encode() + b"\0", 2)
        funcs = rd.add(b"".join(struct.pack("<I", text_rva) for _ in names))
        name_ptrs = [rd.at(rd.add(n.encode() + b"\0", 2)) for n in names]
        aon = rd.add(b"".join(struct.pack("<I", p) for p in name_ptrs))
        aoo = rd.add(b"".join(struct.pack("<H", i) for i in range(len(names))))
        rd.patch(edir, struct.pack("<IIHHIIIIIII", 0, 0, 0, 0, rd.at(dll_name), 1, len(names), len(names),
                                   rd.at(funcs), rd.at(aon), rd.at(aoo)))
        dirs[0] = (rd.at(edir), len(rd.data) - edir)
    for s in strings:
        rd.add((s.encode() if isinstance(s, str) else s) + b"\0", 1)
    for s in utf16_strings:
        rd.add(s.encode("utf-16-le") + b"\0\0", 2)
    if not rd.data:
        rd.add(b"\0" * 16)

    sections = [(".text", text, TEXT, None), (".rdata", bytes(rd.data), RDATA, None)]
    next_rva = align(rdata_rva + len(rd.data), sa)
    resources = {}
    if manifest is not None:
        resources[24] = manifest.encode() if isinstance(manifest, str) else manifest
    if version is not None:
        resources[16] = version_resource(version)
    if resources:
        rs = _rsrc(next_rva, resources)
        dirs[2] = (next_rva, len(rs))
        sections.append((".rsrc", rs, RDATA, None))
        next_rva = align(next_rva + len(rs), sa)
    for name, data, chars, *rest in extra_sections:
        sections.append((name, data, chars, rest[0] if rest else None))

    nsec = len(sections)
    opt_size = 240 if pe64 else 224
    assert OPT_OFF + opt_size + 40 * nsec <= HEADERS_SIZE, "too many sections for the fixed header size"
    body, table, raw_ptr, rva = bytearray(), bytearray(), HEADERS_SIZE, 0x1000
    size_code = size_init = 0
    for name, data, chars, vsize in sections:
        raw = data + b"\0" * ((-len(data)) % fa)
        vs = vsize if vsize is not None else max(len(data), 1)
        table += struct.pack("<8sIIIIIIHHI", name.encode()[:8], vs, rva, len(raw), raw_ptr if raw else 0, 0, 0, 0, 0, chars)
        body += raw
        raw_ptr += len(raw)
        if chars & 0x20:
            size_code += len(raw)
        else:
            size_init += len(raw)
        rva = align(rva + max(vs, len(raw), 1), sa)
    size_image = rva

    tail = bytearray(overlay)
    if certificate:
        tail += b"\0" * ((-(HEADERS_SIZE + len(body) + len(tail))) % 8)
        dirs[4] = (HEADERS_SIZE + len(body) + len(tail), len(certificate))
        tail += certificate

    machine = machine if machine is not None else (0x8664 if pe64 else 0x14C)
    chars = (0x0022 if pe64 else 0x0102) | (0x2000 if dll else 0)
    coff = struct.pack("<HHIIIHH", machine, nsec, timestamp, 0, 0, opt_size, chars)
    entry = text_rva if entry_rva is None else entry_rva
    image_base = (0x180000000 if dll else 0x140000000) if pe64 else (0x10000000 if dll else 0x400000)
    if pe64:
        opt = struct.pack("<HBBIIIIIQIIHHHHHHIIIIHHQQQQII", 0x20B, 14, 0, size_code, size_init, 0, entry, text_rva,
                          image_base, sa, fa, 6, 0, 0, 0, 6, 0, 0, size_image, HEADERS_SIZE, 0, subsystem, 0x8160,
                          0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    else:
        opt = struct.pack("<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII", 0x10B, 14, 0, size_code, size_init, 0, entry, text_rva,
                          rdata_rva, image_base, sa, fa, 6, 0, 0, 0, 6, 0, 0, size_image, HEADERS_SIZE, 0, subsystem,
                          0x8140, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    opt += b"".join(struct.pack("<II", *d) for d in dirs)
    assert len(opt) == opt_size
    dos = bytearray(b"MZ" + b"\0" * 0x3A + struct.pack("<I", E_LFANEW))
    dos += b"\0" * (E_LFANEW - len(dos))
    header = bytes(dos) + b"PE\0\0" + coff + opt + bytes(table)
    header += b"\0" * (HEADERS_SIZE - len(header))
    return header + bytes(body) + bytes(tail)


def patch(data, off, b):
    out = bytearray(data)
    out[off:off + len(b)] = b
    return bytes(out)


def section_table_offset(pe64=False):
    return OPT_OFF + (240 if pe64 else 224)


def data_dir_offset(index, pe64=False):
    return OPT_OFF + (112 if pe64 else 96) + 8 * index


HARMLESS_IMPORTS = {
    "KERNEL32.dll": ["GetModuleHandleW", "ExitProcess", "CreateProcessW", "VirtualAllocEx", "WriteProcessMemory",
                     "CreateRemoteThread", "LoadLibraryW", "GetProcAddress"],
    "USER32.dll": ["SetWindowsHookExW", "GetAsyncKeyState", "MessageBoxW"],
    "ADVAPI32.dll": ["RegSetValueExW", "RegOpenKeyExW", "OpenProcessToken", "AdjustTokenPrivileges", "LookupPrivilegeValueW"],
    "WS2_32.dll": [3, 4, 23],
    "WININET.dll": ["InternetOpenW", "InternetOpenUrlW", "InternetReadFile"],
}
