"""Bounded, non-executing PE32/PE32+ parser, raw string extraction and entropy.

Standard library only and free of package imports: it runs inside the isolated worker (``python -I -S -B
worker.py``) as a top-level module, and the parent imports it for ``sanitize`` and in tests. It only reads the bytes
it is handed: it never opens files, never loads libraries and never executes anything. Every count, size and offset
read from the file is treated as hostile: lookups are bounds-checked, loops are capped by ``LIMITS``, and problems
that do not prevent parsing are reported as ``anomalies`` instead of raising.
"""
import collections
import math
import re
import struct
from datetime import datetime, timezone

PARSER_VERSION = "1.0.0"

LIMITS = {
    "max_sections": 96,
    "max_import_dlls": 1024,
    "max_imports_per_dll": 8192,
    "max_imports": 32768,
    "max_exports_counted": 65536,
    "max_exports_listed": 2048,
    "max_resources": 4096,
    "max_name_len": 256,
    "min_string_len": 5,
    "max_strings": 20000,
    "max_string_len": 1024,
    "max_tls_callbacks": 64,
    "max_debug_entries": 16,
    "max_anomalies": 64,
}

MACHINES = {
    0x0: ("UNKNOWN", "unknown"), 0x14C: ("I386", "x86"), 0x8664: ("AMD64", "x64"), 0xAA64: ("ARM64", "arm64"),
    0xA641: ("ARM64EC", "arm64"), 0x1C0: ("ARM", "arm"), 0x1C2: ("THUMB", "arm"), 0x1C4: ("ARMNT", "arm"),
    0x200: ("IA64", "ia64"), 0xEBC: ("EBC", "ebc"),
}
SUBSYSTEMS = {
    0: "unknown", 1: "native", 2: "windows_gui", 3: "windows_cui", 5: "os2_cui", 7: "posix_cui", 8: "native_windows",
    9: "windows_ce_gui", 10: "efi_application", 11: "efi_boot_service_driver", 12: "efi_runtime_driver", 13: "efi_rom",
    14: "xbox", 16: "windows_boot_application",
}
FILE_CHARS = {
    0x0001: "relocs_stripped", 0x0002: "executable_image", 0x0020: "large_address_aware", 0x0100: "32bit_machine",
    0x0200: "debug_stripped", 0x0400: "removable_run_from_swap", 0x0800: "net_run_from_swap", 0x1000: "system",
    0x2000: "dll", 0x4000: "up_system_only",
}
DLL_CHARS = {
    0x0020: "high_entropy_va", 0x0040: "dynamic_base", 0x0080: "force_integrity", 0x0100: "nx_compat",
    0x0200: "no_isolation", 0x0400: "no_seh", 0x0800: "no_bind", 0x1000: "appcontainer", 0x2000: "wdm_driver",
    0x4000: "guard_cf", 0x8000: "terminal_server_aware",
}
SECTION_CHARS = {
    0x00000020: "code", 0x00000040: "initialized_data", 0x00000080: "uninitialized_data", 0x02000000: "discardable",
    0x04000000: "not_cached", 0x08000000: "not_paged", 0x10000000: "shared", 0x20000000: "execute",
    0x40000000: "read", 0x80000000: "write",
}
RT_TYPES = {
    1: "cursor", 2: "bitmap", 3: "icon", 4: "menu", 5: "dialog", 6: "string", 7: "fontdir", 8: "font", 9: "accelerator",
    10: "rcdata", 11: "messagetable", 12: "group_cursor", 14: "group_icon", 16: "version", 17: "dlginclude",
    19: "plugplay", 20: "vxd", 21: "anicursor", 22: "aniicon", 23: "html", 24: "manifest",
}
VERSION_KEYS = ("CompanyName", "FileDescription", "FileVersion", "InternalName", "LegalCopyright", "OriginalFilename",
                "ProductName", "ProductVersion")
ERROR_CODES = ("not_pe", "truncated", "bad_dos_header", "bad_pe_signature", "bad_optional_header", "unsupported_pe",
               "parser_error")

U16 = struct.Struct("<H")
U32 = struct.Struct("<I")
U64 = struct.Struct("<Q")
COFF = struct.Struct("<HHIIIHH")
PE32_OPT = struct.Struct("<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII")
PE64_OPT = struct.Struct("<HBBIIIIIQIIHHHHHHIIIIHHQQQQII")
PE32_FIELDS = ("magic", "linker_major", "linker_minor", "size_code", "size_init", "size_uninit", "entry", "base_code",
               "base_data", "image_base", "section_align", "file_align", "os_major", "os_minor", "image_major",
               "image_minor", "subsystem_major", "subsystem_minor", "win32_version", "size_image", "size_headers",
               "checksum", "subsystem", "dll_chars", "stack_reserve", "stack_commit", "heap_reserve", "heap_commit",
               "loader_flags", "nrva")
PE64_FIELDS = tuple(f for f in PE32_FIELDS if f != "base_data")
DIRENT = struct.Struct("<II")
SECTION = struct.Struct("<8sIIIIIIHHI")
IMPORT_DESC = struct.Struct("<IIIII")
DELAY_DESC = struct.Struct("<IIIIIIII")
EXPORT_DIR = struct.Struct("<IIHHIIIIIII")
RES_DIR = struct.Struct("<IIHHHH")
RES_DATA = struct.Struct("<IIII")
DEBUG_DIR = struct.Struct("<IIHHIIII")
TLS32 = struct.Struct("<IIII")
TLS64 = struct.Struct("<QQQQ")

_UNSAFE = re.compile("[\x00-\x1f\x7f-\x9f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff\ufff9-\ufffb\ud800-\udfff]")


def _esc(m):
    c = ord(m.group())
    return f"\\x{c:02x}" if c < 0x100 else f"\\u{c:04x}"


def sanitize(value, max_len=512):
    """Display-safe text: control, bidi-override, zero-width and surrogate characters are escaped, length capped."""
    s = value if isinstance(value, str) else str(value)
    s = _UNSAFE.sub(_esc, s)
    if len(s) > max_len:
        s = s[:max_len - 1] + "\u2026"
    return s


def _flags(value, table):
    return [name for bit, name in sorted(table.items()) if value & bit]


def _entropy_of(hist, total):
    if not total:
        return None
    ent = 0.0
    for c in hist:
        if c:
            p = c / total
            ent -= p * math.log2(p)
    return round(ent, 4)


def _histogram(mv, a, b):
    counts = collections.Counter(mv[a:b])
    return [counts.get(i, 0) for i in range(256)]


def entropy(buf, ranges=None):
    """Shannon entropy (bits per byte, 0-8) of ``buf`` or of the given ``[(start, end), ...]`` slices of it."""
    mv = memoryview(buf)
    hist, total = [0] * 256, 0
    for a, b in (ranges or [(0, len(mv))]):
        if b > a:
            hist = [x + y for x, y in zip(hist, _histogram(mv, a, b))]
            total += b - a
    return _entropy_of(hist, total)


def span_entropies(buf, spans):
    """Entropy of each ``(start, end)`` span of ``buf`` (``None`` when empty), reading every byte at most once however
    the spans overlap.

    The span boundaries split the buffer into disjoint segments; each segment covered by some span is counted once and
    a span's histogram is a difference of prefix sums. Overlapping or duplicated section headers therefore cost one
    pass over the covered bytes instead of one pass per header (QA-31)."""
    mv = memoryview(buf)
    points = sorted({p for a, b in spans if b > a for p in (a, b)})
    index = {p: i for i, p in enumerate(points)}
    covered = [False] * max(len(points) - 1, 0)
    for a, b in spans:
        if b > a:
            for i in range(index[a], index[b]):
                covered[i] = True
    prefix = [[0] * 256]
    for i, is_covered in enumerate(covered):
        if is_covered:
            prefix.append([x + y for x, y in zip(prefix[-1], _histogram(mv, points[i], points[i + 1]))])
        else:
            prefix.append(prefix[-1])
    out = []
    for a, b in spans:
        if b <= a:
            out.append(None)
            continue
        lo, hi = prefix[index[a]], prefix[index[b]]
        out.append(_entropy_of([y - x for x, y in zip(lo, hi)], b - a))
    return out


class PEError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code, self.message = code, message


class _PE:
    def __init__(self, data, limits):
        self.d, self.n, self.L = data, len(data), limits
        self.anomalies = []
        self.secs = []
        self.size_headers = 0

    def note(self, msg):
        msg = sanitize(msg, 300)
        if len(self.anomalies) < self.L["max_anomalies"] and msg not in self.anomalies:
            self.anomalies.append(msg)

    def unpack(self, st, off):
        if off is None or off < 0 or off + st.size > self.n:
            return None
        return st.unpack_from(self.d, off)

    def u32(self, off):
        v = self.unpack(U32, off)
        return None if v is None else v[0]

    def ptr(self, off):
        v = self.unpack(U64 if self.pe64 else U32, off)
        return None if v is None else v[0]

    def cstr(self, off, maxlen=None):
        """NUL-terminated ASCII name at a file offset; None if out of bounds or unterminated within ``maxlen``."""
        if off is None or off < 0 or off >= self.n:
            return None
        maxlen = maxlen or self.L["max_name_len"]
        end = self.d.find(b"\0", off, min(self.n, off + maxlen + 1))
        if end < 0:
            return None
        return self.d[off:end].decode("ascii", "backslashreplace")

    def rva_to_off(self, rva):
        if rva is None or rva < 0:
            return None
        for s in self.secs:
            span = max(s["vsize"], s["rsize"])
            if s["va"] <= rva < s["va"] + span:
                delta = rva - s["va"]
                if delta >= s["rsize"]:
                    return None  # zero-filled at load time, not present in the file
                off = s["ptr"] + delta
                return off if off < self.n else None
        if rva < self.size_headers and rva < self.n:
            return rva
        return None

    def cstr_rva(self, rva):
        return self.cstr(self.rva_to_off(rva))

    def section_of(self, rva):
        for s in self.secs:
            if s["va"] <= rva < s["va"] + max(s["vsize"], s["rsize"]):
                return s
        return None

    # -- headers

    def parse(self):
        d, n = self.d, self.n
        if n < 0x40:
            raise PEError("truncated", "file is smaller than a DOS header")
        if d[:2] != b"MZ":
            raise PEError("not_pe", "file does not start with an MZ header")
        lfanew = U32.unpack_from(d, 0x3C)[0]
        if lfanew < 4 or lfanew >= n:
            raise PEError("bad_dos_header", "e_lfanew points outside the file")
        if d[lfanew:lfanew + 2] in (b"NE", b"LE", b"LX"):
            raise PEError("unsupported_pe", "16-bit NE/LE/LX executables are not supported")
        if lfanew + 24 > n:
            raise PEError("truncated", "file ends inside the PE header")
        if d[lfanew:lfanew + 4] != b"PE\0\0":
            raise PEError("bad_pe_signature", "PE signature is missing")
        machine, nsec, ts, _, _, opt_size, chars = COFF.unpack_from(d, lfanew + 4)
        opt = lfanew + 24
        if opt + 2 > n:
            raise PEError("truncated", "optional header is missing")
        magic = U16.unpack_from(d, opt)[0]
        if magic == 0x10B:
            st, names, self.pe64 = PE32_OPT, PE32_FIELDS, False
        elif magic == 0x20B:
            st, names, self.pe64 = PE64_OPT, PE64_FIELDS, True
        elif magic == 0x107:
            raise PEError("unsupported_pe", "ROM images are not supported")
        else:
            raise PEError("bad_optional_header", "unknown optional header magic")
        if opt_size < st.size:
            raise PEError("bad_optional_header", "SizeOfOptionalHeader is smaller than the optional header")
        if opt + st.size > n:
            raise PEError("truncated", "optional header is truncated")
        f = dict(zip(names, st.unpack_from(d, opt)))
        self.image_base, self.size_headers = f["image_base"], f["size_headers"]

        nrva, room = f["nrva"], (opt_size - st.size) // DIRENT.size
        if nrva > 16:
            self.note(f"NumberOfRvaAndSizes is {nrva}; only 16 data directories exist")
        if nrva > room:
            self.note("data directory count exceeds SizeOfOptionalHeader")
        count = min(nrva, 16, room)
        self.dirs = [(self.unpack(DIRENT, opt + st.size + 8 * i) or (0, 0)) if i < count else (0, 0) for i in range(16)]

        self._sections(opt + opt_size, nsec, f["file_align"])
        imports, truncated = [], False
        dll_count = self._imports(imports)
        delay_count = self._delay_imports(imports)
        if len(imports) >= self.L["max_imports"]:
            truncated = True
            self.note(f"import list truncated at {self.L['max_imports']} entries")
        exports = self._exports()
        resources = self._resources()
        tls = self._tls()
        debug = self._debug()
        overlay = self._overlay()
        cert_off, cert_size = self.dirs[4]
        certificate = None
        if cert_off and cert_size:
            certificate = {"offset": cert_off, "size": cert_size, "in_file": cert_off + cert_size <= n}
            if not certificate["in_file"]:
                self.note("certificate table extends beyond the end of the file")

        ep = f["entry"]
        ep_sec = self.section_of(ep) if ep else None
        if ep == 0 and not chars & 0x2000:
            self.note("entry point is zero in a non-DLL image")
        elif ep and ep_sec is None and ep >= self.size_headers:
            self.note("entry point is outside every section")
        elif ep_sec is not None and not ep_sec["chars"] & 0x20000000:
            self.note(f"entry point is in section {ep_sec['name']!r}, which is not marked executable")

        mname, arch = MACHINES.get(machine, (f"0x{machine:04x}", "unknown"))
        out = {
            "pe_type": "PE32+" if self.pe64 else "PE32",
            "machine": mname, "machine_raw": machine, "arch": arch,
            "timestamp": _ts(ts), "timestamp_raw": ts,
            "subsystem": SUBSYSTEMS.get(f["subsystem"], f"unknown_{f['subsystem']}"), "subsystem_raw": f["subsystem"],
            "is_dll": bool(chars & 0x2000),
            "characteristics": _flags(chars, FILE_CHARS),
            "dll_characteristics": _flags(f["dll_chars"], DLL_CHARS),
            "entry_point": ep, "entry_section": ep_sec["name"] if ep_sec else None,
            "image_base": f"0x{f['image_base']:0{16 if self.pe64 else 8}x}",
            "size_of_image": f["size_image"], "size_of_headers": f["size_headers"], "checksum": f["checksum"],
            "linker_version": f"{f['linker_major']}.{f['linker_minor']}",
            "os_version": f"{f['os_major']}.{f['os_minor']}",
            "subsystem_version": f"{f['subsystem_major']}.{f['subsystem_minor']}",
            "section_count_declared": nsec,
            "sections": [{k: s[k] for k in ("name", "virtual_address", "virtual_size", "raw_offset", "raw_size",
                                             "entropy", "characteristics", "characteristics_raw")} for s in self.secs],
            "import_count": len(imports), "import_dll_count": dll_count + delay_count, "imports_truncated": truncated,
            "export_count": exports["count"], "export_count_declared": exports["declared"],
            "export_name": exports["name"], "exports": exports["items"], "exports_truncated": exports["truncated"],
            "resources": resources,
            "overlay_size": overlay["size"] - overlay["certificate_bytes"], "overlay": overlay,
            "tls": tls, "dotnet": bool(self.dirs[14][0]), "certificate": certificate, "debug": debug,
            "anomalies": self.anomalies,
        }
        return out, imports

    def _sections(self, sec_off, nsec, file_align):
        n, maxs = self.n, self.L["max_sections"]
        if nsec == 0:
            self.note("no sections")
        if nsec > maxs:
            self.note(f"declares {nsec} sections; only the first {maxs} were parsed")
        for i in range(min(nsec, maxs)):
            v = self.unpack(SECTION, sec_off + SECTION.size * i)
            if v is None:
                self.note("section table is truncated")
                break
            raw_name, vsize, va, rsize, ptr, _, _, _, _, ch = v
            name = sanitize(raw_name.split(b"\0", 1)[0].decode("ascii", "backslashreplace"), 32)
            ptr_al = ptr & ~0x1FF if file_align >= 0x200 else ptr
            start, end = min(ptr_al, n), min(ptr_al + rsize, n)
            if rsize and ptr_al + rsize > n:
                self.note(f"section {name!r} raw data extends beyond the end of the file")
            if vsize > 0x40000000 or rsize > 0x40000000:
                self.note(f"section {name!r} declares an implausibly large size")
            self.secs.append({"name": name, "va": va, "vsize": vsize, "rsize": rsize, "ptr": ptr_al, "chars": ch,
                              "virtual_address": va, "virtual_size": vsize, "raw_offset": ptr, "raw_size": rsize,
                              "file_end": end, "entropy": None, "span": (start, end),
                              "characteristics": _flags(ch, SECTION_CHARS), "characteristics_raw": ch})
        spans = [sec.pop("span") for sec in self.secs]
        for sec, ent in zip(self.secs, span_entropies(self.d, spans)):
            sec["entropy"] = ent

    # -- imports

    def _thunks(self, dll, thunk_rva, out, delay, va_based=False):
        size = 8 if self.pe64 else 4
        flag = 1 << 63 if self.pe64 else 1 << 31
        off = self.rva_to_off(thunk_rva) if thunk_rva else None
        if off is None:
            if thunk_rva:
                self.note(f"import thunks for {dll!r} are outside the file")
            return
        for j in range(self.L["max_imports_per_dll"] + 1):
            if len(out) >= self.L["max_imports"]:
                return
            if j == self.L["max_imports_per_dll"]:
                self.note(f"import list of {dll!r} truncated at {j} entries")
                return
            v = self.ptr(off + size * j)
            if v is None:
                self.note(f"import thunks for {dll!r} are truncated")
                return
            if v == 0:
                return
            if v & flag:
                out.append([dll, None, v & 0xFFFF, delay])
                continue
            rva = v - self.image_base if va_based and v >= self.image_base else v & 0x7FFFFFFF
            noff = self.rva_to_off(rva)
            name = self.cstr(noff + 2) if noff is not None else None
            if name is None:
                self.note(f"invalid import name reference in {dll!r}")
                name = "<invalid>"
            out.append([dll, name, None, delay])

    def _imports(self, out):
        rva, _ = self.dirs[1]
        if not rva:
            return 0
        off = self.rva_to_off(rva)
        if off is None:
            self.note("import directory is outside the file")
            return 0
        count = 0
        for i in range(self.L["max_import_dlls"] + 1):
            desc = self.unpack(IMPORT_DESC, off + IMPORT_DESC.size * i)
            if desc is None:
                self.note("import directory is truncated")
                break
            oft, _, _, name_rva, ft = desc
            if name_rva == 0 and ft == 0:
                break
            if i == self.L["max_import_dlls"]:
                self.note(f"import directory truncated at {i} DLLs")
                break
            dll = self.cstr_rva(name_rva) or "<invalid>"
            count += 1
            self._thunks(dll, oft or ft, out, False)
        return count

    def _delay_imports(self, out):
        rva, _ = self.dirs[13]
        if not rva:
            return 0
        off = self.rva_to_off(rva)
        if off is None:
            self.note("delay-load import directory is outside the file")
            return 0
        count = 0
        for i in range(self.L["max_import_dlls"] + 1):
            desc = self.unpack(DELAY_DESC, off + DELAY_DESC.size * i)
            if desc is None:
                self.note("delay-load import directory is truncated")
                break
            attrs, name_rva, _, _, int_rva = desc[:5]
            if name_rva == 0:
                break
            if i == self.L["max_import_dlls"]:
                self.note(f"delay-load import directory truncated at {i} DLLs")
                break
            va_based = not attrs & 1
            if va_based:
                name_rva = name_rva - self.image_base if name_rva >= self.image_base else name_rva
                int_rva = int_rva - self.image_base if int_rva >= self.image_base else int_rva
            dll = self.cstr_rva(name_rva) or "<invalid>"
            count += 1
            self._thunks(dll, int_rva, out, True, va_based)
        return count

    # -- exports

    def _exports(self):
        res = {"count": 0, "declared": 0, "name": None, "items": [], "truncated": False}
        rva, size = self.dirs[0]
        if not rva:
            return res
        off = self.rva_to_off(rva)
        e = self.unpack(EXPORT_DIR, off)
        if e is None:
            self.note("export directory is outside the file")
            return res
        _, _, _, _, name_rva, base, nfuncs, nnames, aof, aon, aoo = e
        res["name"] = self.cstr_rva(name_rva)
        res["declared"] = nfuncs
        cap = self.L["max_exports_counted"]
        if nfuncs > cap or nnames > cap:
            self.note(f"export directory declares {nfuncs} functions and {nnames} names; at most {cap} were read")
        res["count"] = min(nfuncs, cap)
        aof_off, aon_off, aoo_off = self.rva_to_off(aof), self.rva_to_off(aon), self.rva_to_off(aoo)
        listed = self.L["max_exports_listed"]
        named = set()
        if nnames and (aon_off is None or aoo_off is None):
            self.note("export name tables are outside the file")
        elif nnames:
            for i in range(min(nnames, cap)):
                name_ptr = self.u32(aon_off + 4 * i)
                idx = self.unpack(U16, aoo_off + 2 * i)
                if name_ptr is None or idx is None:
                    self.note("export name table is truncated")
                    break
                idx = idx[0]
                named.add(idx)
                if len(res["items"]) >= listed:
                    res["truncated"] = True
                    continue
                name = self.cstr_rva(name_ptr) or "<invalid>"
                res["items"].append({"name": name, "ordinal": base + idx, "forwarder": self._forwarder(aof_off, idx, nfuncs, rva, size)})
        if aof_off is not None:
            for idx in range(min(nfuncs, cap)):
                if len(res["items"]) >= listed:
                    res["truncated"] = True
                    break
                if idx in named:
                    continue
                f_rva = self.u32(aof_off + 4 * idx)
                if f_rva is None:
                    break
                if f_rva:
                    res["items"].append({"name": None, "ordinal": base + idx, "forwarder": self._forwarder(aof_off, idx, nfuncs, rva, size)})
        return res

    def _forwarder(self, aof_off, idx, nfuncs, dir_rva, dir_size):
        if aof_off is None or idx >= nfuncs:
            return None
        f_rva = self.u32(aof_off + 4 * idx)
        if f_rva and dir_rva <= f_rva < dir_rva + dir_size:
            return self.cstr_rva(f_rva)
        return None

    # -- resources

    def _res_name(self, base_off, field):
        off = base_off + (field & 0x7FFFFFFF)
        ln = self.unpack(U16, off)
        if ln is None:
            return "<invalid>"
        raw = self.d[off + 2: off + 2 + min(ln[0], self.L["max_name_len"]) * 2]
        return sanitize(raw.decode("utf-16-le", "replace"), self.L["max_name_len"])

    def _resources(self):
        rva, _ = self.dirs[2]
        res = {"count": 0, "types": [], "by_type": {}, "total_size": 0, "version_info": None, "manifest": None}
        if not rva:
            return res
        base = self.rva_to_off(rva)
        if base is None:
            self.note("resource directory is outside the file")
            return res
        by_type = collections.Counter()
        leaves = []
        visited = set()
        seen = 0
        stack = [(base, 0, None)]
        while stack:
            doff, depth, tkey = stack.pop()
            if doff in visited:
                self.note("resource directory contains a loop")
                continue
            visited.add(doff)
            hdr = self.unpack(RES_DIR, doff)
            if hdr is None:
                self.note("resource directory is truncated")
                continue
            for j in range(hdr[4] + hdr[5]):
                if seen >= self.L["max_resources"]:
                    self.note(f"resource tree truncated at {seen} entries")
                    stack.clear()
                    break
                seen += 1
                ent = self.unpack(DIRENT, doff + RES_DIR.size + DIRENT.size * j)
                if ent is None:
                    self.note("resource directory entries are truncated")
                    break
                name_field, data_field = ent
                key = tkey
                if depth == 0:
                    key = self._res_name(base, name_field) if name_field & 0x80000000 else RT_TYPES.get(name_field, str(name_field))
                child = base + (data_field & 0x7FFFFFFF)
                if data_field & 0x80000000:
                    if depth >= 2:
                        self.note("resource tree is deeper than three levels")
                        continue
                    stack.append((child, depth + 1, key))
                    continue
                de = self.unpack(RES_DATA, child)
                if de is None:
                    self.note("resource data entry is outside the file")
                    continue
                res["count"] += 1
                res["total_size"] += de[1]
                by_type[key] += 1
                if key in ("version", "manifest") and len(leaves) < 8:
                    leaves.append((key, de[0], de[1]))
        res["by_type"] = dict(sorted(by_type.items()))
        res["types"] = sorted(by_type)
        for key, d_rva, d_size in leaves:
            off = self.rva_to_off(d_rva)
            if off is None:
                continue
            blob = self.d[off:off + min(d_size, 65536)]
            if key == "version" and res["version_info"] is None:
                res["version_info"] = _version_info(blob) or None
            elif key == "manifest" and res["manifest"] is None:
                res["manifest"] = _manifest(blob)
        return res

    # -- misc directories

    def _tls(self):
        rva, _ = self.dirs[9]
        if not rva:
            return None
        t = self.unpack(TLS64 if self.pe64 else TLS32, self.rva_to_off(rva))
        if t is None:
            self.note("TLS directory is outside the file")
            return {"present": True, "callbacks": None}
        cb_va = t[3]
        callbacks = 0
        if cb_va:
            off = self.rva_to_off(cb_va - self.image_base) if cb_va >= self.image_base else None
            size = 8 if self.pe64 else 4
            if off is None:
                callbacks = None
            else:
                for i in range(self.L["max_tls_callbacks"]):
                    v = self.ptr(off + size * i)
                    if not v:
                        break
                    callbacks += 1
        return {"present": True, "callbacks": callbacks}

    def _debug(self):
        rva, size = self.dirs[6]
        out = {"pdb": None, "entries": 0}
        if not rva:
            return out
        off = self.rva_to_off(rva)
        if off is None:
            self.note("debug directory is outside the file")
            return out
        for i in range(min(size // DEBUG_DIR.size, self.L["max_debug_entries"])):
            e = self.unpack(DEBUG_DIR, off + DEBUG_DIR.size * i)
            if e is None:
                break
            out["entries"] += 1
            if e[4] == 2 and out["pdb"] is None:  # IMAGE_DEBUG_TYPE_CODEVIEW
                ptr = e[7]
                if self.d[ptr:ptr + 4] == b"RSDS":
                    out["pdb"] = self.cstr(ptr + 24, 260)
        return out

    def _overlay(self):
        n = self.n
        ends = [s["ptr"] + s["rsize"] for s in self.secs if s["rsize"]]
        data_end = max(ends) if ends else self.size_headers
        size = n - data_end if data_end < n else 0
        cert_off, cert_size = self.dirs[4]
        cert_bytes = 0
        ranges = [(data_end, n)] if size else []
        if size and cert_off and cert_size and cert_off >= data_end and cert_off + cert_size <= n:
            cert_bytes = cert_size
            ranges = [(data_end, cert_off), (cert_off + cert_size, n)]
        return {"offset": data_end if size else None, "size": size, "certificate_bytes": cert_bytes,
                "entropy": entropy(self.d, ranges) if size - cert_bytes > 0 else None}


def _ts(ts):
    if not ts:
        return None
    try:
        return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return None


def _utf16z(buf, pos, end):
    i = pos
    end = min(end, len(buf), pos + 512)
    while i + 1 < end:
        if buf[i] == 0 and buf[i + 1] == 0:
            return buf[pos:i].decode("utf-16-le", "replace"), i + 2
        i += 2
    return None, end


def _version_info(blob):
    """StringFileInfo key/value pairs from a VS_VERSIONINFO resource (bounded walk, allowlisted keys)."""
    out = {}
    budget = [512]

    def walk(pos, end, depth):
        while pos + 6 <= end and budget[0] > 0:
            budget[0] -= 1
            wlen, vlen, _ = struct.unpack_from("<HHH", blob, pos)
            if wlen < 6:
                return
            nend = min(pos + wlen, end)
            key, after = _utf16z(blob, pos + 6, nend)
            if key is None:
                return
            vpos = (after + 3) & ~3
            if depth == 0:
                walk((vpos + vlen + 3) & ~3, nend, 1)
            elif depth == 1:
                if key == "StringFileInfo":
                    walk(vpos, nend, 2)
            elif depth == 2:
                walk(vpos, nend, 3)
            elif key in VERSION_KEYS and key not in out:
                raw = blob[vpos:min(vpos + vlen * 2, nend)]
                out[key] = sanitize(raw.decode("utf-16-le", "replace").rstrip("\0"), 256)
            pos = (nend + 3) & ~3

    walk(0, len(blob), 0)
    return out


_LEVEL = re.compile(rb"requestedExecutionLevel[^>]{0,200}?level\s*=\s*[\"']([A-Za-z]{1,40})[\"']")
_UIACCESS = re.compile(rb"uiAccess\s*=\s*[\"'](true|false)[\"']", re.I)
_AUTOELEVATE = re.compile(rb"<(?:\w+:)?autoElevate>\s*true\s*<", re.I)


def _manifest(blob):
    level = _LEVEL.search(blob)
    ui = _UIACCESS.search(blob)
    return {"execution_level": level.group(1).decode("ascii") if level else None,
            "ui_access": (ui.group(1).lower() == b"true") if ui else None,
            "auto_elevate": bool(_AUTOELEVATE.search(blob))}


def parse_pe(data, limits=None):
    """Return ``(pe_summary: dict, imports: [[dll, name|None, ordinal|None, delay], ...])`` or raise PEError."""
    L = dict(LIMITS)
    L.update(limits or {})
    return _PE(data, L).parse()


def extract_strings(data, min_len=5, max_count=20000, max_len=1024):
    """Printable-ASCII and UTF-16LE (ASCII range) runs: ``([[offset, encoding, value, length], ...], seen, truncated)``.

    Each encoding is scanned for at most ``max_count`` matches; the merged list keeps the first ``max_count`` by offset.
    """
    found, truncated = [], False
    for enc, rx, width in (("ascii", re.compile(rb"[\x20-\x7e]{%d,}" % min_len), 1),
                           ("utf16le", re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % min_len), 2)):
        n = 0
        for m in rx.finditer(data):
            if n >= max_count:
                truncated = True
                break
            n += 1
            raw = m.group()
            length = len(raw) // width
            raw = raw[:max_len * width]
            value = raw.decode("ascii") if width == 1 else raw.decode("utf-16-le")
            found.append([m.start(), enc, value, length])
    found.sort(key=lambda s: s[0])
    seen = len(found)
    if seen > max_count:
        truncated = True
        found = found[:max_count]
    return found, seen, truncated


def analyze(data, limits=None):
    """Everything the worker reports for one file. Never raises for hostile input; parser bugs become ``parser_error``."""
    L = dict(LIMITS)
    L.update({k: v for k, v in (limits or {}).items() if k in LIMITS and isinstance(v, int) and not isinstance(v, bool) and v > 0})
    out = {"v": 1, "ok": True, "parser_version": PARSER_VERSION,
           "file": {"size": len(data), "entropy": entropy(data)},
           "is_mz": data[:2] == b"MZ", "pe": None, "pe_error": None, "imports": []}
    if out["is_mz"]:
        try:
            out["pe"], out["imports"] = _PE(data, L).parse()
        except PEError as e:
            out["pe_error"] = {"code": e.code, "message": e.message}
        except (struct.error, IndexError, ValueError, OverflowError, RecursionError, KeyError, TypeError) as e:
            out["pe_error"] = {"code": "parser_error", "message": f"PE parsing stopped: {type(e).__name__}"}
    strings, seen, truncated = extract_strings(data, L["min_string_len"], L["max_strings"], L["max_string_len"])
    out.update({"strings": strings, "strings_seen": seen, "strings_truncated": truncated})
    return out
