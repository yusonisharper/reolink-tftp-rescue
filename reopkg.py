"""Reolink firmware package reader/writer: classic PAK (32/64-bit fields) and PAKS (32/64-bit fields).

PAK32  magic 0x32725913 (or 0x32725923), crc, type; sections {name[32] ver[24] start len}; partitions
       {name[32] a mtd[32] start len}; CRC = crc32(data from first section start .. end, b"\\2\\0\\0\\0"?, section table)
PAK64  same with 8-byte header and start/len fields (aarch64 devices)
PAKS   "SKAP" crc file_size nb_boards ext_len | "DIDB" crc hw[32] fw[32] data_size nb_sections ext_len |
       per image "SGMI" crc name[32] ver[32] len flash_off part_size ext_len + data
PAKS64 same, file_size / data_size / len / flash_off / part_size / image ext_len are 8 bytes (header 24, board 88, image 104)
CRCs: crc32 table without init/final xor (register starts at 0) for both.
"""
import struct
import zlib

PAK_MAGICS = (0x32725913, 0x32725923)
PAKS_MAGICS = (b'SKAP', b'LOER')


def paks_crc(data, crc=0):
    return zlib.crc32(data, crc ^ 0xffffffff) ^ 0xffffffff


def cstr(b):
    return b.split(b'\0')[0].decode('latin1')


class Section:
    def __init__(self, name, ver, data, flash_off=None, part_size=None, mtd=None, raw=None):
        self.name, self.ver, self.data = name, ver, data
        self.flash_off, self.part_size, self.mtd = flash_off, part_size, mtd
        self.raw = raw          # format specific bookkeeping

    def __repr__(self):
        fo = '-' if self.flash_off is None else '%#x' % self.flash_off
        ps = '-' if self.part_size is None else '%#x' % self.part_size
        return f'<{self.name} v={self.ver} len={len(self.data):#x} flash={fo} part={ps}>'


class Package:
    """fmt: 'pak32' 'pak64' 'paks' 'paks64'"""

    def __init__(self, data):
        self.orig = data
        self.sections = []
        self.board = self.fwver = ''
        if len(data) < 16:
            raise ValueError('file too short for a firmware package')
        m = struct.unpack_from('<I', data, 0)[0]
        if data[:4] in PAKS_MAGICS:
            self._parse_paks(data)
        elif m in PAK_MAGICS:
            self._parse_pak(data)
        else:
            raise ValueError('not a Reolink PAK/PAKS file (magic %s)' % data[:4].hex())

    # ---------------- classic PAK ----------------
    def _parse_pak(self, d):
        _, g1, _, g2, _, g3 = struct.unpack_from('<6I', d, 0)
        w = 8 if g1 == 0 and g2 == 0 and g3 == 0 else 4
        self.fmt = 'pak64' if w == 8 else 'pak32'
        F = 'Q' if w == 8 else 'I'
        self.magic, self.crc, self.type = struct.unpack_from('<3' + F, d, 0)
        hdr = 3 * w
        ssz = 56 + 2 * w
        secs = []
        o = hdr
        while True:
            if o + ssz > len(d):
                raise ValueError('PAK section table runs past the end')
            name, ver = d[o:o + 32], d[o + 32:o + 56]
            if secs and name == secs[0][0]:
                break
            start, ln = struct.unpack_from('<2' + F, d, o + 56)
            secs.append((name, ver, start, ln))
            o += ssz
            if len(secs) > 64:
                raise ValueError('PAK: no partition table found')
        self.nsec = len(secs)
        self.sec_table = d[hdr:o]
        parts = []
        for i in range(self.nsec):
            p = d[o:o + 0x4c]
            parts.append((cstr(p[:32]), struct.unpack_from('<I', p, 32)[0], cstr(p[36:68])) +
                         struct.unpack_from('<II', p, 68))
            o += 0x4c
        self.part_table_end = o
        self.data_start = min([s[2] for s in secs if s[3]] or [o])
        if self.data_start < o:
            raise ValueError('PAK data overlaps the header')
        self.pak_parts = parts
        for (name, ver, start, ln), (pn, a, mtd, pst, pln) in zip(secs, parts):
            if start + ln > len(d):
                raise ValueError(f'PAK section {cstr(name)} runs past the end of the file')
            n = cstr(name)
            ok = pn == n and a == pst
            self.sections.append(Section(n, cstr(ver), d[start:start + ln], pst if ok else None,
                                         pln if ok else None, mtd, raw=dict(start=start, name=name, ver=ver,
                                                                           part=(pn, a, mtd, pst, pln))))
        self.crc_ok = self.calc_pak_crc(d, w) == self.crc

    def calc_pak_crc(self, d, w):
        c = paks_crc(d[self.data_start:])
        c = paks_crc(b'\2'.ljust(w, b'\0'), c)      # low byte of the type word, field width
        return paks_crc(d[3 * w:3 * w + self.nsec * (56 + 2 * w)], c)

    # ---------------- PAKS ----------------
    def _parse_paks(self, d):
        magic = d[:4]
        crc, fs32, w3, w4 = struct.unpack_from('<IIII', d, 4)
        # 32-bit fields: size nb ext ; 64-bit: size(8) nb ext
        if fs32 == len(d) and w3 >= 1 and d[20:24] == b'DIDB':
            self.fmt, F, fh = 'paks', 'I', 20
            nb, ext = w3, w4
        elif struct.unpack_from('<Q', d, 8)[0] == len(d) and d[24:28] == b'DIDB':
            self.fmt, F, fh = 'paks64', 'Q', 24
            nb, ext = struct.unpack_from('<II', d, 16)
        else:
            raise ValueError('unsupported PAKS header (file size field does not match / extension data)')
        if nb != 1 or ext != 0:
            raise ValueError(f'PAKS with {nb} boards / {ext} extension bytes is not supported')
        self.magic, self.crc = magic, crc
        o = fh
        bcrc = struct.unpack_from('<I', d, o + 4)[0]
        self.board, self.fwver = cstr(d[o + 8:o + 40]), cstr(d[o + 40:o + 72])
        if F == 'I':
            dsize, ns, bext = struct.unpack_from('<III', d, o + 72)
            o += 84
        else:
            dsize, ns, bext = struct.unpack_from('<QII', d, o + 72)
            o += 88
        if bext:
            raise ValueError('PAKS board extension data not supported')
        self.board_crc = bcrc
        isz = 88 if F == 'I' else 104
        for i in range(ns):
            if d[o:o + 4] != b'SGMI':
                raise ValueError(f'PAKS image header {i} missing')
            ck = struct.unpack_from('<I', d, o + 4)[0]
            name, ver = cstr(d[o + 8:o + 40]), cstr(d[o + 40:o + 72])
            if F == 'I':
                ln, fo, ps, sext = struct.unpack_from('<IIII', d, o + 72)
            else:
                ln, fo, ps, sext = struct.unpack_from('<QQQQ', d, o + 72)
            if sext:
                raise ValueError('PAKS image extension data not supported')
            data = d[o + isz:o + isz + ln]
            if len(data) != ln:
                raise ValueError(f'PAKS image {name} runs past the end')
            self.sections.append(Section(name, ver, data, fo, ps, raw=dict(ck=ck, hdr_off=o)))
            o += isz + ln
        if o != len(d):
            raise ValueError('PAKS images do not end at the end of the file')
        self.crc_ok = (paks_crc(d[8:]) == crc and paks_crc(d[fh + 8:]) == bcrc and
                       all(paks_crc(s.data) == s.raw['ck'] for s in self.sections))

    # ---------------- access / rebuild ----------------
    def get(self, name):
        for s in self.sections:
            if s.name == name and s.data:
                return s
        return None

    def build(self):
        if self.fmt in ('paks', 'paks64'):
            return self._build_paks()
        return self._build_pak()

    def _build_paks(self):
        F = 'I' if self.fmt == 'paks' else 'Q'
        body = b''
        for s in self.sections:
            if len(s.ver.encode()) >= 32:
                raise ValueError('section version too long')
            if s.part_size and len(s.data) > s.part_size:
                raise ValueError(f'{s.name}: {len(s.data):#x} bytes > partition {s.part_size:#x}')
            if F == 'I':
                tail = struct.pack('<IIII', len(s.data), s.flash_off, s.part_size, 0)
            else:
                tail = struct.pack('<QQQQ', len(s.data), s.flash_off, s.part_size, 0)
            body += (b'SGMI' + struct.pack('<I', paks_crc(s.data)) + s.name.encode().ljust(32, b'\0') +
                     s.ver.encode().ljust(32, b'\0') + tail + s.data)
        bt = self.board.encode().ljust(32, b'\0') + self.fwver.encode().ljust(32, b'\0')
        if len(self.fwver.encode()) >= 32:
            raise ValueError('firmware version too long')
        bt += struct.pack('<III', len(body), len(self.sections), 0) if F == 'I' else \
            struct.pack('<QII', len(body), len(self.sections), 0)
        board = b'DIDB' + struct.pack('<I', paks_crc(bt + body)) + bt + body
        fh = 20 if F == 'I' else 24
        total = fh + len(board)
        tail = (struct.pack('<III', total, 1, 0) if F == 'I' else struct.pack('<QII', total, 1, 0)) + board
        return self.magic + struct.pack('<I', paks_crc(tail)) + tail

    def _build_pak(self):
        w = 8 if self.fmt == 'pak64' else 4
        F = 'Q' if w == 8 else 'I'
        hdr = 3 * w
        # keep the original header layout, place section data back to back after the partition table,
        # each section at the same alignment as the original layout
        out = bytearray(self.orig[:self.data_start])
        pos = self.data_start
        st = []
        for s in self.sections:
            if not s.data:
                # empty slots: the 32-bit tool stores the running offset, the 64-bit one 0
                st.append((0 if s.raw['start'] == 0 else pos, 0))
                continue
            if s.part_size and len(s.data) > s.part_size:
                raise ValueError(f'{s.name}: {len(s.data):#x} bytes > partition {s.part_size:#x}')
            st.append((pos, len(s.data)))
            out += s.data
            pos += len(s.data)
        ssz = 56 + 2 * w
        for i, (s, (start, ln)) in enumerate(zip(self.sections, st)):
            o = hdr + i * ssz
            out[o:o + 32] = s.raw['name']
            if len(s.ver.encode()) >= 24:
                raise ValueError('section version too long')
            out[o + 32:o + 56] = s.ver.encode().ljust(24, b'\0')
            struct.pack_into('<2' + F, out, o + 56, start, ln)
        out = bytes(out)
        c = self.calc_pak_crc(out, w)
        out = out[:w] + struct.pack('<' + F, c) + out[2 * w:]
        return out
