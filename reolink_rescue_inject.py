#!/usr/bin/env python3
"""Inject the TFTP rescue into any Reolink firmware with a Novatek U-Boot (Hikvision-style unbrick).

usage: python reolink_rescue_inject.py <firmware.pak|.paks> [-o out] [options]

What it does
  1. reads the package (classic PAK with 32/64-bit fields, PAKS with 32/64-bit fields), checks all CRCs
  2. takes the U-Boot out of its container (plain Novatek image, BCL1/LZ77 compressed image, or the
     eMMC boot image of the NT17EM boards) and analyses it: boot command and its cmd_tbl entry,
     relocation entry, run_command / printf / env_get, U-Boot's own memory use
  3. reads the board's device tree: DRAM map (nvt_memory_cfg), reserved memory, flash type and
     partition table (NOR / NAND / eMMC + device index)
  4. fills in the rescue configuration (TFTP and read-back buffers, partitions to write, board
     checks), relocates the prebuilt rescue code for this U-Boot and hooks the boot command
  5. writes a new package with only the uboot section changed (CRCs, sizes, versions updated)
Refuses (with a reason) anything it cannot handle safely. Nothing is ever written to a camera here.

The camera side: every boot asks 192.168.1.11 (U-Boot default serverip) for "firmware.pak"; serve any
original Reolink firmware for that camera with tftp_rescue_server.py. loader / uboot / atf / para are
never written by the rescue, so it survives every TFTP recovery (but an app / web upgrade with a
package that carries a uboot section replaces it).

Python 3.8+, standard library only.
"""
import argparse
import base64
import json
import os
import re
import struct
import sys
import time
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import nvtfdt      # noqa: E402
import reopkg      # noqa: E402
import ubootan     # noqa: E402

INJECTOR_VERSION = '1.1 (2026-12-09)'

# sections the rescue never writes (boot chain, settings, scratch)
NEVER_WRITE = {'loader', 'uboot', 'u-boot', 'uboot1', 'uboot2', 'atf', 'bl31', 'tee', 'teeos', 'optee', 'spl',
               'fdt.restore', 'uenv', 'env', 'para', 'sp', 'ext_para', 'download', 'backup', 'all', 'mbr',
               'stitch', 'rtos'}
WRITE_FIRST = ['kernel', 'rootfs']      # then the others in flash order, fdt last
MiB = 0x100000

FLASH_NOR, FLASH_NAND, FLASH_EMMC = 1, 2, 3


class InjectError(Exception):
    pass


def log(*a):
    print(*a, flush=True)


# ------------------------------------------------------------------ blobs
def load_blobs():
    """prebuilt rescue code: blob_<arch>.bin/.json next to this script (development) or embedded"""
    out = {}
    for a in ('arm32', 'arm64'):
        jb, bb = os.path.join(HERE, f'blob_{a}.json'), os.path.join(HERE, f'blob_{a}.bin')
        if os.path.exists(jb) and os.path.exists(bb):
            j = json.load(open(jb))
            j['bin'] = open(bb, 'rb').read()
            out[a] = j
    if len(out) == 2:
        for v in out.values():
            v['blob_version'] = struct.unpack_from('<I', v['bin'], v['cfg'] + 12)[0]
        return out
    if not BLOBS_JSON:
        raise InjectError('no rescue blobs (run build_generic.sh)')
    j = json.loads(''.join(BLOBS_JSON))
    for a, v in j.items():
        v['bin'] = zlib.decompress(base64.b64decode(v['data']))
        v['blob_version'] = struct.unpack_from('<I', v['bin'], v['cfg'] + 12)[0]
    return j


def read_input(path):
    """firmware file, or a Reolink download .zip containing exactly one .pak / .paks"""
    data = open(path, 'rb').read()
    if data[:4] == b'PK\x03\x04':
        import zipfile
        with zipfile.ZipFile(path) as z:
            names = [n for n in z.namelist() if n.lower().endswith(('.pak', '.paks'))]
            if len(names) != 1:
                raise InjectError(f'zip file contains {len(names)} .pak/.paks files (need exactly one)')
            log(f'(using {names[0]} from the zip file)')
            data = z.read(names[0])
            read_input.inner_name = os.path.basename(names[0])
    return data


# ------------------------------------------------------------------ U-Boot containers
def bcl_lz77_decompress(inp, outsize):
    out = bytearray()
    m = inp[0]
    p = 1

    def varint(p):
        y = 0
        while True:
            c = inp[p]
            p += 1
            y = (y << 7) | (c & 0x7f)
            if not c & 0x80:
                return y, p
    while p < len(inp):
        s = inp[p]
        p += 1
        if s == m:
            if inp[p] == 0:
                out.append(m)
                p += 1
            else:
                ln, p = varint(p)
                off, p = varint(p)
                if off > len(out) or off == 0:
                    raise InjectError('BCL1 data corrupt')
                for _ in range(ln):
                    out.append(out[-off])
        else:
            out.append(s)
    if len(out) != outsize:
        raise InjectError(f'BCL1 size mismatch {len(out):#x} != {outsize:#x}')
    return bytes(out)


def bcl_unpack(d):
    """Novatek BCL1 header: 'BCL1', u16 (unused by the loader), u16 algorithm, u32 BE out size, u32 BE in size"""
    algo, = struct.unpack_from('>H', d, 6)
    osz, isz = struct.unpack_from('>II', d, 8)
    if algo != 9:
        raise InjectError(f'BCL1 algorithm {algo} (only 9 = LZ77 is supported)')
    if 16 + isz > len(d):
        raise InjectError('BCL1 block truncated')
    return bcl_lz77_decompress(d[16:16 + isz], osz)


def loader_accepts_raw_uboot(loader):
    """The Novatek loaders that load a BCL1 U-Boot also take an uncompressed one ("uncompressed t.bin"
    path: header word 0x368 = size). Check that string in the (compressed) loader main part."""
    blobs = [loader]
    o = loader.find(b'BCL1')
    while o >= 0:
        try:
            algo, = struct.unpack_from('>H', loader, o + 6)
            osz, isz = struct.unpack_from('>II', loader, o + 8)
            if algo == 9 and isz < len(loader):
                inp = loader[o + 16:o + 16 + isz]
                try:
                    blobs.append(bcl_lz77_decompress(inp, osz))
                except InjectError as e:      # loader main may be split; take what decompresses
                    if 'size mismatch' not in str(e):
                        raise
                    blobs.append(_bcl_partial(inp))
        except (struct.error, IndexError):
            pass
        o = loader.find(b'BCL1', o + 4)
    return any(b'uncompressed t.bin' in b for b in blobs)


def _bcl_partial(inp):
    out = bytearray()
    m, p = inp[0], 1
    try:
        while p < len(inp):
            s = inp[p]
            p += 1
            if s == m:
                if inp[p] == 0:
                    out.append(m)
                    p += 1
                    continue
                vals = []
                for _ in range(2):
                    y = 0
                    while True:
                        c = inp[p]
                        p += 1
                        y = (y << 7) | (c & 0x7f)
                        if not c & 0x80:
                            break
                    vals.append(y)
                for _ in range(vals[0]):
                    out.append(out[-vals[1]])
            else:
                out.append(s)
    except IndexError:
        pass
    return bytes(out)


def paks_crc(b, c=0):
    return reopkg.paks_crc(b, c)


class EmmcBootImage:
    """NT17EM eMMC boot area: loader at 0, then 0x200-byte headed blocks (fdt, atf, uboot) at 256 KiB steps.
    Block header: +0x10 u32 crc of the 0x200 header with this field zeroed, +0x18 u64 data size,
    +0x20 u32 crc of the data (+0x24 flags), data at +0x200."""

    def __init__(self, data):
        self.data = bytearray(data)
        self.blocks = []
        for o in range(0x40000, len(data) - 0x200, 0x40000):
            n, = struct.unpack_from('<Q', data, o + 0x18)
            ck, = struct.unpack_from('<I', data, o + 0x20)
            if not 0 < n <= len(data) - o - 0x200 or paks_crc(data[o + 0x200:o + 0x200 + n]) != ck:
                continue
            h = bytearray(data[o:o + 0x200])
            h[0x10:0x14] = b'\0' * 4
            if paks_crc(bytes(h)) != struct.unpack_from('<I', data, o + 0x10)[0]:
                continue
            self.blocks.append((o, n))
        if not self.blocks:
            raise InjectError('eMMC boot image: no checksummed blocks found')

    def find(self, pred):
        for o, n in self.blocks:
            if pred(bytes(self.data[o + 0x200:o + 0x200 + n])):
                return o, n
        return None

    def replace(self, o, new, limit):
        """limit: end of the area the block may grow into (partition size of the uboot section)"""
        later = [b for b, _ in self.blocks if b > o]
        nxt = min(later) if later else limit
        if 0x200 + len(new) > nxt - o:
            raise InjectError(f'new U-Boot ({len(new):#x}) does not fit its eMMC block ({nxt - o - 0x200:#x})')
        if later:
            self.data[o + 0x200:nxt] = new + b'\0' * (nxt - o - 0x200 - len(new))
        else:       # last block: section ends after it, padded to 512 bytes like the original
            end = o + 0x200 + len(new)
            self.data[o + 0x200:] = new + b'\0' * (-end % 0x200)
        struct.pack_into('<Q', self.data, o + 0x18, len(new))
        struct.pack_into('<I', self.data, o + 0x20, paks_crc(new))
        struct.pack_into('<I', self.data, o + 0x10, 0)
        struct.pack_into('<I', self.data, o + 0x10, paks_crc(bytes(self.data[o:o + 0x200])))
        return bytes(self.data)


def nvt_cksum(d):
    h = struct.unpack('<%dH' % (len(d) // 2), d[:len(d) // 2 * 2])
    return sum(v + i for i, v in enumerate(h)) & 0xffff


# ------------------------------------------------------------------ main logic
class Injector:
    def __init__(self, args):
        self.a = args
        self.notes = []
        self.warn = []

    def note(self, s):
        self.notes.append(s)
        log('  ' + s)

    def warning(self, s):
        self.warn.append(s)
        log('  WARNING: ' + s)

    # ---- step 1: package
    def read_package(self, path):
        data = read_input(path)
        try:
            pk = reopkg.Package(data)
        except ValueError as e:
            raise InjectError(str(e))
        if not pk.crc_ok:
            raise InjectError('package CRC wrong: damaged download? (refusing to build from it)')
        if pk.build() != data:
            raise InjectError('package writer does not reproduce the original byte for byte; format variant not '
                              'supported')
        self.pk = pk
        kind = {'pak32': 'classic PAK', 'pak64': 'classic PAK (64-bit fields)', 'paks': 'PAKS',
                'paks64': 'PAKS (64-bit fields)'}[pk.fmt]
        log(f'package: {os.path.basename(path)} ({len(data)} bytes), {kind}'
            + (f', board {pk.board} {pk.fwver}' if pk.board else f', type {pk.type:#x}'))
        for s in pk.sections:
            if s.data:
                log(f'  {s.name:10s} {len(s.data):#10x} bytes  flash {s.flash_off if s.flash_off is not None else -1:#010x}'
                    f' part {s.part_size or 0:#010x}  ver {s.ver}')

    # ---- step 2: U-Boot
    def extract_uboot(self):
        s = self.pk.get('uboot')
        if not s:
            raise InjectError('package has no uboot section: this firmware cannot carry the rescue '
                              '(use a full firmware for the camera)')
        self.ub_sec = s
        d = s.data
        if self.rescue_present(d):
            pass
        if d[:4] == b'BCL1':
            raw = bcl_unpack(d)
            ld = self.pk.get('loader')
            if not ld or not loader_accepts_raw_uboot(ld.data):
                if not self.a.force_raw_uboot:
                    raise InjectError('U-Boot is BCL1 compressed and the loader could not be shown to accept an '
                                      'uncompressed U-Boot (use --force-raw-uboot only if you know it does)')
                self.warning('loader check for uncompressed U-Boot skipped (--force-raw-uboot)')
            self.container = 'bcl'
            self.note('U-Boot is BCL1/LZ77 compressed; the patched one is stored uncompressed '
                      '(the loader\'s "uncompressed t.bin" path, size from header word 0x368)')
            return raw
        if len(d) > 0x370 and d[0x36c:0x36e] == b'\x55\xaa':
            self.container = 'raw'
            return d
        try:
            em = EmmcBootImage(d)
        except InjectError:
            em = None
        if em:
            hit = em.find(lambda b: len(b) > 0x370 and b[0x36c:0x36e] == b'\x55\xaa' and b'U-Boot 20' in b)
            if hit:
                self.container = 'emmc'
                self.emmc = em
                self.emmc_block = hit
                self.note(f'U-Boot is block {hit[0]:#x} of the eMMC boot image')
                return bytes(em.data[hit[0] + 0x200:hit[0] + 0x200 + hit[1]])
        raise InjectError('U-Boot section format not recognised (not a Novatek U-Boot image)')

    def rescue_present(self, d):
        return False

    # ---- step 3: device tree
    def read_fdt(self):
        s = self.pk.get('fdt')
        cand = []
        if s:
            cand.append(('fdt section', s.data))
        if self.container == 'emmc':
            for o, n in self.emmc.blocks:
                b = bytes(self.emmc.data[o + 0x200:o + 0x200 + n])
                if b[:4] == b'\xd0\x0d\xfe\xed':
                    cand.append((f'eMMC boot image block {o:#x}', b))
        for what, b in cand:
            try:
                info = nvtfdt.NvtInfo(b)
            except Exception as e:
                raise InjectError(f'device tree ({what}) unreadable: {e}')
            if info.mem:
                self.fdt = info
                self.fdt_src = what
                self.fdt_in_package = what == 'fdt section'
                return
        raise InjectError('no device tree with /nvt_memory_cfg found (memory map unknown)')

    # ---- analysis
    def analyse(self, raw):
        try:
            ub = ubootan.UBoot(raw)
        except ubootan.AnalysisError as e:
            raise InjectError(str(e))
        self.ub = ub
        if nvt_cksum(raw) != 0:
            raise InjectError('U-Boot image checksum (Novatek header) is wrong')
        if ub.size_hdr != len(raw):
            raise InjectError(f'U-Boot header size {ub.size_hdr:#x} != image size {len(raw):#x}')
        log(f'U-Boot: {ub.banner}, {ub.arch}, load {ub.load:#x}, {len(raw):#x} bytes')
        if 'RSCUECFG' .encode() in raw:
            raise InjectError('this U-Boot already contains the TFTP rescue (inject into the original firmware)')
        env = ub.default_env()
        bootcmd = env.get('bootcmd', '')
        if not bootcmd:
            raise InjectError('no bootcmd in the default environment')
        first = re.split(r'[\s;]+', bootcmd.strip())[0]
        c = ub.command(first)
        if not c:
            raise InjectError(f'boot command "{first}" (bootcmd={bootcmd!r}) not in the command table')
        self.hook_name = first
        self.cmd_entry, self.orig_fn = c
        slot = self.cmd_entry + ub.cmd_layout()
        if ub.ptr(slot) != self.orig_fn:
            raise InjectError('command function slot mismatch')
        rel = ub.rel_entries_for(slot)
        if not rel and re.search(re.escape(struct.pack('<QQ' if ub.arch == 'arm64' else '<II', slot, 0)), raw):
            raise InjectError('this U-Boot already carries a rescue hook (an earlier per-board build): '
                              'inject into an original Reolink firmware')
        if len(rel) != 1:
            raise InjectError(f'relocation entry for the {first} command: {len(rel)} found (need exactly 1)')
        self.slot, self.rel_off = slot, rel[0]
        self.note(f'hook: bootcmd={bootcmd!r}, "{first}" entry {self.cmd_entry:#x} fn {self.orig_fn:#x}, '
                  f'relocation entry at file offset {self.rel_off:#x}')
        for need in ('tftpboot', 'setenv'):
            if not ub.command(need):
                raise InjectError(f'U-Boot has no "{need}" command')
        try:
            self.f_printf = ub.find_printf()[0]
            self.f_env_get = ub.find_env_get()[0]
            self.f_run = ub.find_run_command()[0]
        except ubootan.AnalysisError as e:
            raise InjectError(str(e))
        if len({self.f_printf, self.f_env_get, self.f_run, self.orig_fn}) != 4:
            raise InjectError('function analysis inconsistent (two functions at one address)')
        self.note(f'run_command {self.f_run:#x}, printf {self.f_printf:#x}, env_get {self.f_env_get:#x}')
        self.env = env
        self.malloc = ub.malloc_len()
        if not self.malloc:
            raise InjectError('could not determine U-Boot malloc size (reserve_malloc pattern not found)')

    # ---- flash / partitions
    def plan_flash(self):
        fd = self.fdt
        secs = {s.name: s for s in self.pk.sections if s.data and s.name}
        # the flash whose partition table matches the package
        best = None
        for f in fd.flashes:
            hits = sum(1 for n, s in secs.items() if n in f['parts'] and f['parts'][n][0] == s.flash_off)
            if hits and (not best or hits > best[0]):
                best = (hits, f)
        if not best:
            raise InjectError('no flash partition table in the device tree matches the package')
        fl = best[1]
        self.flash_kind = fl['kind']
        if fl['kind'] == 'nor':
            self.flash, page, cmd = FLASH_NOR, 4, 'sf'
        elif fl['kind'] == 'nand':
            self.flash, page, cmd = FLASH_NAND, 0x1000, 'nand'
        elif fl['kind'] == 'emmc':
            self.flash, page, cmd = FLASH_EMMC, 0x200, 'mmc'
            if fl['mmc_dev'] is None:
                raise InjectError('eMMC partition table found, but no /aliases mmcN entry for it (device index)')
        else:
            raise InjectError(f'unknown flash type {fl["compatible"]!r}')
        self.mmc_dev = fl['mmc_dev'] or 0
        if not self.ub.command(cmd):
            raise InjectError(f'{fl["kind"]} flash but U-Boot has no "{cmd}" command')
        self.page = page
        parts = []
        for n, s in secs.items():
            if n in NEVER_WRITE:
                continue
            if s.flash_off is None or s.part_size is None:
                raise InjectError(f'section {n}: no flash offset in the package')
            if s.flash_off == 0xffffffff:
                continue
            if n in fl['parts'] and fl['parts'][n] != (s.flash_off, s.part_size):
                raise InjectError(f'section {n}: package {s.flash_off:#x}+{s.part_size:#x} != device tree '
                                  f'{fl["parts"][n][0]:#x}+{fl["parts"][n][1]:#x}')
            if n not in fl['parts']:
                self.warning(f'section {n} is not in the device tree partition table; written by its package offset')
            if s.flash_off % page or s.part_size % page:
                raise InjectError(f'section {n}: offset/size not aligned to {page:#x}')
            if s.flash_off + s.part_size > 1 << 32:
                raise InjectError(f'section {n} lies above 4 GiB')
            # boot chain partitions by offset as well (names vary)
            for bn in ('loader', 'uboot', 'atf', 'fdt.restore'):
                if bn in fl['parts']:
                    bo, bs = fl['parts'][bn]
                    if s.flash_off < bo + bs and bo < s.flash_off + s.part_size:
                        raise InjectError(f'section {n} overlaps the {bn} partition')
            ub = self.pk.get('uboot')
            if ub.flash_off is not None and s.flash_off < ub.flash_off + ub.part_size and \
                    ub.flash_off < s.flash_off + s.part_size:
                raise InjectError(f'section {n} overlaps the uboot section')
            parts.append((n, s.flash_off, s.part_size))
        if not any(p[0] == 'kernel' for p in parts) or not any(p[0] == 'rootfs' for p in parts):
            raise InjectError('package has no kernel / rootfs section to write')

        def order(p):
            if p[0] == 'fdt':
                return (2, 0)
            if p[0] in WRITE_FIRST:
                return (0, WRITE_FIRST.index(p[0]))
            return (1, p[1])
        parts.sort(key=order)
        if len(parts) > 16:
            raise InjectError('more than 16 partitions')
        for n, _, _ in parts:
            if len(n.encode()) > 15:
                raise InjectError(f'partition name {n!r} too long')
        self.parts = parts
        self.note(f'flash: {fl["kind"]} ({fl["path"]}{", mmc dev %d" % self.mmc_dev if self.flash == FLASH_EMMC else ""});'
                  f' rescue writes {", ".join(p[0] for p in parts)}')

    # ---- memory plan
    def plan_memory(self, blob_len, out_size):
        """TFTP buffer and read-back buffer.
        - TFTP buffer: in linuxtmp (Linux' temporary area, unused while U-Boot runs), minus /memreserve/ and,
          for U-Boots whose lmb honours them (2021.10: "no-map" support), /reserved-memory regions.
          Must hold the package plus 8 KiB per image (the rescue aligns the images in place).
        - read-back buffer: largest image of the package; another linuxtmp window, the free part of the
          U-Boot region between its load image and its relocated copy, or the rest of the TFTP window."""
        m = self.fdt.mem
        for k in ('dram', 'linuxtmp', 'uboot'):
            if k not in m:
                raise InjectError(f'/nvt_memory_cfg has no {k} region')
        dram, tmp, ubr = m['dram'], m['linuxtmp'], m['uboot']
        ub = self.ub
        self.dram = dram
        if not (ubr[0] <= ub.load < ubr[0] + ubr[1]):
            raise InjectError(f'U-Boot load address {ub.load:#x} outside the uboot region {ubr[0]:#x}+{ubr[1]:#x}')
        if not (dram[0] <= tmp[0] and tmp[0] + tmp[1] <= dram[0] + dram[1]):
            raise InjectError('linuxtmp lies outside DRAM')
        # where the blob goes: right after the image in the original load area
        base = (ub.load + len(ub.d) + 0xff) & ~0xff
        blob_end = base + blob_len
        # U-Boot relocates to the top of its region: TLB/page tables, code+data+bss, malloc, bd/gd/fdt, stack
        ram_top = ubr[0] + ubr[1]
        mon_len = len(ub.d) + 0x80000         # image + bss (generous)
        if ub.arch == 'arm64':
            bss_end = struct.unpack_from('<Q', ub.d, 0x20)[0]
            if 0 < bss_end < 0x400000:
                mon_len = max(mon_len, bss_end + 0x10000)
        low = ram_top - 0x100000 - mon_len - self.malloc - 0x200000     # tables, fdt copy, stack: 3 MiB slack
        if blob_end + 0x10000 > low:
            raise InjectError(f'rescue code {base:#x}..{blob_end:#x} would collide with U-Boot\'s relocated '
                              f'copy / heap (lowest use about {low:#x})')
        self.base, self.blob_end, self.uboot_low = base, blob_end, low

        def mib_windows(wins):
            out = []
            for wa, ws in wins:
                a0 = (wa + MiB - 1) // MiB * MiB
                a1 = (wa + ws) // MiB * MiB
                if a1 > a0:
                    out.append((a0, a1 - a0))
            return out

        def subtract(wins, holes):
            for a, sz in holes:
                nw = []
                for wa, ws in wins:
                    we = wa + ws
                    if a + sz <= wa or a >= we:
                        nw.append((wa, ws))
                        continue
                    if a > wa:
                        nw.append((wa, a - wa))
                    if a + sz < we:
                        nw.append((a + sz, we - a - sz))
                wins = nw
            return wins
        lmb_reserved_memory = ub.version >= '2020' or b'no-map\0' in ub.d
        # /memreserve/ entries always count; /reserved-memory nodes only where lmb reads them
        holes = list(self.fdt.reserved) if lmb_reserved_memory else list(self.fdt.root['memreserve'])
        holes += [ubr, (0, 0x1000000)]
        tmpw = sorted(mib_windows(subtract([tmp], holes)), key=lambda w: -w[1])
        gap = mib_windows([(blob_end, low - blob_end)])          # inside the U-Boot region
        if not tmpw:
            raise InjectError('no free RAM in linuxtmp for the TFTP buffer')
        S = max(len(self.pk.get(n).data) for n, _, _ in self.parts)
        F = out_size + 0x2000 * len(self.parts) + MiB
        pa, ps = tmpw[0]
        if ps < F:
            raise InjectError(f'the package ({out_size / MiB:.1f} MiB) does not fit the camera\'s largest free RAM '
                              f'window ({ps / MiB:.0f} MiB): it cannot be served by TFTP')
        others = sorted(tmpw[1:] + gap, key=lambda w: -w[1])
        if others and others[0][1] >= S:
            va, vs = others[0]
            pak, pak_max = pa, ps
        else:
            extra = ps - F - S
            if extra < 0:
                raise InjectError(f'not enough RAM for package ({F / MiB:.1f} MiB) + read-back buffer '
                                  f'({S / MiB:.1f} MiB) in a {ps / MiB:.0f} MiB window')
            pak = pa
            pak_max = (F + extra * F // (F + S)) // MiB * MiB
            va, vs = pak + pak_max, ps - pak_max
        pak_max = min(pak_max, 0x7ff00000)
        self.pak, self.pak_max, self.verify, self.verify_max = pak, pak_max, va, vs
        self.note(f'RAM: DRAM {dram[0]:#x}+{dram[1]:#x}, U-Boot region {ubr[0]:#x}+{ubr[1]:#x} (code+heap from '
                  f'~{low:#x}), rescue code {base:#x}..{blob_end:#x}')
        self.note(f'RAM: TFTP buffer {pak:#x}+{pak_max:#x} ({pak_max / MiB:.0f} MiB, package {out_size / MiB:.1f} MiB),'
                  f' read-back {va:#x}+{vs:#x} ({vs / MiB:.0f} MiB, largest image {S / MiB:.1f} MiB)'
                  + ('' if lmb_reserved_memory else '; reserved-memory not used by this U-Boot\'s lmb'))

    # ---- config + blob
    def build_cfg(self, blob):
        arch = self.ub.arch
        P = 'Q' if arch == 'arm64' else 'I'
        cfg = bytearray()
        cfg += b'RSCUECFG' + struct.pack('<II', 1, blob['blob_version'])
        cfg += struct.pack('<' + P * 11, self.cmd_entry, self.orig_fn, self.f_run, self.f_printf, self.f_env_get,
                           self.pak, self.pak_max, self.verify, self.verify_max, self.dram[0], self.dram[1])
        # flash page mmc_dev nparts pak_type kernel_magic flags reserved
        pak_type = self.pk.type if self.pk.fmt in ('pak32', 'pak64') else 0
        k = self.pk.get('kernel').data
        kmagic = 0x56190527 if k[:4] == b'\x27\x05\x19\x56' else 0
        cfg += struct.pack('<8I', self.flash, self.page, self.mmc_dev, len(self.parts), pak_type, kmagic, 0, 0)
        for i in range(16):
            if i < len(self.parts):
                n, o, s = self.parts[i]
                cfg += n.encode().ljust(16, b'\0') + struct.pack('<II', o, s)
            else:
                cfg += b'\0' * 24

        def fs(s, n):
            b = s.encode()
            if len(b) >= n:
                raise InjectError(f'{s!r} too long')
            return b.ljust(n, b'\0')
        fdt_match = ''
        if self.fdt_in_package and self.fdt.compatible:
            fdt_match = self.fdt.compatible[0]
        cam_ip = self.a.cam_ip or ('' if self.env.get('ipaddr') else '192.168.1.99')
        srv_ip = self.a.server_ip or ('' if self.env.get('serverip') else '192.168.1.11')
        name = (self.pk.board or self.model_name())[:31]
        cfg += fs(self.pk.board if self.pk.fmt.startswith('paks') else '', 32) + fs(fdt_match, 48) + \
            fs(self.a.file, 32) + fs(cam_ip, 16) + fs(srv_ip, 16) + fs(name, 32)
        cfg += struct.pack('<I', 0x4746434e)
        self.cfg_desc = dict(board=self.pk.board, pak_type=pak_type, fdt_match=fdt_match, kernel_magic=kmagic,
                             cam_ip=cam_ip or self.env.get('ipaddr'), server_ip=srv_ip or self.env.get('serverip'))
        return bytes(cfg)

    def model_name(self):
        return f'type{self.pk.type:#x}'

    def make_blob(self, blobs):
        arch = self.ub.arch
        b = blobs[arch]
        code = bytearray(b['bin'])
        cfg = self.build_cfg(b)
        co = b['cfg']
        if code[co:co + 8] != b'RSCUECFG':
            raise InjectError('blob cfg marker missing')
        # the compiled struct must have the same size as ours: end magic right after
        if struct.unpack_from('<I', code, co + len(cfg) - 4)[0] != 0x4746434e:
            raise InjectError('blob cfg layout does not match this injector (rebuild blobs)')
        code[co:co + len(cfg)] = cfg
        w = 8 if arch == 'arm64' else 4
        for r in b['relocs']:
            if w == 8:
                struct.pack_into('<Q', code, r, struct.unpack_from('<Q', code, r)[0] + self.base)
            else:
                struct.pack_into('<I', code, r, (struct.unpack_from('<I', code, r)[0] + self.base) & 0xffffffff)
        if b.get('entry', 0) != 0:
            raise InjectError('blob entry is not at offset 0')
        return bytes(code)

    def patch_uboot(self, raw, blob):
        ub = self.ub
        d = bytearray(raw)
        L = ub.load
        if ub.arch == 'arm32':
            struct.pack_into('<II', d, self.rel_off, self.slot, 0)       # R_ARM_NONE
            struct.pack_into('<I', d, self.slot - L, self.base)
        else:
            struct.pack_into('<QQ', d, self.rel_off, self.slot, 0)       # R_AARCH64_NONE (addend kept)
            struct.pack_into('<Q', d, self.slot - L, self.base)
        off = self.base - L
        d += b'\0' * (off - len(d)) + blob
        d += b'\0' * (-len(d) % 4)
        struct.pack_into('<I', d, 0x368, len(d))
        struct.pack_into('<H', d, 0x36e, 0)
        struct.pack_into('<H', d, 0x36e, (-nvt_cksum(d)) & 0xffff)
        assert nvt_cksum(d) == 0
        return bytes(d)

    def wrap_uboot(self, new_raw, dry=False):
        if self.container in ('raw', 'bcl'):
            out = new_raw
        else:
            o, _ = self.emmc_block
            em = EmmcBootImage(bytes(self.emmc.data)) if dry else self.emmc
            out = em.replace(o, new_raw, self.ub_sec.part_size or len(self.emmc.data))
        s = self.ub_sec
        if s.part_size and len(out) > s.part_size:
            raise InjectError(f'patched U-Boot {len(out):#x} bytes > uboot partition {s.part_size:#x}')
        return out

    # ---- versions
    def versions(self):
        pk = self.pk
        if not pk.fmt.startswith('paks'):
            self.note('classic PAK: the camera\'s updater writes every section ("update all"), versions unchanged')
            return
        s = self.ub_sec
        old = s.ver
        if self.a.uboot_ver:
            s.ver = self.a.uboot_ver
        elif old.isdigit():
            s.ver = str(int(old) + 1)
        else:
            s.ver = old + '.r'
        if s.ver == old:
            raise InjectError('uboot section version unchanged')
        # firmware version: Reolink's clients refuse a package "identical with the current version". Seen
        # 12-2026 with only the date suffix changed: the app section still carried the old string (stock
        # packages have app section version == firmware version). So by default the build number goes up
        # by one, the date suffix becomes now, and the app section gets the same string.
        oldfw = pk.fwver
        if self.a.fwver:
            pk.fwver = self.a.fwver
        elif not self.a.keep_fwver:
            stamp = time.strftime('%y%m%d%H%M')
            m = re.match(r'(.*?)(\d+)_(\d{10})$', oldfw)
            if m:
                pk.fwver = f'{m.group(1)}{int(m.group(2)) + 1}_{stamp}'
            else:
                self.warning('firmware version has no <build>_<YYMMDDHHMM> ending, left unchanged; the client may '
                             'refuse it as identical (use --fwver)')
        app = self.pk.get('app')
        if app and app.ver == oldfw and pk.fwver != oldfw:
            app.ver = pk.fwver
        self.note(f'PAKS versions: uboot section {old} -> {s.ver} (the updater skips sections whose version equals '
                  f'the installed one), firmware {oldfw} -> {pk.fwver}'
                  + (', app section version likewise' if app and app.ver == pk.fwver != oldfw else '')
                  + '. The camera itself keeps reporting the version stored inside its app partition.')

    def run(self, path, out):
        self.read_package(path)
        raw = self.extract_uboot()
        self.read_fdt()
        self.analyse(raw)
        self.plan_flash()
        blobs = load_blobs()
        blen = len(blobs[self.ub.arch]['bin'])
        # size of the result does not depend on the configuration: dry run with a placeholder base
        self.base = (self.ub.load + len(raw) + 0xff) & ~0xff
        probe = self.wrap_uboot(self.patch_uboot(raw, b'\0' * blen), dry=True)
        out_size = len(self.pk.orig) - len(self.ub_sec.data) + len(probe)
        self.plan_memory(blen, out_size)
        blob = self.make_blob(blobs)
        new_raw = self.patch_uboot(raw, blob)
        new_sec = self.wrap_uboot(new_raw)
        orig_len = len(self.ub_sec.data)
        self.ub_sec.data = new_sec
        self.versions()
        res = self.pk.build()
        chk = reopkg.Package(res)
        if not chk.crc_ok:
            raise InjectError('internal: output CRC check failed')
        for a_, b_ in zip(self.pk.sections, chk.sections):
            if a_.name != 'uboot' and a_.data != b_.data:
                raise InjectError(f'internal: section {a_.name} changed')
        if len(res) + 0x2000 * len(self.parts) > self.pak_max:
            raise InjectError(f'output package ({len(res)} bytes) is larger than the camera\'s TFTP buffer '
                              f'({self.pak_max} bytes): this firmware could not be served by TFTP')
        open(out, 'wb').write(res)
        log(f'U-Boot: {orig_len:#x} -> {len(new_sec):#x} bytes (partition {self.ub_sec.part_size or 0:#x}), '
            f'rescue code {len(blob):#x} bytes at {self.base:#x}')
        log(f'written {out} ({len(res)} bytes)')
        info = dict(injector=INJECTOR_VERSION, input=os.path.basename(path), output=os.path.basename(out),
                    format=self.pk.fmt, board=self.pk.board, fwver=self.pk.fwver, uboot=self.ub.banner,
                    arch=self.ub.arch, container=self.container, hook=self.hook_name,
                    cmd_entry=self.cmd_entry, orig_fn=self.orig_fn, run_command=self.f_run, printf=self.f_printf,
                    env_get=self.f_env_get, base=self.base, flash=self.flash_kind, mmc_dev=self.mmc_dev,
                    parts=self.parts, pak_addr=self.pak, pak_max=self.pak_max, verify=self.verify,
                    verify_max=self.verify_max, dram=self.dram, blob_version=blobs[self.ub.arch]['blob_version'],
                    cfg=self.cfg_desc, warnings=self.warn)
        return info


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('firmware')
    ap.add_argument('-o', '--out', help='output file (default: <name>.TFTP-rescue.<ext> next to the input)')
    ap.add_argument('--file', default='firmware.pak', help='file name the camera requests (default firmware.pak)')
    ap.add_argument('--cam-ip', default='', help='camera IP during the rescue (default: U-Boot env, 192.168.1.99)')
    ap.add_argument('--server-ip', default='', help='TFTP server IP (default: U-Boot env, 192.168.1.11)')
    ap.add_argument('--uboot-ver', help='PAKS: uboot section version (default: original + 1)')
    ap.add_argument('--fwver', help='PAKS: firmware (and app section) version string (default: build + 1, date = now)')
    ap.add_argument('--keep-fwver', action='store_true', help='PAKS: keep the firmware version string')
    ap.add_argument('--force-raw-uboot', action='store_true', help=argparse.SUPPRESS)
    ap.add_argument('--json', help='write the injection details to this JSON file')
    ap.add_argument('--version', action='version', version=f'reolink_rescue_inject {INJECTOR_VERSION}')
    a = ap.parse_args()
    out = a.out
    if not out:
        base, ext = os.path.splitext(a.firmware)
        if ext.lower() == '.zip':
            try:
                read_input(a.firmware)
            except (InjectError, OSError) as e:
                sys.exit(f'REFUSED: {e}')
            inner = getattr(read_input, 'inner_name', '')
            base, ext = os.path.join(os.path.dirname(a.firmware), os.path.splitext(inner)[0]), os.path.splitext(inner)[1]
        out = base + '.TFTP-rescue' + ext
    if os.path.abspath(out) == os.path.abspath(a.firmware):
        sys.exit('output would overwrite the input')
    log(f'reolink_rescue_inject {INJECTOR_VERSION}')
    try:
        info = Injector(a).run(a.firmware, out)
    except InjectError as e:
        sys.exit(f'REFUSED: {e}')
    if a.json:
        json.dump(info, open(a.json, 'w'), indent=1)


# ---- BLOBS BEGIN (generated by embed_blobs.py)
BLOBS_JSON = (
    '{"arm32":{"arch":"arm32","size":11224,"relocs":[116,384,548,596,704,708,856,860,952,956,960,964,1224'
    ',1228,1232,1236,1868,1872,1876,1880,1884,1892,1896,1900,1904,1908,1912,1916,6004,6012,6016,6020,6024'
    ',6028,6032,6036,6040,6044,6048,6052,6056,6060,6064,6068,6072,6076,6080,6084,6088,6092,6108,6112,6116'
    ',6120,6124,6128,6132,6136,6140,6148,6152,6156,6160,6164,6168,6172,6176,6180,6184,6188,6192,6196,6200'
    ',6204,6212,6216,6220,6228,6232,6236,6240,6244,6248,6252,6256,6260,6264,6268,6272,6276,6280,6284,6288'
    ',6292,6296,6300,6304,6308,6312,6316,6320,6324,6328,6332,6336,6340,6344,6348,6352,6356,6360,6368,6372'
    ',6376,6380,6384,6388,6392,6396,6400],"cfg":10176,"entry":0,"data":"eNrtWX90VNWdv2/eTDIOIzwg2IjRXCDYQ'
    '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'
    'f/3r6VtyeppS1a2/jdWb5a9"},"arm64":{"arch":"arm64","size":10320,"relocs":[],"cfg":9096,"entry":0,"dat'
    'a":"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'
    '7IiIT9iyyJ8wbcOtUaLtvC1yEnZdrzs/KX+Re4bA2sqtRPRknoYAJIK80TfjzG3Zrqc3jt6jHZ9WDAt8YGqjz+nyanI4mXAyzaFZ'
    'G6Kxzp88lExpffZTpxOAwhaZCUyMOY3Y4pcLivwFxdMQc2uoFWmGm5k77HjGzqW1OC3Xbqyr00KwI0GC079uy1J9fmZCQbwmub1F'
    'djY2bNCpaLZMqKHNkqve4/J63IzYvraWWo9s0aAaUChPg2Wj018vNzQDaOucsF3CO9r0Up6eKTsgYib8youBR3AoZAWLjT63s92j'
    'lwVPm9Pv4SqgjTa3NWCBWetvzGD6TascSSY83dC8gZk9YP3a2pUrpsPJbDYnpH3o69Wyq6XJ14iKtET2tWz2IHS3uIBKMIgGkrw5'
    'g9wtzZ6lOpkpKs7GKWj3a9xQ1GQWUrN0A+MboxNkSJxv8c60wLSrmhr8qAKu+pl+mrnT2ch7t8jIc03qJdMVz+9s8hBZ7r3vyyWl'
    'y+4vK3fWutyeOuK/3+75Co1cSQn86FlSKr9I/U8IZFxEdF4icmM5Az/0VSSS/mdfX/WNlVUPrOK5VPr87/O//5+/uoa2ps3ONs9f'
    'M4D+H/4q/of1hxCzn1v587+q9SvtppUPrfhvPSpv2A=="}}')
# ---- BLOBS END

if __name__ == '__main__':
    main()
