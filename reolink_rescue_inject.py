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
    '{"arm32":{"arch":"arm32","size":10936,"relocs":[116,384,548,596,704,708,856,860,1120,1124,1128,1132,'
    '1764,1768,1772,1776,1780,1788,1792,1796,1800,1804,1808,1812,5900,5908,5912,5916,5920,5924,5928,5932,'
    '5936,5940,5944,5948,5952,5956,5960,5964,5968,5972,5976,5980,5984,5988,6004,6008,6012,6016,6020,6024,'
    '6028,6032,6036,6044,6048,6052,6056,6060,6064,6068,6072,6076,6080,6084,6088,6092,6096,6100,6108,6112,'
    '6116,6124,6128,6132,6136,6140,6144,6148,6152,6156,6160,6164,6168,6172,6176,6180,6184,6188,6192,6196,'
    '6200,6204,6208,6212,6216,6220,6224,6228,6232,6236,6240,6244,6248,6252,6256,6260,6264,6268,6272,6276,'
    '6280,6284,6288,6292,6296],"cfg":9888,"entry":0,"data":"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'
    'A=="},"arm64":{"arch":"arm64","size":10080,"relocs":[],"cfg":8856,"entry":0,"data":"eNrtWXt0VPWd/957'
    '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"}}')
# ---- BLOBS END

if __name__ == '__main__':
    main()
