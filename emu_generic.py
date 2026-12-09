#!/usr/bin/env python3
"""Run the injected rescue code of a patched Reolink package in Unicorn (ARM32 or AArch64).

usage: emu_generic.py <injected package> <stock package> [--quick]

The U-Boot functions the rescue calls (run_command, printf, env_get) and the original boot command are
Python stubs at their relocated addresses; the commands they receive are executed on a simulated
flash (NOR / NAND / eMMC) and a simulated TFTP server. Modelled from the real U-Boots:
 - gd in r9 / x18, gd->bd at gd[0], bd->bi_dram[0] = (DRAM start, DRAM size) at the offset the real
   bd_t uses (arm32 2019.04: +0x48; arm64 2021.10: +0x60 here, the rescue searches it anyway)
 - tftpboot: lmb = bi_dram[0] (arm64 also reserves sp-4 KiB .. bank end), store_block writes up to the
   lmb end before failing -> anything written over U-Boot itself = camera hangs (FAIL)
 - ARM32 U-Boot runs with SCTLR.A: unaligned word access = data abort (checked in the small runs)
 - nand/mmc write sources must be cache-line aligned, nand writes must hit erased pages
Scenarios: no server, stock package, the injected package itself, damaged / truncated / foreign /
oversized packages, flash write error and read-back mismatch with retry, bd_t without the bank.
"""
import os
import re
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import reopkg          # noqa: E402
import ubootan         # noqa: E402
import reolink_rescue_inject as inj   # noqa: E402
from unicorn import (Uc, UC_ARCH_ARM, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_READ,   # noqa: E402
                     UC_HOOK_MEM_WRITE, UC_HOOK_MEM_UNMAPPED, UcError)
from unicorn import arm_const as A32   # noqa: E402
from unicorn import arm64_const as A64   # noqa: E402

PAGE = 0x1000


def unwrap_uboot(pk):
    s = pk.get('uboot')
    d = s.data
    if d[:4] == b'BCL1':
        return inj.bcl_unpack(d)
    if d[0x36c:0x36e] == b'\x55\xaa':
        return d
    em = inj.EmmcBootImage(d)
    o, n = em.find(lambda b: len(b) > 0x370 and b[0x36c:0x36e] == b'\x55\xaa' and b'U-Boot 20' in b)
    return bytes(em.data[o + 0x200:o + 0x200 + n])


def parse_cfg(raw, arch):
    o = raw.index(b'RSCUECFG')
    P, w = ('Q', 8) if arch == 'arm64' else ('I', 4)
    c = {}
    c['cfg_version'], c['blob_version'] = struct.unpack_from('<II', raw, o + 8)
    names = ['cmd_entry', 'orig_fn', 'run_command', 'printf', 'env_get', 'pak_addr', 'pak_max', 'verify_addr',
             'verify_max', 'dram_start', 'dram_size']
    vals = struct.unpack_from('<' + P * 11, raw, o + 16)
    c.update(zip(names, vals))
    p = o + 16 + 11 * w
    (c['flash'], c['page'], c['mmc_dev'], c['nparts'], c['pak_type'], c['kernel_magic'], c['flags'],
     _) = struct.unpack_from('<8I', raw, p)
    p += 32
    c['parts'] = []
    for i in range(16):
        n = raw[p:p + 16].split(b'\0')[0].decode()
        off, size = struct.unpack_from('<II', raw, p + 16)
        if i < c['nparts']:
            c['parts'].append((n, off, size))
        p += 24
    for k, n in (('board', 32), ('fdt_match', 48), ('file', 32), ('cam_ip', 16), ('server_ip', 16), ('name', 32)):
        c[k] = raw[p:p + n].split(b'\0')[0].decode()
        p += n
    assert struct.unpack_from('<I', raw, p)[0] == 0x4746434e
    c['cfg_off'] = o
    return c


class SparseFlash:
    def __init__(self):
        self.pages = {}

    @staticmethod
    def init_page(i):
        return bytes(((i * 7 + (j >> 5) * 3 + j) & 0xff) for j in range(PAGE)) if False else \
            (struct.pack('<I', i * 2654435761 & 0xffffffff) * (PAGE // 4))

    def _page(self, i):
        p = self.pages.get(i)
        if p is None:
            p = bytearray(self.init_page(i))
            self.pages[i] = p
        return p

    def read(self, off, n):
        out = bytearray()
        while n:
            i, o = divmod(off, PAGE)
            k = min(n, PAGE - o)
            out += self._page(i)[o:o + k]
            off += k
            n -= k
        return bytes(out)

    def write(self, off, data, nand=False):
        p0 = 0
        while p0 < len(data):
            i, o = divmod(off, PAGE)
            k = min(len(data) - p0, PAGE - o)
            pg = self._page(i)
            if nand and any(x != 0xff for x in pg[o:o + k]):
                raise AssertionError(f'NAND write to a page that is not erased at {off:#x}')
            pg[o:o + k] = data[p0:p0 + k]
            off += k
            p0 += k

    def erase(self, off, n):
        assert off % PAGE == 0 and n % PAGE == 0
        for i in range(off // PAGE, (off + n) // PAGE):
            self.pages[i] = bytearray(b'\xff' * PAGE)

    def changed_pages(self):
        return {i for i, p in self.pages.items() if bytes(p) != self.init_page(i)}


class Emu:
    def __init__(self, raw, cfg, arch, fdt_mem, big=False, bd_mode='exact', faults=(), sizes=None):
        self.raw, self.c, self.arch = raw, cfg, arch
        self.ub = ubootan.UBoot(raw)
        self.load = self.ub.load
        self.big = big
        self.bd_mode = bd_mode
        self.faults = set(faults)
        self.log = []
        self.status = []
        self.state = {}
        self.flash = SparseFlash()
        self.flash_written = set()
        c = cfg
        ubr = fdt_mem['uboot']
        ram_top = ubr[0] + ubr[1]
        # relocated U-Boot near the top of its region, like the real one
        self.reloc = (ram_top - 0x100000 - len(raw)) & ~0xffff
        self.ro = self.reloc - self.load
        self.gd = self.reloc - 0x400000
        self.bd = self.gd + 0x200
        self.stack = self.gd - 0x1000
        self.sp_low = self.gd - 0x100000
        self.strpool = self.gd + 0x1000
        mu = Uc(UC_ARCH_ARM64 if arch == 'arm64' else UC_ARCH_ARM, UC_MODE_ARM)
        self.mu = mu
        regions = [(self.load, len(raw) + 0x10000), (self.reloc, len(raw) + 0x10000),
                   (self.sp_low, 0x100000 + 0x10000),
                   (c['pak_addr'], c['pak_max']), (c['verify_addr'], c['verify_max'])]
        self.mapped = []
        for a, n in sorted(regions):
            a0, a1 = a & ~0xfff, (a + n + 0xfff) & ~0xfff
            if self.mapped and a0 <= self.mapped[-1][1]:
                self.mapped[-1] = (self.mapped[-1][0], max(self.mapped[-1][1], a1))
            else:
                self.mapped.append((a0, a1))
        for a0, a1 in self.mapped:
            mu.mem_map(a0, a1 - a0)
        mu.mem_write(self.load, raw)
        mu.mem_write(self.reloc, raw)
        # gd->bd, bd_t with bi_dram[0] at the real offset
        w = 8 if arch == 'arm64' else 4
        self.w = w
        self.bd_off = 0x60 if arch == 'arm64' else 0x48
        if bd_mode == 'none':      # the bank lies beyond the words the rescue searches (40): no download limit
            self.bd_off = 42 * w
        bdw = [0x11111111] * 48
        if bd_mode == 'exact':
            bdw[self.bd_off // w] = c['dram_start']
            bdw[self.bd_off // w + 1] = c['dram_size']
        elif bd_mode == 'loose':     # bank start/size other than the device tree says, still around the buffer
            bdw[self.bd_off // w] = c['dram_start']
            bdw[self.bd_off // w + 1] = c['dram_size'] - 0x100000 if c['dram_size'] > 0x8000000 else 0x7f00000
        elif bd_mode == 'none':
            bdw[self.bd_off // w] = c['dram_start']
            bdw[self.bd_off // w + 1] = c['dram_size']
        P = '<%d%s' % (len(bdw), 'Q' if w == 8 else 'I')
        mu.mem_write(self.gd, struct.pack('<Q' if w == 8 else '<I', self.bd))
        mu.mem_write(self.bd, struct.pack(P, *bdw))
        self.bd0 = bytes(mu.mem_read(self.bd, len(bdw) * w))
        ret = struct.pack('<I', 0xd65f03c0 if arch == 'arm64' else 0xe12fff1e)
        self.stubs = {}
        for k in ('run_command', 'printf', 'env_get', 'orig_fn'):
            a = c[k] + self.ro
            mu.mem_write(a, ret)
            self.stubs[a] = k
            mu.hook_add(UC_HOOK_CODE, self.hook_stub, begin=a, end=a)
        self.sentinel = self.reloc + len(raw) + 0x100
        mu.mem_write(self.sentinel, ret)
        self.env = {'ipaddr': '192.168.1.99', 'serverip': '192.168.1.11', 'netmask': '255.255.255.0'}
        self.served = None
        mu.hook_add(UC_HOOK_MEM_UNMAPPED, self.hook_unmapped)
        if not big:
            mu.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, self.hook_mem)
        self.blob_lo = self.load + len(raw) - 0x4000
        self.blob_hi = self.load + len(raw)

    # ---------------- registers
    def reg(self, i):
        R = A64 if self.arch == 'arm64' else A32
        if self.arch == 'arm64':
            return self.mu.reg_read(getattr(R, f'UC_ARM64_REG_X{i}'))
        return self.mu.reg_read(getattr(R, f'UC_ARM_REG_R{i}'))

    def set_ret(self, v):
        if self.arch == 'arm64':
            self.mu.reg_write(A64.UC_ARM64_REG_X0, v & 0xffffffffffffffff)
        else:
            self.mu.reg_write(A32.UC_ARM_REG_R0, v & 0xffffffff)

    def sp(self):
        return self.mu.reg_read(A64.UC_ARM64_REG_SP if self.arch == 'arm64' else A32.UC_ARM_REG_SP)

    def gdreg(self):
        return self.mu.reg_read(A64.UC_ARM64_REG_X18 if self.arch == 'arm64' else A32.UC_ARM_REG_R9)

    # ---------------- hooks
    def hook_unmapped(self, uc, access, addr, size, value, _):
        pc = uc.reg_read(A64.UC_ARM64_REG_PC if self.arch == 'arm64' else A32.UC_ARM_REG_PC)
        self.state['fault'] = f'unmapped access {addr:#x} size {size} at pc {pc:#x}'
        return False

    def hook_mem(self, uc, access, addr, size, value, _):
        if self.arch == 'arm32' and size >= 4 and addr % 4:
            pc = uc.reg_read(A32.UC_ARM_REG_PC)
            self.state['fault'] = f'ALIGNMENT FAULT {size}-byte access at {addr:#x} (pc {pc:#x})'
            uc.emu_stop()
            return
        if access == UC_HOOK_MEM_WRITE or access == 17:     # UC_MEM_WRITE
            pass
        if access in (17,):
            c = self.c
            ok = (c['pak_addr'] <= addr < c['pak_addr'] + c['pak_max'] or
                  c['verify_addr'] <= addr < c['verify_addr'] + 1024 or        # CRC table
                  self.sp_low <= addr < self.gd + 0x1000 or
                  self.bd <= addr < self.bd + 48 * self.w or
                  self.blob_lo <= addr < self.blob_hi + 0x10000)
            if not ok:
                pc = uc.reg_read(A64.UC_ARM64_REG_PC if self.arch == 'arm64' else A32.UC_ARM_REG_PC)
                self.state['fault'] = f'rescue code wrote to {addr:#x} (pc {pc:#x}), outside its buffers'
                uc.emu_stop()

    def cstr(self, a, n=512):
        b = bytes(self.mu.mem_read(a, n))
        return b[:b.index(b'\0')].decode('latin1')

    def put_str(self, s):
        a = self.strpool
        self.mu.mem_write(a, s.encode() + b'\0')
        self.strpool += 64
        return a

    def fmt(self, f, args):
        out, ai, i = '', 0, 0
        while i < len(f):
            ch = f[i]
            if ch != '%':
                out += ch
                i += 1
                continue
            m = re.match(r'%(0?\d*)(l{0,2})([sdxu%])', f[i:])
            if m.group(3) == '%':
                out += '%'
                i += 2
                continue
            v = args[ai]
            ai += 1
            if m.group(3) == 's':
                out += self.cstr(v)
            elif m.group(3) == 'x':
                out += format(v & 0xffffffff, (m.group(1) or '') + 'x')
            else:
                v &= 0xffffffff
                out += str(v - (1 << 32) if v >= 1 << 31 else v)
            i += m.end()
        return out

    def hook_stub(self, uc, addr, size, _):
        k = self.stubs.get(addr)
        if k is None:
            return
        if self.gdreg() != self.gd:
            self.state['fault'] = 'gd register clobbered'
            uc.emu_stop()
            return
        if k == 'run_command':
            cmd = self.cstr(self.reg(0))
            self.log.append(cmd)
            try:
                r = self.command(cmd)
            except AssertionError as e:
                self.state['fault'] = f'{cmd!r}: {e}'
                uc.emu_stop()
                r = 1
            self.set_ret(r)
        elif k == 'printf':
            if self.arch == 'arm64':
                args = [self.reg(i) for i in range(1, 8)] + list(struct.unpack('<8Q', uc.mem_read(self.sp(), 64)))
            else:
                args = [self.reg(i) for i in range(1, 4)] + list(struct.unpack('<8I', uc.mem_read(self.sp(), 32)))
            s = self.fmt(self.cstr(self.reg(0)), args)
            self.log.append('| ' + s.rstrip())
            self.set_ret(len(s))
        elif k == 'env_get':
            n = self.cstr(self.reg(0))
            self.set_ret(self.put_str(self.env[n]) if n in self.env else 0)
        elif k == 'orig_fn':
            if self.reg(0) != self.c['cmd_entry'] + self.ro:
                self.state['fault'] = 'original boot command got a wrong cmdtp'
            self.state['booted'] = True
            self.set_ret(0)

    # ---------------- U-Boot commands
    def lmb_end(self, addr):
        w = self.w
        st, sz = struct.unpack_from('<QQ' if w == 8 else '<II', bytes(self.mu.mem_read(self.bd + self.bd_off, 2 * w)))
        if not st <= addr < st + sz:
            return None
        end = st + sz
        if self.arch == 'arm64':          # generic arch_lmb_reserve: sp - 4 KiB .. end of its bank
            sp = self.sp() - 4096
            if st <= sp < end:
                end = min(end, sp)
        return end

    def check_part(self, off, n):
        for name, po, ps in self.c['parts']:
            if po <= off and off + n <= po + ps:
                return name
        raise AssertionError(f'flash access {off:#x}+{n:#x} outside the rescue partitions')

    def command(self, cmd):
        c = cmd.split()
        if c[0] == 'setenv':
            if c[1] in ('ipaddr', 'serverip'):
                want = self.c['cam_ip'] if c[1] == 'ipaddr' else self.c['server_ip']
                assert c[2] == want, f'{c[1]} changed to {c[2]}'
            self.env[c[1]] = c[2] if len(c) > 2 else ''
            return 0
        if c[0] == 'tftpboot':
            assert self.env.get('netretry') == 'no'
            a = int(c[1], 16)
            name = c[2]
            if name.startswith('rescue-'):
                self.status.append(name)
                return 1
            if name != self.c['file'] or self.served is None:
                return 1
            data = self.served
            end = self.lmb_end(a)
            if end is None:
                self.log.append('| TFTP error: trying to overwrite reserved memory...')
                return 1
            n = min(len(data), end - a)
            # the download itself: anything beyond the buffer hits U-Boot or unmapped memory
            lim = self.c['pak_addr'] + self.c['pak_max']
            if a + n > lim:
                self.state['fault'] = (f'download {a:#x}+{len(data):#x} ran past the TFTP buffer end {lim:#x} '
                                       f'(lmb end {end:#x}): overwrites U-Boot, camera hangs')
                self.mu.emu_stop()
                return 1
            self.mu.mem_write(a, data[:n])
            if n < len(data):
                self.log.append('| TFTP error: trying to overwrite reserved memory...')
                return 1
            self.env['filesize'] = '%x' % len(data)
            return 0
        if c[0] == 'sf':
            if c[1] == 'probe':
                self.state['probed'] = True
                return 0
            assert self.c['flash'] == 1 and self.state.get('probed')
            a, off, n = (int(x, 16) for x in c[2:5])
            self.check_part(off, n)
            if c[1] == 'update':
                if 'write' in self.faults:
                    self.faults.discard('write')
                    return 1
                self.flash.write(off, bytes(self.mu.mem_read(a, n)))
                return 0
            if c[1] == 'read':
                return self.read_back(a, off, n)
        if c[0] == 'nand':
            assert self.c['flash'] == 2
            if c[1] == 'erase':
                off, n = int(c[2], 16), int(c[3], 16)
                self.check_part(off, n)
                self.flash.erase(off, n)
                return 0
            a, off, n = (int(x, 16) for x in c[2:5])
            self.check_part(off, n)
            assert n % 0x800 == 0, 'nand length not page aligned'
            if c[1] == 'write':
                assert a % 64 == 0, f'nand write from {a:#x}: not on a cache line'
                if 'write' in self.faults:
                    self.faults.discard('write')
                    return 1
                self.flash.write(off, bytes(self.mu.mem_read(a, n)), nand=True)
                return 0
            if c[1] == 'read':
                return self.read_back(a, off, n)
        if c[0] == 'mmc':
            assert self.c['flash'] == 3
            if c[1] == 'dev':
                assert int(c[2]) == self.c['mmc_dev']
                self.state['mmcdev'] = True
                return 0
            assert self.state.get('mmcdev')
            a, blk, cnt = (int(x, 16) for x in c[2:5])
            off, n = blk * 512, cnt * 512
            self.check_part(off, n)
            if c[1] == 'write':
                assert a % 64 == 0, f'mmc write from {a:#x}: not on a cache line'
                if 'write' in self.faults:
                    self.faults.discard('write')
                    return 1
                self.flash.write(off, bytes(self.mu.mem_read(a, n)))
                return 0
            if c[1] == 'read':
                return self.read_back(a, off, n)
        raise AssertionError('unknown command ' + cmd)

    def read_back(self, a, off, n):
        v = self.c['verify_addr']
        assert v <= a and a + n <= v + self.c['verify_max'] + 0x1000, f'read-back {a:#x}+{n:#x} outside its buffer'
        d = bytearray(self.flash.read(off, n))
        if 'readback' in self.faults:
            self.faults.discard('readback')
            d[len(d) // 2] ^= 0x40
        self.mu.mem_write(a, bytes(d))
        return 0

    # ---------------- run
    def run(self, served):
        self.served = served
        mu = self.mu
        slot = self.c['cmd_entry'] + (0x18 if self.arch == 'arm64' else 0xc)
        o = slot - self.load
        target = struct.unpack_from('<Q' if self.arch == 'arm64' else '<I', self.raw, o)[0]
        if self.arch == 'arm64':
            mu.reg_write(A64.UC_ARM64_REG_X0, self.c['cmd_entry'] + self.ro)
            mu.reg_write(A64.UC_ARM64_REG_X1, 0)
            mu.reg_write(A64.UC_ARM64_REG_X2, 1)
            mu.reg_write(A64.UC_ARM64_REG_X3, self.gd + 0x800)
            mu.reg_write(A64.UC_ARM64_REG_X18, self.gd)
            mu.reg_write(A64.UC_ARM64_REG_SP, self.stack)
            mu.reg_write(A64.UC_ARM64_REG_X30, self.sentinel)
        else:
            mu.reg_write(A32.UC_ARM_REG_R0, self.c['cmd_entry'] + self.ro)
            mu.reg_write(A32.UC_ARM_REG_R1, 0)
            mu.reg_write(A32.UC_ARM_REG_R2, 1)
            mu.reg_write(A32.UC_ARM_REG_R3, self.gd + 0x800)
            mu.reg_write(A32.UC_ARM_REG_R9, self.gd)
            mu.reg_write(A32.UC_ARM_REG_SP, self.stack)
            mu.reg_write(A32.UC_ARM_REG_LR, self.sentinel)
        self.state['target'] = target
        try:
            mu.emu_start(target, self.sentinel, count=20_000_000_000)
        except UcError as e:
            self.state.setdefault('fault', f'emulation error {e}')
        if 'fault' not in self.state:
            if self.gdreg() != self.gd:
                self.state['fault'] = 'gd register not preserved'
            if bytes(mu.mem_read(self.bd, len(self.bd0))) != self.bd0:
                self.state['fault'] = 'bd_t not restored'
        return self.state


def make_small(pk_bytes, keep=0x2345):
    """same headers/layout, every image cut to a few KiB (odd sizes), fdt kept, CRCs recomputed"""
    pk = reopkg.Package(pk_bytes)
    for s in pk.sections:
        if s.data and s.name not in ('fdt', 'uboot', 'loader', 'atf'):
            s.data = s.data[:keep + (len(s.name) * 37)]
    return pk.build()


def corrupt(b, where):
    b = bytearray(b)
    b[where] ^= 0x5a
    return bytes(b)


def main():
    ip, sp = sys.argv[1], sys.argv[2]
    quick = '--quick' in sys.argv
    others = [x for x in sys.argv[3:] if not x.startswith('--')]
    injected = open(ip, 'rb').read()
    stock = open(sp, 'rb').read()
    pk = reopkg.Package(injected)
    raw = unwrap_uboot(pk)
    ub = ubootan.UBoot(raw)
    c = parse_cfg(raw, ub.arch)
    # memory map from the device tree used by the injector
    I = inj.Injector(type('A', (), dict(force_raw_uboot=False))())
    I.pk = pk
    I.ub_sec = pk.get('uboot')
    I.extract_uboot()
    I.read_fdt()
    fdt_mem = I.fdt.mem
    print(f'== {os.path.basename(ip)}: {ub.arch}, {c["name"]}, flash {c["flash"]}, parts '
          f'{[p[0] for p in c["parts"]]}, TFTP {c["pak_addr"]:#x}+{c["pak_max"]:#x}, verify {c["verify_addr"]:#x}'
          f'+{c["verify_max"]:#x}')
    small_stock = make_small(stock)
    spk = reopkg.Package(stock)
    results = []

    def scenario(name, served, expect, big=False, bd='exact', faults=(), expect_parts=None, ref=None, twice=False):
        t0 = time.time()
        e = Emu(raw, c, ub.arch, fdt_mem, big=big, bd_mode=bd, faults=faults)
        st = e.run(served)
        ok = True
        why = []
        if twice:     # same package again on the flash it just wrote: non-UBI images on NAND / eMMC are skipped
            first = e
            e = Emu(raw, c, ub.arch, fdt_mem, big=big, bd_mode=bd)
            e.flash = first.flash
            st = e.run(served)
            sp = reopkg.Package(served)
            for n, _, _ in c['parts']:
                sec = sp.get(n)
                if not sec:
                    continue
                skipped = any(x.startswith(f'rescue-same-{n}-') for x in e.status)
                want = c['flash'] != 1 and sec.data[:4] != b'UBI#'
                if skipped != want:
                    ok = False
                    why.append(f'{n}: skipped={skipped}, expected {want}')
        if 'fault' in st:
            ok = False
            why.append(st['fault'])
        if not st.get('booted'):
            ok = False
            why.append('original boot command not called')
        final = [s for s in e.status if s.startswith('rescue-done') or s.startswith('rescue-err')]
        if expect == 'ok':
            if not any(s.startswith('rescue-done-ok') for s in e.status):
                ok = False
                why.append(f'no done-ok ({e.status[-3:]})')
            rp = reopkg.Package(ref if ref is not None else served)
            covered = set()
            for n, off, size in c['parts']:
                s = rp.get(n)
                if not s:
                    continue
                got = e.flash.read(off, len(s.data))
                if got != s.data:
                    ok = False
                    why.append(f'{n} content wrong on flash')
                covered |= set(range(off // PAGE, (off + size) // PAGE))
            stray = e.flash.changed_pages() - covered
            if stray:
                ok = False
                why.append(f'flash changed outside the partitions: {sorted(stray)[:3]}')
        elif expect == 'none':
            if e.flash.changed_pages():
                ok = False
                why.append('flash changed')
            if any(s.startswith('rescue-err') or s.startswith('rescue-done') for s in e.status):
                ok = False
                why.append(f'unexpected status {e.status}')
        else:
            if e.flash.changed_pages():
                ok = False
                why.append('flash changed although the package was refused')
            if not any(s.startswith('rescue-' + expect) for s in e.status):
                ok = False
                why.append(f'expected rescue-{expect}, got {final or e.status}')
        dt = time.time() - t0
        results.append((name, ok))
        print(f'  {"PASS" if ok else "FAIL"} {name:34s} {dt:6.1f}s  {" ".join(s[7:] for s in e.status)[:150]}')
        if not ok:
            print('       ' + '; '.join(why))
            for l in e.log[-12:]:
                print('       > ' + l)
        return e

    scenario('no TFTP server', None, 'none')
    scenario('small stock package', small_stock, 'ok')
    scenario('small, bd bank loose', small_stock, 'ok', bd='loose')
    scenario('small, bd bank not found', small_stock, 'ok', bd='none')
    scenario('small, write error then retry', small_stock, 'ok', faults=('write',))
    scenario('small, same package twice (skip)', small_stock, 'ok', twice=True)
    scenario('small, read-back mismatch then retry', small_stock, 'ok', faults=('readback',))
    k = spk.get('kernel')
    scenario('damaged byte (CRC)', corrupt(small_stock, len(small_stock) - 100), 'err-crc')
    scenario('truncated file', small_stock[:len(small_stock) * 2 // 3], 'err-')
    scenario('not a package', b'hello world' * 1000, 'err-not-pak')
    big_junk = struct.pack('<I', 0x32725913) + b'\0' * (c['pak_max'] + 0x10000)
    scenario('oversized file (lmb cut)', big_junk, 'err-download', big=True)
    for o in others:
        ob = open(o, 'rb').read()
        try:
            ob = make_small(ob)
        except Exception:
            pass
        scenario('foreign: ' + os.path.basename(o)[:26], ob, 'err-')
    if not quick:
        scenario('full stock package', stock, 'ok', big=True)
        scenario('full injected package', injected, 'ok', big=True)
        scenario('full stock package twice (skip)', stock, 'ok', big=True, twice=True)
    bad = [n for n, ok in results if not ok]
    print(f'RESULT {"PASS" if not bad else "FAIL"} ({len(results) - len(bad)}/{len(results)})')
    sys.exit(1 if bad else 0)


if __name__ == '__main__':
    main()
