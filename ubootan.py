"""Static analysis of Novatek U-Boot images (ARM32 2019.04 / AArch64 2021.10) for the TFTP rescue hook.
Pure Python, no disassembler needed: only BL / literal loads / ADRP+ADD are decoded."""
import collections
import re
import struct


class AnalysisError(Exception):
    pass


def u32(d, o):
    return struct.unpack_from('<I', d, o)[0]


def u64(d, o):
    return struct.unpack_from('<Q', d, o)[0]


def sx(v, bits):
    return v - (1 << bits) if v & (1 << (bits - 1)) else v


class UBoot:
    def __init__(self, img):
        self.d = img
        if len(img) < 0x400 or img[0x36c:0x36e] != b'\x55\xaa':
            raise AnalysisError('no Novatek bin info header at 0x300 (not a Novatek U-Boot image)')
        self.load = u32(img, 0x300)
        self.size_hdr = u32(img, 0x368)
        w0 = u32(img, 0)
        if w0 >> 26 == 0b000101:
            self.arch = 'arm64'
        elif w0 >> 24 == 0xea:
            self.arch = 'arm32'
        else:
            raise AnalysisError('unknown U-Boot entry instruction %08x' % w0)
        self.ps = 8 if self.arch == 'arm64' else 4
        m = re.search(rb'U-Boot (20\d\d\.\d\d)[^\0]{0,60}', img)
        self.version = m.group(1).decode() if m else '?'
        self.banner = m.group(0).decode('latin1') if m else '?'
        self.end = self.load + len(img)
        self._calls = None

    # ---------------- helpers ----------------
    def inimg(self, a):
        return self.load <= a < self.end

    def cstr(self, a, n=128):
        if not self.inimg(a):
            return None
        o = a - self.load
        e = self.d.find(b'\0', o, o + n)
        if e < 0:
            return None
        s = self.d[o:e]
        if not s or any(c < 9 or c > 126 for c in s):
            return None
        return s.decode('latin1')

    def ptr(self, a):
        o = a - self.load
        return u64(self.d, o) if self.ps == 8 else u32(self.d, o)

    def str_addrs(self, s):
        b = b'\0' + s.encode() + b'\0'
        return [self.load + m.start() + 1 for m in re.finditer(re.escape(b), self.d)]

    def ptr_refs(self, a):
        pat = struct.pack('<Q' if self.ps == 8 else '<I', a)
        return [self.load + m.start() for m in re.finditer(re.escape(pat), self.d) if m.start() % self.ps == 0]

    # ---------------- command table ----------------
    def cmd_layout(self):
        """offset of the command function in struct cmd_tbl (2019.04 arm32: name maxargs repeatable cmd ->
        0xc; 2021.10 arm64: name maxargs cmd_rep cmd -> 0x18)"""
        return 0x18 if self.arch == 'arm64' else 0xc

    def commands(self):
        if hasattr(self, '_cmds'):
            return self._cmds
        cmds = {}
        fo = self.cmd_layout()
        # every pointer-aligned word that points at a string, followed by a small maxargs and a fn ptr
        d = self.d
        for o in range(0, len(d) - fo - self.ps, self.ps):
            p = self.ptr(self.load + o)
            if not self.inimg(p):
                continue
            mx = u32(d, o + self.ps)
            if not 0 < mx <= 64:
                continue
            fn = self.ptr(self.load + o + fo)
            if not self.inimg(fn) or fn % 4:
                continue
            if self.ps == 8 and u32(d, o + 12) != 0:
                continue
            name = self.cstr(p, 40)
            if not name or not re.fullmatch(r'[a-z0-9_.?]+', name):
                continue
            cmds.setdefault(name, []).append((self.load + o, fn))
        self._cmds = cmds
        return cmds

    def command(self, name):
        c = self.commands().get(name, [])
        if len(c) > 1:
            # duplicates: the same entry referenced twice is impossible; keep entries with distinct fns
            fns = {f for _, f in c}
            if len(fns) > 1:
                raise AnalysisError(f'command "{name}" found {len(c)} times with different functions')
        return c[0] if c else None

    def default_env(self):
        """the default environment block: run of "key=value\\0" strings containing bootcmd="""
        m = re.search(rb'bootcmd=[^\0]*\0', self.d)
        if not m:
            return {}
        o = m.start()
        while o > 0 and self.d[o - 1] != 0:
            o -= 1
        # walk back over previous entries
        while o > 1:
            p = self.d.rfind(b'\0', 0, o - 1)
            s = self.d[p + 1:o - 1]
            if b'=' in s and all(32 <= c < 127 for c in s) and re.match(rb'[A-Za-z_][A-Za-z0-9_.]*=', s):
                o = p + 1
            else:
                break
        env = {}
        while True:
            e = self.d.find(b'\0', o)
            s = self.d[o:e]
            if not s or b'=' not in s:
                break
            k, v = s.split(b'=', 1)
            if not re.fullmatch(rb'[A-Za-z_][A-Za-z0-9_.]*', k):
                break
            env[k.decode()] = v.decode('latin1')
            o = e + 1
        return env

    # ---------------- relocation entries ----------------
    def rel_entries_for(self, slot):
        """positions (file offsets) of the dynamic relocation entries that patch 'slot'"""
        if self.arch == 'arm32':
            pat = struct.pack('<II', slot, 0x17)
            return [m.start() for m in re.finditer(re.escape(pat), self.d) if m.start() % 4 == 0]
        pat = struct.pack('<QQ', slot, 0x403)
        return [m.start() for m in re.finditer(re.escape(pat), self.d) if m.start() % 8 == 0]

    # ---------------- call graph (BL + first argument) ----------------
    def calls(self):
        """list of (call_addr, target, r0_value_or_None)"""
        if self._calls is not None:
            return self._calls
        d, B = self.d, self.load
        out = []
        n = len(d) // 4
        words = struct.unpack('<%dI' % n, d[:n * 4])
        if self.arch == 'arm32':
            for i, w in enumerate(words):
                if w >> 24 != 0xeb:
                    continue
                tgt = B + i * 4 + 8 + sx(w & 0xffffff, 24) * 4
                if not self.inimg(tgt):
                    continue
                out.append((B + i * 4, tgt, self._arm32_r0(words, i)))
        else:
            for i, w in enumerate(words):
                if w >> 26 != 0b100101:
                    continue
                tgt = B + i * 4 + sx(w & 0x3ffffff, 26) * 4
                if not self.inimg(tgt):
                    continue
                out.append((B + i * 4, tgt, self._arm64_x0(words, i)))
        self._calls = out
        return out

    def _arm32_r0(self, words, i):
        B = self.load
        for k in range(i - 1, max(i - 10, -1), -1):
            w = words[k]
            cond = w >> 28
            if w >> 24 in (0xeb, 0xea) or (w & 0x0ffffff0) == 0x012fff10:
                return None                     # previous call / branch
            if cond != 0xe:
                if (w >> 12) & 0xf == 0:
                    return None
                continue
            # ldr r0, [pc, #+-imm]
            if (w & 0x0f7ff000) == 0x051f0000:
                imm = w & 0xfff
                a = B + k * 4 + 8 + (imm if w & 0x800000 else -imm)
                if not self.inimg(a):
                    return None
                return u32(self.d, a - B)
            # add r0, pc, #imm  (adr)
            if (w & 0x0ffff000) == 0x028f0000:
                rot = ((w >> 8) & 0xf) * 2
                imm = w & 0xff
                imm = ((imm >> rot) | (imm << (32 - rot))) & 0xffffffff
                return B + k * 4 + 8 + imm
            cls = (w >> 25) & 7
            if cls in (0, 1, 2, 3) and (w >> 12) & 0xf == 0:
                if cls in (0, 1) and (w >> 21) & 0xf in (8, 9, 10, 11) and (w >> 20) & 1:
                    continue                    # tst/teq/cmp/cmn: no destination
                if cls in (2, 3) and not (w >> 20) & 1:
                    continue                    # str
                return None                     # r0 written by something else
            if cls == 4 and (w >> 20) & 1 and w & 1:
                return None                     # ldm with r0
        return None

    def _arm64_x0(self, words, i):
        B = self.load
        for k in range(i - 1, max(i - 10, -1), -1):
            w = words[k]
            if w >> 26 in (0b100101, 0b000101) or (w & 0xfffffc1f) in (0xd65f0000, 0xd63f0000):
                return None
            rd = w & 0x1f
            if rd != 0:
                continue
            # add x0, xN, #imm
            if (w & 0xff800000) == 0x91000000:
                rn = (w >> 5) & 0x1f
                imm = (w >> 10) & 0xfff
                if (w >> 22) & 1:
                    imm <<= 12
                for j in range(k - 1, max(k - 6, -1), -1):
                    w2 = words[j]
                    if (w2 & 0x9f000000) == 0x90000000 and (w2 & 0x1f) == rn:
                        immlo, immhi = (w2 >> 29) & 3, (w2 >> 5) & 0x7ffff
                        pg = ((B + j * 4) & ~0xfff) + (sx((immhi << 2) | immlo, 21) << 12)
                        return pg + imm
                return None
            # adr x0, label
            if (w & 0x9f000000) == 0x10000000:
                immlo, immhi = (w >> 29) & 3, (w >> 5) & 0x7ffff
                return B + k * 4 + sx((immhi << 2) | immlo, 21)
            if (w & 0x7f800000) in (0x2a000000, 0x52800000, 0x72800000):    # mov/orr
                return None
            if (w >> 22) & 0x3ff in (0x3e5, 0x2e5) and True:   # ldr x0/w0 (imm)
                return None
            return None
        return None

    def func_words(self, a, n=16):
        o = a - self.load
        return struct.unpack_from('<%dI' % n, self.d, o)

    # ---------------- the three functions the rescue calls ----------------
    def find_printf(self):
        cnt = collections.Counter()
        for _, t, a in self.calls():
            if a is None:
                continue
            s = self.cstr(a, 300)
            if s and '%' in s:
                cnt[t] += 1
        if not cnt:
            raise AnalysisError('printf: no call with a format string found')
        (t1, c1), *rest = cnt.most_common(3)
        c2 = rest[0][1] if rest else 0
        if c1 < 20 or c1 < 3 * c2:
            raise AnalysisError(f'printf: no clear candidate ({cnt.most_common(3)})')
        return t1, c1, c2

    ENV_READ = ('bootdelay', 'bootcmd', 'bootargs', 'stdin', 'stdout', 'stderr', 'silent', 'bootfile',
                'loadaddr', 'ipaddr', 'serverip', 'ethaddr', 'fdt_high', 'initrd_high', 'netretry',
                'autostart', 'verify', 'filesize', 'fileaddr', 'netmask', 'gatewayip', 'baudrate', 'preboot')

    def gd_flags_load(self, fn):
        """env_get starts by testing GD_FLG_ENV_READY (0x80) in gd->flags (gd+4 arm32 / gd+8 arm64)
        within its first 4 instructions; env_set & co. build argv first"""
        w = self.func_words(fn, 6)
        for k in range(4):
            x = w[k]
            if self.arch == 'arm32':
                if (x & 0x0fff0fff) in (0x05990004, 0x05d90004):        # ldr/ldrb rX, [r9, #4]
                    rt = (x >> 12) & 0xf
                    for y in w[k + 1:k + 4]:                          # ands/tst rY, rt, #0x80
                        if (y & 0x0e100000) == 0x02100000 and (y >> 16) & 0xf == rt and \
                                (y & 0xfff) == 0x080 and (y >> 21) & 0xf in (0, 8):
                            return True
                    return False
            else:
                ldr_x = (x & 0xffc00000) == 0xf9400000 and (x >> 10) & 0xfff == 1
                ldr_w = (x & 0xffc00000) == 0xb9400000 and (x >> 10) & 0xfff == 2
                if (ldr_x or ldr_w) and (x >> 5) & 0x1f == 18:
                    rt = x & 0x1f
                    for y in w[k + 1:k + 4]:                          # tbz/tbnz wt, #7
                        if (y & 0x7e000000) == 0x36000000 and y & 0x1f == rt and (y >> 19) & 0x1f == 7 and \
                                not y >> 31:
                            return True
                    return False
        return False

    def find_env_get(self):
        cnt = collections.Counter()
        for _, t, a in self.calls():
            if a is None:
                continue
            if self.cstr(a, 40) in self.ENV_READ:
                cnt[t] += 1
        cands = [(t, c) for t, c in cnt.most_common(8) if self.gd_flags_load(t)]
        if not cands:
            raise AnalysisError(f'env_get: no candidate reads gd->flags ({[(hex(t), c) for t, c in cnt.most_common(5)]})')
        if len(cands) > 1 and cands[1][1] * 2 > cands[0][1]:
            raise AnalysisError(f'env_get: ambiguous {[(hex(t), c) for t, c in cands]}')
        # bootdelay_process: s = env_get("bootdelay") must agree
        bd = [t for _, t, a in self.calls() if a is not None and self.cstr(a, 20) == 'bootdelay']
        if bd and cands[0][0] not in bd:
            raise AnalysisError('env_get candidate is not called with "bootdelay"')
        return cands[0][0], cands[0][1], len(cands)

    def run_command_shape(self, fn):
        """hush run_command: flags = (flag & CMD_FLAG_ENV) ? 0xb : 3, tail call to parse_string_outer"""
        w = self.func_words(fn, 6)
        if self.arch == 'arm32':
            # tst r1,#4 ; moveq r1,#3 ; movne r1,#11 ; b parse_string_outer
            return w[0] == 0xe3110004 and w[1] == 0x03a01003 and w[2] == 0x13a0100b and w[3] >> 24 == 0xea
        # tst x1|w1,#4 ; mov w2,#3 ; mov w1,#0xb ; csel w1, w2, w1, eq ; b parse_string_outer
        return w[0] in (0xf27e003f, 0x721e003f) and {0x52800062, 0x52800161} <= set(w[1:4]) and \
            (w[3] & 0xffe00c00) == 0x1a800000 and w[4] >> 26 == 0b000101

    def find_run_command(self):
        names = set(self.commands())
        cnt = collections.Counter()
        for _, t, a in self.calls():
            if a is None:
                continue
            s = self.cstr(a, 200)
            if s and s.split(' ')[0] in names and len(s.split(' ')) > 1:
                cnt[t] += 1
        cands = [(t, c) for t, c in cnt.most_common(8) if self.run_command_shape(t)]
        if len(cands) != 1:
            # fall back: the hush entry point itself, found by its shape
            shape = [self.load + o for o in range(0, len(self.d) - 32, 4) if self.run_command_shape(self.load + o)]
            if len(shape) == 1:
                return shape[0], 0
            raise AnalysisError(f'run_command: candidates {[(hex(t), c) for t, c in cnt.most_common(5)]}, '
                                f'shape matches {[hex(x) for x in shape]}')
        return cands[0]

    # ---------------- memory use of U-Boot itself ----------------
    def malloc_len(self):
        """TOTAL_MALLOC_LEN from reserve_malloc: gd->start_addr_sp -= LEN (largest such constant)"""
        d, B = self.d, self.load
        best = 0
        n = len(d) // 4
        words = struct.unpack('<%dI' % n, d[:n * 4])
        for i in range(n - 6):
            w = words[i]
            if self.arch == 'arm32':
                if (w & 0x0fff0fff) != 0x0599004c & 0x0fff0fff and not ((w & 0x0ff00000) == 0x05900000 and (w >> 16) & 0xf == 9):
                    continue
                if (w >> 16) & 0xf != 9 or (w & 0x0ff00000) != 0x05900000:
                    continue
                rt, off = (w >> 12) & 0xf, w & 0xfff
                tot = 0
                for k in range(1, 6):
                    x = words[i + k]
                    if (x & 0x0ff00000) == 0x02400000 and (x >> 16) & 0xf == rt and (x >> 12) & 0xf == rt:
                        rot = ((x >> 8) & 0xf) * 2
                        imm = x & 0xff
                        tot += ((imm >> rot) | (imm << (32 - rot))) & 0xffffffff
                    elif (x & 0x0ff00000) == 0x05800000 and (x >> 16) & 0xf == 9 and (x & 0xfff) == off \
                            and (x >> 12) & 0xf == rt:
                        best = max(best, tot)
                        break
            else:
                if (w & 0xffc00000) != 0xf9400000 or (w >> 5) & 0x1f != 18:
                    continue
                rt, off = w & 0x1f, (w >> 10) & 0xfff
                tot = 0
                for k in range(1, 6):
                    x = words[i + k]
                    if (x & 0xff800000) == 0xd1000000 and x & 0x1f == rt and (x >> 5) & 0x1f == rt:
                        imm = (x >> 10) & 0xfff
                        tot += imm << 12 if (x >> 22) & 1 else imm
                    elif (x & 0xffc00000) == 0xf9000000 and (x >> 5) & 0x1f == 18 and (x >> 10) & 0xfff == off \
                            and x & 0x1f == rt:
                        best = max(best, tot)
                        break
        return best
