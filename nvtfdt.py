"""Minimal flattened device tree reader + the Novatek specific bits the rescue injector needs:
nvt_memory_cfg (DRAM map used by loader / U-Boot), reserved memory, flash partitions, eMMC device index."""
import struct


class FdtError(Exception):
    pass


def parse(b):
    if len(b) < 40 or struct.unpack_from('>I', b, 0)[0] != 0xd00dfeed:
        raise FdtError('not a device tree')
    totalsize, off_struct, off_strings, off_rsv = struct.unpack_from('>4I', b, 4)
    if totalsize > len(b):
        raise FdtError('device tree truncated')

    def name_at(o):
        e = b.index(b'\0', off_strings + o)
        return b[off_strings + o:e].decode('latin1')

    root = None
    stack, cur, p = [], None, off_struct
    while True:
        tok, = struct.unpack_from('>I', b, p)
        p += 4
        if tok == 1:
            e = b.index(b'\0', p)
            n = {'name': b[p:e].decode('latin1'), 'props': {}, 'children': [], 'parent': cur}
            p = (e + 4) & ~3
            if cur is None:
                root = n
            else:
                cur['children'].append(n)
            stack.append(cur)
            cur = n
        elif tok == 2:
            cur = stack.pop()
        elif tok == 3:
            ln, no = struct.unpack_from('>II', b, p)
            p += 8
            cur['props'][name_at(no)] = b[p:p + ln]
            p = (p + ln + 3) & ~3
        elif tok == 4:
            continue
        elif tok == 9:
            break
        else:
            raise FdtError('bad token %d' % tok)
    rsv = []
    o = off_rsv
    while True:
        a, s = struct.unpack_from('>QQ', b, o)
        o += 16
        if not a and not s:
            break
        rsv.append((a, s))
    root['memreserve'] = rsv
    return root


def walk(n, path=''):
    pth = '/' if n['parent'] is None else path.rstrip('/') + '/' + n['name']
    yield pth, n
    for c in n['children']:
        yield from walk(c, pth)


def find(root, path):
    for p, n in walk(root):
        if p == path:
            return n
    return None


def cells(v):
    return list(struct.unpack('>%dI' % (len(v) // 4), v))


def strs(v):
    return [x.decode('latin1') for x in v.split(b'\0') if x]


def regs(node, ac=None, sc=None):
    """(addr, size) pairs of a reg property using the parent's #address-cells / #size-cells"""
    par = node['parent']
    if ac is None:
        ac = cells(par['props'].get('#address-cells', b'\0\0\0\x02'))[0] if par else 2
    if sc is None:
        sc = cells(par['props'].get('#size-cells', b'\0\0\0\x01'))[0] if par else 1
    c = cells(node['props'].get('reg', b''))
    out = []
    step = ac + sc
    for i in range(0, len(c) - step + 1, step):
        a = 0
        for x in c[i:i + ac]:
            a = (a << 32) | x
        s = 0
        for x in c[i + ac:i + step]:
            s = (s << 32) | x
        out.append((a, s))
    return out


class NvtInfo:
    def __init__(self, blob):
        self.blob = blob
        self.root = parse(blob)
        r = self.root
        self.compatible = strs(r['props'].get('compatible', b''))
        self.model = strs(r['props'].get('model', b''))
        self.mem = {}
        m = find(r, '/nvt_memory_cfg')
        if m:
            for c in m['children']:
                rr = regs(c)
                if rr:
                    self.mem[c['name']] = rr[0]
        self.reserved = list(r['memreserve'])
        rm = find(r, '/reserved-memory')
        if rm:
            for c in rm['children']:
                st = c['props'].get('status', b'okay\0')
                if st.startswith(b'disabled'):
                    continue
                for a, s in regs(c):
                    if s:
                        self.reserved.append((a, s))
        # flash partitions: nodes with partition_* children
        self.flashes = []
        aliases = find(r, '/aliases')
        alias = {}
        if aliases:
            for k, v in aliases['props'].items():
                alias[v.rstrip(b'\0').decode('latin1')] = k
        for p, n in walk(r):
            parts = {}
            for c in n['children']:
                if c['name'].startswith('partition_') and 'reg' in c['props']:
                    lab = strs(c['props'].get('label', b'')) or [c['name'][10:]]
                    rr = regs(c, 2, 2)
                    if rr:
                        parts[lab[0]] = rr[0]
            if not parts:
                continue
            comp = ' '.join(strs(n['props'].get('compatible', b'')))
            kind = 'nor' if 'nor' in comp else 'nand' if 'nand' in comp else 'emmc' if 'mmc' in comp else '?'
            dev = None
            if kind == 'emmc' and p in alias and alias[p].startswith('mmc'):
                dev = int(alias[p][3:])
            self.flashes.append(dict(path=p, compatible=comp, kind=kind, parts=parts, mmc_dev=dev))


def find_fdt_in(data):
    """device trees embedded in a blob (e.g. the eMMC boot image): list of (offset, NvtInfo)"""
    out = []
    o = data.find(b'\xd0\x0d\xfe\xed')
    while o >= 0:
        try:
            n = NvtInfo(data[o:o + struct.unpack_from('>I', data, o + 4)[0]])
            out.append((o, n))
        except Exception:
            pass
        o = data.find(b'\xd0\x0d\xfe\xed', o + 4)
    return out
