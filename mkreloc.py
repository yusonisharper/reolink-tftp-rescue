"""Relocation list from two links of the same blob at bases 0 and DELTA: every differing word must
differ by exactly DELTA (absolute address) -> recorded as a relocation; anything else = not relocatable."""
import struct, sys, json, subprocess
a, b, delta, arch, elf, out = sys.argv[1], sys.argv[2], int(sys.argv[3], 0), sys.argv[4], sys.argv[5], sys.argv[6]
A, Bb = open(a, 'rb').read(), open(b, 'rb').read()
assert len(A) == len(Bb) and len(A) % 4 == 0, (len(A), len(Bb))
w = 8 if arch == 'arm64' else 4
rel = []
i = 0
while i < len(A):
    if A[i:i + 4] == Bb[i:i + 4]:
        i += 4
        continue
    if w == 8 and i % 8 == 0 and i + 8 <= len(A):
        x, y = struct.unpack_from('<QQ', A, i)[0], struct.unpack_from('<QQ', Bb, i)[0]
        if y - x == delta:
            rel.append(i); i += 8; continue
    x, y = struct.unpack_from('<I', A, i)[0], struct.unpack_from('<I', Bb, i)[0]
    if w == 4 and (y - x) & 0xffffffff == delta:
        rel.append(i); i += 4; continue
    sys.exit(f'{arch}: word at {i:#x} differs by {(y - x) & 0xffffffff:#x}: not relocatable')
nm = subprocess.run([('aarch64-linux-gnu-' if arch == 'arm64' else 'arm-linux-gnueabihf-') + 'nm', elf],
                    capture_output=True, text=True).stdout
sym = {l.split()[2]: int(l.split()[0], 16) for l in nm.splitlines() if len(l.split()) == 3}
assert A[sym['cfg']:sym['cfg'] + 8] == b'RSCUECFG'
open(out + '.bin', 'wb').write(A)
json.dump({'arch': arch, 'size': len(A), 'relocs': rel, 'cfg': sym['cfg'], 'entry': sym['rescue_entry']},
          open(out + '.json', 'w'))
print(f'{out}: {len(A)} bytes, {len(rel)} relocations, cfg at {sym["cfg"]:#x}')
