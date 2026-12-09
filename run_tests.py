#!/usr/bin/env python3
"""Inject every firmware in a folder and run the emulator scenarios on each result.
usage: run_tests.py <firmware folder> <output folder> [--quick]"""
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import reopkg   # noqa: E402


def platform(path):
    pk = reopkg.Package(open(path, 'rb').read())
    f = pk.get('fdt')
    return (pk.board or pk.type, f.data if f else b'')

src, out = sys.argv[1], sys.argv[2]
quick = ['--quick'] if '--quick' in sys.argv else []
os.makedirs(out, exist_ok=True)
files = sorted(f for f in os.listdir(src) if f.lower().endswith(('.pak', '.paks')) and os.path.isfile(os.path.join(src, f)))
summary = []
for i, f in enumerate(files):
    inp, o = os.path.join(src, f), os.path.join(out, f)
    r = subprocess.run([sys.executable, os.path.join(HERE, 'reolink_rescue_inject.py'), inp, '-o', o,
                        '--json', o + '.json'], capture_output=True, text=True)
    if r.returncode:
        line = (r.stdout + r.stderr).strip().splitlines()[-1]
        print(f'#### {f}: inject: {line}', flush=True)
        summary.append((f, 'REFUSED', line))
        continue
    # foreign packages: the next classic and the next PAKS firmware of another platform (siblings such as
    # RLC-1212A / RLC-1224A share PAK type, layout and device tree: nothing tells them apart)
    others = [os.path.join(src, x) for x in (files[i + 1:] + files[:i])]
    me = platform(inp)
    pick = []
    for want in ('.pak', '.paks'):
        for x in others:
            if x.endswith(want) and not x.endswith(want + 's') and platform(x) != me:
                pick.append(x)
                break
    r = subprocess.run([sys.executable, os.path.join(HERE, 'emu_generic.py'), o, inp] + pick + quick,
                       capture_output=True, text=True)
    print(r.stdout + r.stderr, flush=True)
    res = [l for l in r.stdout.splitlines() if l.startswith('RESULT')]
    summary.append((f, 'PASS' if r.returncode == 0 else 'FAIL', res[-1] if res else r.stderr[-300:]))
print('=' * 30)
for f, st, d in summary:
    print(f'{st:8s} {f[:70]:70s} {d}')
