"""Put blob_arm32/arm64 (.bin + .json) into reolink_rescue_inject.py between the BLOBS markers."""
import base64, json, zlib, re
s = open('reolink_rescue_inject.py').read()
blobs = {}
for a in ('arm32', 'arm64'):
    j = json.load(open(f'blob_{a}.json'))
    j['data'] = base64.b64encode(zlib.compress(open(f'blob_{a}.bin', 'rb').read(), 9)).decode()
    blobs[a] = j
txt = json.dumps(blobs, separators=(',', ':'))
lines = [txt[i:i + 100] for i in range(0, len(txt), 100)]
body = 'BLOBS_JSON = (\n' + '\n'.join('    %r' % l for l in lines) + ')\n'
s2 = re.sub(r'(# ---- BLOBS BEGIN.*?\n).*?(# ---- BLOBS END)', lambda m: m.group(1) + body + m.group(2), s, flags=re.S)
assert s2 != s or body in s
open('reolink_rescue_inject.py', 'w').write(s2)
print('embedded', {a: blobs[a]['size'] for a in blobs})
