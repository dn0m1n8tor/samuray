"""Decode an iOS app-switcher snapshot (.ktx, Apple 'AAPL' container: LZFSE-compressed ASTC 4x4) to PNG.
pip install texture2ddecoder pyliblzfse pillow.   usage: python -I ktx2png.py snap.ktx [out.png]"""
import sys, struct, liblzfse, texture2ddecoder
from PIL import Image
b = open(sys.argv[1], 'rb').read()
assert b[:4] == b'AAPL', 'not an Apple KTX snapshot'
i, ch = 8, {}
while i < len(b) - 8:
    ln = struct.unpack('<I', b[i:i + 4])[0]; ch[b[i + 4:i + 8]] = b[i + 8:i + 8 + ln]; i += 8 + ln
w, h = struct.unpack('<II', ch[b'HEAD'][24:32])
raw = liblzfse.decompress(ch[b'LZFS'][4:])
img = texture2ddecoder.decode_astc(raw, w, h, 4, 4)
out = sys.argv[2] if len(sys.argv) > 2 else sys.argv[1][:-4] + '.png'
Image.frombytes('RGBA', (w, h), img, 'raw', 'BGRA').convert('RGB').save(out); print('decoded', w, 'x', h, '->', out)
