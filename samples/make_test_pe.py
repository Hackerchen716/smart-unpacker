#!/usr/bin/env python3
"""生成最小 PE32 测试文件并用 UPX 加壳"""
import struct, os, subprocess, shutil

def make_minimal_pe32():
    e_lfanew = 0x80
    # MZ header
    mz = bytearray(64)
    mz[0:2] = b'MZ'
    struct.pack_into('<H', mz, 2, 0x0090)
    struct.pack_into('<H', mz, 4, 0x0003)
    struct.pack_into('<H', mz, 8, 0x0004)
    struct.pack_into('<I', mz, 60, e_lfanew)

    dos_stub = bytearray(e_lfanew - 64)

    # PE signature + File Header
    pe_sig   = b'PE\x00\x00'
    file_hdr = struct.pack('<HHIIIHH',
        0x014c, 2, 0x5F000000, 0, 0, 0xE0, 0x0102)

    # Optional Header (PE32 = 0xE0 bytes)
    # Standard (28 bytes)
    opt  = struct.pack('<HBB', 0x010B, 14, 0)
    opt += struct.pack('<IIIII', 0x1000, 0x1000, 0, 0x1000, 0x1000)
    opt += struct.pack('<I', 0x3000)   # BaseOfData (PE32 only)
    # Windows-specific (68 bytes)
    opt += struct.pack('<I', 0x00400000)   # ImageBase
    opt += struct.pack('<II', 0x1000, 0x0200)  # SectionAlign, FileAlign
    opt += struct.pack('<HHHH', 5, 1, 0, 0)    # OS ver, Image ver
    opt += struct.pack('<HHI', 5, 1, 0)        # Subsys ver, Win32Ver
    opt += struct.pack('<II', 0x4000, 0x0200)  # SizeOfImage, SizeOfHeaders
    opt += struct.pack('<IHH', 0, 2, 0)        # CheckSum, Subsystem, DllChars
    opt += struct.pack('<IIII', 0x100000, 0x1000, 0x100000, 0x1000)  # Stack/Heap
    opt += struct.pack('<II', 0, 16)           # LoaderFlags, NumDataDirs
    # Data directories (16 * 8 = 128 bytes)
    opt += b'\x00' * 128
    assert len(opt) == 0xE0, f"opt len={len(opt)}"

    # Section headers
    def sec(name, va, vsz, roff, rsz, chars):
        return name.encode()[:8].ljust(8,b'\x00') + struct.pack('<IIIIIHHII',
            vsz, va, rsz, roff, 0,0,0,0, chars)

    secs = sec('.text', 0x1000, 0x1000, 0x0200, 0x0200, 0x60000020) + \
           sec('.data', 0x2000, 0x1000, 0x0400, 0x0200, 0xC0000040)

    hdr = bytes(mz) + bytes(dos_stub) + pe_sig + file_hdr + opt + secs
    hdr = hdr.ljust(0x200, b'\x00')

    text = bytearray(0x200)
    text[0] = 0x6A; text[1] = 0x00; text[2] = 0xC3
    for i in range(3, 0x200): text[i] = 0x90

    return hdr + bytes(text) + b'\x00'*0x200

if __name__ == '__main__':
    d = os.path.dirname(os.path.abspath(__file__))
    plain  = os.path.join(d, 'test_plain.exe')
    packed = os.path.join(d, 'test_upx.exe')

    data = make_minimal_pe32()
    with open(plain, 'wb') as f: f.write(data)
    print(f"✅ 原始 PE: {plain} ({len(data)} bytes)")

    upx = os.path.expanduser('~/upx')
    if not os.path.exists(upx):
        upx = shutil.which('upx') or 'upx'

    shutil.copy2(plain, packed)
    r = subprocess.run([upx, '--best', packed], capture_output=True, text=True, timeout=30)
    if r.returncode == 0:
        print(f"✅ UPX 加壳: {packed}")
        print(r.stdout.strip())
    else:
        print(f"⚠️  UPX 加壳失败: {r.stderr.strip()}")
