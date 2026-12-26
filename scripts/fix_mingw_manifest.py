#!/usr/bin/env python3
"""MinGW 构建后处理：让 RT_MANIFEST / ID 1 指向安装器自带的 manifest。

背景：GNU ld（binutils 2.4x）链接 PE 时会强制插入一份自己的默认 manifest（asInvoker，
只有 longPathAware），固定放在 RT_MANIFEST / ID 1，且与输入里的 ID 1 manifest 合并失败
（".rsrc merge failure: multiple non-default manifests"，产物里会留两份 ID 1）。

做法：MinGW 构建把 installer.rc 的 manifest 编到 ID 2（UURE_MANIFEST_ID=2），链接后用本脚本
把 ID 1 语言目录项的 OffsetToData 改成指向 ID 2 的 IMAGE_RESOURCE_DATA_ENTRY。这样
FindResource(RT_MANIFEST, 1) 拿到的就是 installer.manifest（requireAdministrator +
Common-Controls 6 + dpiAware）。MSVC 构建不需要这一步。

用法：python scripts/fix_mingw_manifest.py <installer.exe>
"""
import struct
import sys

RT_MANIFEST = 24


def main(path):
    d = bytearray(open(path, 'rb').read())
    e = struct.unpack_from('<I', d, 0x3C)[0]
    if d[e:e + 4] != b'PE\0\0':
        sys.exit(f'{path}: not a PE')
    nsec = struct.unpack_from('<H', d, e + 6)[0]
    optsz = struct.unpack_from('<H', d, e + 20)[0]
    opt = e + 24
    magic = struct.unpack_from('<H', d, opt)[0]
    dd = opt + (112 if magic == 0x20B else 96)   # PE32+ / PE32 数据目录起点
    res_rva, res_size = struct.unpack_from('<II', d, dd + 2 * 8)
    if not res_rva:
        sys.exit(f'{path}: no resource directory')
    secoff = opt + optsz
    secs = []
    for i in range(nsec):
        o = secoff + i * 40
        vsz, va, rawsz, rawptr = struct.unpack_from('<IIII', d, o + 8)
        secs.append((va, vsz, rawptr, rawsz))

    def rva2off(rva):
        for va, vsz, ptr, rsz in secs:
            if va <= rva < va + max(vsz, rsz):
                return ptr + (rva - va)
        return None

    base = rva2off(res_rva)
    if base is None:
        sys.exit(f'{path}: bad resource RVA')

    def entries(dir_off):
        n_named, n_id = struct.unpack_from('<HH', d, dir_off + 12)
        out = []
        for i in range(n_named + n_id):
            name, off = struct.unpack_from('<II', d, dir_off + 16 + i * 8)
            out.append((name, off))
        return out

    manifest_dir = None
    for name, off in entries(base):
        if name == RT_MANIFEST and (off & 0x80000000):
            manifest_dir = base + (off & 0x7FFFFFFF)
            break
    if manifest_dir is None:
        sys.exit(f'{path}: RT_MANIFEST not found')

    ids = {name: off for name, off in entries(manifest_dir)}
    if 1 not in ids or 2 not in ids:
        sys.exit(f'{path}: expected manifest IDs 1 (ld default) and 2 (ours), got {sorted(ids)}')
    if not (ids[1] & 0x80000000) or not (ids[2] & 0x80000000):
        sys.exit(f'{path}: unexpected manifest directory layout')

    # 注意：目录项里的偏移都是相对资源段起点 base（不是相对当前目录）
    ld1 = base + (ids[1] & 0x7FFFFFFF)
    ld2 = base + (ids[2] & 0x7FFFFFFF)
    first1 = entries(ld1)[0]     # (lang, OffsetToData)
    first2 = entries(ld2)[0]
    if first1[1] == first2[1]:
        print(f'{path}: manifest ID 1 already redirected')
        return
    # 语言目录项 8 字节：前 4 字节 Name/Id，后 4 字节 OffsetToData；语言项在目录头(16B)后第 0 项
    struct.pack_into('<I', d, ld1 + 16 + 4, first2[1])
    open(path, 'wb').write(d)
    print(f'{path}: RT_MANIFEST ID 1 -> ID 2 data entry (0x{first2[1]:X})')


if __name__ == '__main__':
    if len(sys.argv) != 2:
        sys.exit('usage: fix_mingw_manifest.py <installer.exe>')
    main(sys.argv[1])
