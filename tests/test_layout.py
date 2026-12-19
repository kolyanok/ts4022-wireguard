"""Regression test for large writable MIPS ELF segments at exec time."""
import gzip
from pathlib import Path
import struct
import unittest


def writable_bytes(blob):
    # ELF32, MSB, ET_EXEC, EM_MIPS.
    if blob[:6] != b'\x7fELF\x01\x02' or struct.unpack_from('>HH', blob, 16) != (2, 8):
        raise ValueError('expected big-endian MIPS ELF32 executable')
    off = struct.unpack_from('>I', blob, 28)[0]
    size, count = struct.unpack_from('>HH', blob, 42)
    if size != 32 or count == 0:
        raise ValueError('bad program header')
    rw = 0
    for i in range(count):
        kind, _, _, _, _, memsz, flags, _ = struct.unpack_from('>8I', blob, off + i * size)
        if kind == 1 and flags & 2:  # PT_LOAD, PF_W
            rw += memsz
    return rw


class MemoryLayoutTest(unittest.TestCase):
    def test_static_writable_memory(self):
        root = Path(__file__).resolve().parents[1]
        for name in ('setup-mips', 'wgsvc.gz', 'logo-mips'):
            with self.subTest(name=name):
                data = (root / name).read_bytes()
                if name.endswith('.gz'):
                    data = gzip.decompress(data)
                size = writable_bytes(data)
                self.assertGreater(size, 0)
                # A build guard for these two programs, not a limit on RSS.
                self.assertLess(size, 1024 * 1024, name + ' may fail to start under memory pressure')
