"""Compare the two pinned LZ4 archives offline, including all native members.

Read archived bytes only. The PE comparison is about content, not a signature
trust decision. The caller must supply the exact original JARs.
"""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from struct import unpack_from
from zipfile import ZipFile
import json
import sys

WINDOWS = 'net/jpountz/util/windows/amd64/liblz4-java.dll'
CENTRAL = 'c75bfbc6980e8b90ee76c75ec5b67058b6b9bfa1e19af6a3cf75dccde533e750'
PUBLISHER = 'a810a2a0c9f06dfb0a654fdc95d4c065336e71118bc794c7f04b3f4f39e72a3e'


def require(ok, message):
    if not ok:
        raise ValueError(message)


def pe_comparison(original, publisher):
    """Verify byte equality outside the checksum, certificate pointer and certificate table."""
    require(original[:2] == b'MZ', 'wrong executable format')
    (pe,) = unpack_from('<I', original, 60)
    start = pe + 24
    require(original[pe:pe + 6] == b'PE\0\0\x64\x86' and original[start:start + 2] == b'\x0b\x02',
            'wrong PE target')
    checksum, directory = start + 64, start + 112 + 4 * 8
    require(original[directory:directory + 8] == bytes(8), 'unexpected reference certificate')
    offset, length = unpack_from('<II', publisher, directory)
    require(offset == (len(original) + 7) // 8 * 8 and length >= 8 and offset + length == len(publisher)
            and publisher[len(original):offset] == bytes(offset - len(original)), 'incorrect PE file boundary')
    require(unpack_from('<IHH', publisher, offset) == (length, 0x200, 2), 'unexpected certificate header')
    require(all(original[a:b] == publisher[a:b] for a, b in (
        (0, checksum), (checksum + 4, directory), (directory + 8, len(original))
    )), 'different Windows binary payload')
    return dict(checksum_offset=checksum, directory_offset=directory, reference_length=len(original),
                certificate_offset=offset, certificate_bytes=length, signature_trust_checked=False)


def compare(original, publisher):
    require(sha256(original).hexdigest() == CENTRAL and sha256(publisher).hexdigest() == PUBLISHER,
            'unrecognized comparison archive')
    with ZipFile(BytesIO(original)) as a, ZipFile(BytesIO(publisher)) as b:
        names = set(a.namelist())
        require(names == set(b.namelist()) and len(names) == len(a.namelist()) == len(b.namelist()),
                'archive contents differ')
        require({name for name in names if a.read(name) != b.read(name)} == {WINDOWS},
                'different archive members')
        left, right = a.read(WINDOWS), b.read(WINDOWS)
        return dict(central=CENTRAL, publisher=PUBLISHER, entries=len(names), identical=len(names) - 1,
                    class_count=sum(name.endswith('.class') for name in names),
                    native_count=sum(name.endswith(('.dll', '.so', '.dylib')) for name in names),
                    changed=WINDOWS, reference_dll_sha256=sha256(left).hexdigest(),
                    publisher_dll_sha256=sha256(right).hexdigest(), pe=pe_comparison(left, right))


if __name__ == '__main__':
    if len(sys.argv) != 3:
        raise SystemExit('Expected the Maven Central JAR followed by the Mojang JAR')
    result = compare(*(Path(name).read_bytes() for name in sys.argv[1:]))
    print(json.dumps(result, sort_keys=True, indent=2))
