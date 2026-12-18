import hashlib, io, os, struct, sys, zipfile
# Requires the reference implementation, e.g.:
#   git clone https://github.com/EthanArbuckle/fairplay-decrypt /tmp/fairplay-decrypt
#   pip install cryptography
sys.path.insert(0, os.environ.get('FAIRPLAY_DECRYPT_PATH', '/tmp/fairplay-decrypt'))
from core import derive_page_key, PAGE_SIZE, ARM64
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

CRED = bytes(range(16))
WORK = bytes([0xA5] * 16)
NAME = b'FixtureApp\x00'
IVIV = bytes([0x5A] * 16)

def make_sinf():
    # priv plaintext: 448 bytes, "itun", "key " at 20, work at 24..40, "iviv" at 44
    plain = bytearray(448)
    plain[0:4] = b'itun'
    plain[20:24] = b'key '
    plain[24:40] = WORK
    plain[44:48] = b'iviv'
    iv = hashlib.md5(NAME.split(b'\0', 1)[0] + IVIV).digest()
    key = bytes(a ^ b for a, b in zip(CRED, b'0' * 16))
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    priv = enc.update(bytes(plain)) + enc.finalize()
    def atom(tag, payload): return struct.pack('>I', 8 + len(payload)) + tag + payload
    schi = atom(b'schi', atom(b'name', NAME) + atom(b'iviv', IVIV) + atom(b'priv', priv) + atom(b'key ', b'\x00\x00\x00\x01'))
    return atom(b'sinf', schi)

def macho(slices, crypto_pages=2):
    """slices: list of (cpu, subtype). Returns (data, infos)."""
    n = len(slices)
    fat = n > 1
    header = struct.pack('>II', 0xCAFEBABE, n) if fat else b''
    entries = b''
    blobs = []
    infos = []
    off = 4096 if fat else 0
    for cpu, sub in slices:
        body = bytearray(PAGE_SIZE * (crypto_pages + 2))
        cryptoff = PAGE_SIZE
        cryptsize = PAGE_SIZE * crypto_pages
        lc = struct.pack('<IIIIII', 0x2C, 24, cryptoff, cryptsize, 1, 0)
        hdr = struct.pack('<IIIIIIII', 0xFEEDFACF, cpu, sub & 0xFFFFFFFF, 2, 1, len(lc), 0, 0)
        body[0:len(hdr)] = hdr
        body[len(hdr):len(hdr) + len(lc)] = lc
        # plaintext content: deterministic per page
        for p in range(crypto_pages):
            page = bytes(((i * 7 + p * 13 + 1) & 0xFF) for i in range(PAGE_SIZE))
            body[cryptoff + p * PAGE_SIZE: cryptoff + (p + 1) * PAGE_SIZE] = page
        blobs.append((off, bytes(body)))
        infos.append(dict(base=off, cryptoff=cryptoff, cryptsize=cryptsize, cryptid_offset=len(hdr) + 16, subtype=sub))
        off += len(body)
        if fat:
            off = (off + 4095) & ~4095
    if fat:
        for i, (o, b) in enumerate(blobs):
            entries += struct.pack('>IIIII', slices[i][0], slices[i][1], o, len(b), 12)
        data = bytearray(header + entries)
        for o, b in blobs:
            if len(data) < o: data += b'\x00' * (o - len(data))
            data[o:o + len(b)] = b
    else:
        data = bytearray(blobs[0][1])
    return bytes(data), infos

def supf(records_for_slice, version=5):
    """records_for_slice: list of (cpu, subtype, [(wrapped16, iv16), ...])"""
    out = bytearray()
    magic = b'510'
    hdr_size = 32 if version == 3 else 12
    out += bytes([version]) + magic + b'\x00' * 4 + struct.pack('>I', len(records_for_slice))
    for cpu, sub, records in records_for_slice:
        length = hdr_size + 32 * len(records)
        out += struct.pack('>III', length, cpu, sub)
        if hdr_size == 32: out += b'\x00' * 20
        out += struct.pack('>I', len(records))
        for wrapped, iv in records:
            out += wrapped + iv
    return bytes(out)

def supp(keys):
    out = bytearray(b'\x04' + b'\x00' * 3 + struct.pack('>I', len(keys)))
    for k in keys: out += k
    return bytes(out)

def encrypt(data, infos, pagekey_source):
    result = bytearray(data)
    for info in infos:
        pages = info['cryptsize'] // PAGE_SIZE
        for p in range(pages):
            absolute = (info['base'] + info['cryptoff']) // PAGE_SIZE + p
            wrapped, iv = pagekey_source(absolute, info['subtype'], p)
            key = derive_page_key(wrapped, absolute, WORK)
            start = info['base'] + info['cryptoff'] + p * PAGE_SIZE
            enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
            result[start:start + PAGE_SIZE] = enc.update(data[start:start + PAGE_SIZE]) + enc.finalize()
    return bytes(result)

def build(path, slices, use_supp=False, version=5, crypto_pages=2):
    sinf = make_sinf()
    data, infos = macho(slices, crypto_pages)
    records = {}
    for info in infos:
        pages = info['cryptsize'] // PAGE_SIZE
        recs = []
        for p in range(pages):
            wrapped = bytes(((p * 31 + info['subtype'] + i) & 0xFF) for i in range(16))
            iv = bytes(((p * 17 + info['subtype'] + i * 3) & 0xFF) for i in range(16))
            recs.append((wrapped, iv))
        records[info['subtype']] = recs
    def source(absolute, subtype, p):
        return records[subtype][p]
    enc = encrypt(data, infos, source)
    if use_supp:
        # SUPP indexes every 4 KB page of the file from offset 0, so keys sit
        # at their absolute page index.
        highest = max((info['base'] + info['cryptoff']) // PAGE_SIZE + info['cryptsize'] // PAGE_SIZE - 1 for info in infos)
        keys = [b'\x00' * 32] * (highest + 1)
        for info in infos:
            pages = info['cryptsize'] // PAGE_SIZE
            first = (info['base'] + info['cryptoff']) // PAGE_SIZE
            for p in range(pages):
                keys[first + p] = records[info['subtype']][p][0] + records[info['subtype']][p][1]
        keyfile = supp(keys); keyname = 'Test.v4.supp'; sinfname = 'Test.v4.sinf'
    else:
        keyfile = supf([(cpu, sub, records[sub]) for (cpu, sub) in slices], version)
        keyname = 'Test.v5.supf' if version == 5 else 'Test.supf'; sinfname = 'Test.sinf'
    with zipfile.ZipFile(path, 'w', zipfile.ZIP_DEFLATED) as z:
        z.writestr('Payload/Test.app/Test', enc)
        z.writestr('Payload/Test.app/SC_Info/' + keyname, keyfile)
        z.writestr('Payload/Test.app/SC_Info/' + sinfname, sinf)
        z.writestr('Payload/Test.app/Info.plist', b'<?xml version="1.0"?><plist version="1.0"><dict><key>CFBundleIdentifier</key><string>com.example.fixture</string></dict></plist>')
        z.writestr('iTunesMetadata.plist', b'<plist>metadata</plist>')
        z.writestr('Payload/Test.app/Assets.car', b'asset-data' * 100)
    # expected output: decrypted, cryptid cleared, SC_Info/iTunesMetadata stripped
    dec = bytearray(data)
    for info in infos:
        struct.pack_into('<I', dec, info['base'] + info['cryptid_offset'], 0)
    with zipfile.ZipFile(path.replace('.ipa', '.expected.ipa'), 'w', zipfile.ZIP_DEFLATED) as z:
        z.writestr('Payload/Test.app/Test', bytes(dec))
        z.writestr('Payload/Test.app/Info.plist', b'<?xml version="1.0"?><plist version="1.0"><dict><key>CFBundleIdentifier</key><string>com.example.fixture</string></dict></plist>')
        z.writestr('Payload/Test.app/Assets.car', b'asset-data' * 100)

out = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'Tests', 'Fixtures')
os.makedirs(out, exist_ok=True)
build(f'{out}/sinf_v5_arm64.ipa', [(ARM64, 0)], version=5)
build(f'{out}/sinf_supp_arm64.ipa', [(ARM64, 0)], use_supp=True)
build(f'{out}/fat_arm64_arm64e.ipa', [(ARM64, 0), (ARM64, 0x80000002)], version=5)
print('fixtures written')
