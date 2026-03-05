import os
import struct
import config
def build_supported_versions_extension():
    body = b'\x02\x03\x04'
    return struct.pack("!HH", 0x002b, len(body)) + body

def build_supported_groups_extension(group_ids):
    group_bytes = b''.join(struct.pack("!H", gid) for gid in group_ids)
    body = struct.pack("!H", len(group_bytes)) + group_bytes
    return struct.pack("!HH", 0x000a, len(body)) + body

def build_signature_algorithms_extension():
    schemes = [0x0403, 0x0503, 0x0804, 0x0805]
    scheme_bytes = b''.join(struct.pack("!H", s) for s in schemes)
    body = struct.pack("!H", len(scheme_bytes)) + scheme_bytes
    return struct.pack("!HH", 0x000d, len(body)) + body

def build_sni_extension(hostname):
    hostname_bytes = hostname.encode()
    server_name = b'\x00' + struct.pack("!H", len(hostname_bytes)) + hostname_bytes
    body = struct.pack("!H", len(server_name)) + server_name
    return struct.pack("!HH", 0x0000, len(body)) + body

def build_keyshare_multi_extension(group_ids):
    entries = b''
    for gid in group_ids:
        public_key = generate_key_share(gid)
        if not public_key: public_key = config.PRECOMPUTED_KEY_SHARES.get(gid, b'')
        entry = struct.pack("!H", gid) + struct.pack("!H", len(public_key)) + public_key
        entries += entry

    if not entries: return b''
    body = struct.pack("!H", len(entries)) + entries
    return struct.pack("!HH", 0x0033, len(body)) + body

def generate_key_share(group_id: int) -> bytes:
    match group_id:
        case 0x0017:  # secp256r1 (Standard Uncompressed Point)
            return bytes.fromhex("046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5")
        case 0x0018:  # secp384r1 (Standard Uncompressed Point)
            return bytes.fromhex("04aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab73617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f")
        case 0x001d:  # X25519 (32 bytes)
            return os.urandom(32) 
        case 0x001e:  # X448 (56 bytes)
            return os.urandom(56)
        
        case 0x6399 | 0x11EC:  # X25519Kyber768Draft00 / X25519MLKEM768
            return os.urandom(1216)
        case 0x639a:  # SecP256r1Kyber768Draft00
            return os.urandom(1216)
        case 0x0200:  # mlkem512
            return os.urandom(800)
        case 0x0201:  # mlkem768
            return os.urandom(1184)
        case 0x0202:  # mlkem1024
            return os.urandom(1568)
        case 0x11EB:  # SecP256r1MLKEM768
            return os.urandom(1249)
        case 0x11ED:  # SecP384r1MLKEM1024
            return os.urandom(1665)
        case _:
            return b""