import os
import struct
import config
import random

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
    # Mathematically valid, pre-computed classical public keys (Bypasses strict curve validation)
    x25519_valid = bytes.fromhex("0b812fce217c06eb8b1c4115deab76a382d13da74ce7a1f592f8ce6b09337f40")
    secp256r1_valid = bytes.fromhex("046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5")
    secp384r1_valid = bytes.fromhex("04aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab73617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f")

    match group_id:
        case 0x0017: return secp256r1_valid
        case 0x0018: return secp384r1_valid
        case 0x001d: return x25519_valid
        case 0x001e: return os.urandom(56) # X448 is rarely deployed, random usually passes
        
        # Pure Post-Quantum Groups
        case 0x0200: return generate_valid_mlkem_share(800)
        case 0x0201: return generate_valid_mlkem_share(1184)
        case 0x0202: return generate_valid_mlkem_share(1568)
            
        # Post-Quantum Hybrid Combiners
        case 0x6399:  # X25519 + Kyber768/MLKEM768
            return x25519_valid + generate_valid_mlkem_share(1184)
        case 0x639a:  # SecP256r1 + Kyber768/MLKEM768
            return secp256r1_valid + generate_valid_mlkem_share(1184)
        case 0x11EC:
            return generate_valid_mlkem_share(1184)+x25519_valid
        case 0x11EB:
            return generate_valid_mlkem_share(1184)+secp256r1_valid
        
        case 0x11ED:           # SecP384r1 + MLKEM1024
            return secp384r1_valid + generate_valid_mlkem_share(1568)
        case _:
            return b""

def generate_valid_mlkem_share(length: int) -> bytes:
    poly_len = length - 32 # The last 32 bytes is the rho seed
    data = bytearray(os.urandom(length))
    
    # Mask the 12-bit coefficients to ensure they are <= 2047 (which is < 3329)
    # Every 3 bytes contains two 12-bit coefficients.
    for i in range(0, poly_len, 3):
        # Clear bit 11 of the first coefficient (located in bit 3 of byte 1)
        data[i+1] &= 0xF7 
        # Clear bit 11 of the second coefficient (located in bit 7 of byte 2)
        data[i+2] &= 0x7F
        
    return bytes(data)

# RFC 8701 GREASE Values
GREASE_VALUES = [
    0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A, 
    0x8A8A, 0x9A9A, 0xAAAA, 0xBABA, 0xCACA, 0xDADA, 0xEAEA, 0xFAFA
]

def get_grease():
    return random.choice(GREASE_VALUES)

def build_alpn_extension():
    # Mimic Chrome: h2, http/1.1
    alpn_data = b'\x02h2\x08http/1.1'
    body = struct.pack("!H", len(alpn_data)) + alpn_data
    return struct.pack("!HH", 0x0010, len(body)) + body

def build_padding_extension(current_hello_size, target_size=512):
    # RFC 7685: Padding Extension (Type 21 / 0x0015)
    # 4 bytes for the extension header itself (Type + Length)
    padding_len = target_size - current_hello_size - 4
    if padding_len <= 0:
        # If already larger than 512, pad to the next multiple of 512 or apply a fixed minimum
        padding_len = (512 - ((current_hello_size + 4) % 512)) % 512
        if padding_len == 0:
            return b''
            
    body = b'\x00' * padding_len
    return struct.pack("!HH", 0x0015, len(body)) + body