import os
import struct
from config import PRECOMPUTED_KEY_SHARES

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
        if gid in PRECOMPUTED_KEY_SHARES:
            public_key = PRECOMPUTED_KEY_SHARES[gid]
        elif gid == 0x001d: public_key = os.urandom(32)
        elif gid == 0x001e: public_key = os.urandom(56)
        else: continue

        entry = struct.pack("!H", gid) + struct.pack("!H", len(public_key)) + public_key
        entries += entry

    if not entries: return b''
    body = struct.pack("!H", len(entries)) + entries
    return struct.pack("!HH", 0x0033, len(body)) + body
