import os
import struct
from ext import *

def build_client_hello(hostname, supported_groups, keyshare_groups, cipher_ids):
    random_bytes = os.urandom(32)
    legacy_version = b'\x03\x03'
    dummy_session_id = os.urandom(32)
    session_id = struct.pack("B", len(dummy_session_id)) + dummy_session_id

    cipher_bytes = b''.join(struct.pack("!H", cid) for cid in cipher_ids)
    cipher_suites = struct.pack("!H", len(cipher_bytes)) + cipher_bytes

    compression = b'\x01\x00'

    extensions = (
        build_supported_versions_extension() +
        build_supported_groups_extension(supported_groups) +
        build_signature_algorithms_extension() +
        build_sni_extension(hostname)
    )

    keyshare_ext = build_keyshare_multi_extension(keyshare_groups)
    if keyshare_ext: extensions += keyshare_ext

    extensions = struct.pack("!H", len(extensions)) + extensions
    handshake_body = legacy_version + random_bytes + session_id + cipher_suites + compression + extensions
    handshake = b'\x01' + struct.pack("!I", len(handshake_body))[1:] + handshake_body
    return b'\x16\x03\x01' + struct.pack("!H", len(handshake)) + handshake