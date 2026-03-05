import os
import struct
from ext import *

def build_client_hello(hostname, supported_groups, keyshare_groups, cipher_ids, random_bytes=None, session_id=None):
    # Use provided values (for retries) or generate new ones (for initial connections)
    if random_bytes is None:
        random_bytes = os.urandom(32)
    
    legacy_version = b'\x03\x03'
    
    if session_id is None:
        session_id = os.urandom(32)
        
    session_id_block = struct.pack("B", len(session_id)) + session_id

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
    handshake_body = legacy_version + random_bytes + session_id_block + cipher_suites + compression + extensions
    handshake = b'\x01' + struct.pack("!I", len(handshake_body))[1:] + handshake_body
    
    record = b'\x16\x03\x01' + struct.pack("!H", len(handshake)) + handshake
    
    # Return the encoded packet AND the randomly generated values so they can be cached
    return record, random_bytes, session_id

def build_tls13_retry_hello(hostname, supported_groups, requested_group, cipher_ids, original_random, original_session_id, cookie_data=None):
    legacy_version = b'\x03\x03'
    session_id_block = struct.pack("B", len(original_session_id)) + original_session_id

    cipher_bytes = b''.join(struct.pack("!H", cid) for cid in cipher_ids)
    cipher_suites = struct.pack("!H", len(cipher_bytes)) + cipher_bytes

    compression = b'\x01\x00'

    extensions = (
        build_supported_versions_extension() +
        build_supported_groups_extension(supported_groups) +
        build_signature_algorithms_extension() +
        build_sni_extension(hostname)
    )

    # 1. RFC 8446 Rule: MUST replace key_share with a single share for the requested group
    keyshare_ext = build_keyshare_multi_extension([requested_group])
    if keyshare_ext: extensions += keyshare_ext

    # 2. RFC 8446 Rule: MUST include cookie extension (Type 44 / 0x002c) if the HRR provided one
    if cookie_data:
        cookie_ext_body = struct.pack("!H", len(cookie_data)) + cookie_data
        extensions += struct.pack("!HH", 44, len(cookie_ext_body)) + cookie_ext_body

    extensions = struct.pack("!H", len(extensions)) + extensions
    
    # 3. RFC 8446 Rule: MUST use the exact same original_random and original_session_id
    handshake_body = legacy_version + original_random + session_id_block + cipher_suites + compression + extensions
    handshake = b'\x01' + struct.pack("!I", len(handshake_body))[1:] + handshake_body
    
    return b'\x16\x03\x01' + struct.pack("!H", len(handshake)) + handshake