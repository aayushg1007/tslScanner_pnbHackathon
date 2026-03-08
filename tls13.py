import os
import struct
from ext import *
import random

import os
import struct
from ext import *

def build_client_hello(hostname, supported_groups, keyshare_groups, cipher_ids, random_bytes=None, session_id=None):
    if random_bytes is None:
        random_bytes = os.urandom(32)
    
    legacy_version = b'\x03\x03'
    
    if session_id is None:
        session_id = os.urandom(32)
        
    session_id_block = struct.pack("B", len(session_id)) + session_id

    # 1. Inject GREASE into Cipher Suites
    grease_cipher = get_grease()
    modified_cipher_ids = [grease_cipher] + cipher_ids
    
    cipher_bytes = b''.join(struct.pack("!H", cid) for cid in modified_cipher_ids)
    cipher_suites = struct.pack("!H", len(cipher_bytes)) + cipher_bytes
    compression = b'\x01\x00'

    # 2. Build Base Extensions
    ext_grease_1 = struct.pack("!HH", get_grease(), 0)
    ext_sni      = build_sni_extension(hostname)
    ext_alpn     = build_alpn_extension()
    ext_groups   = build_supported_groups_extension([get_grease()] + supported_groups)
    ext_sigs     = build_signature_algorithms_extension()
    ext_versions = build_supported_versions_extension()
    
    # 3. Safely Accumulate Extensions
    extensions = ext_grease_1 + ext_sni + ext_alpn + ext_groups + ext_sigs + ext_versions

    # 4. Append Key Share
    keyshare_ext = build_keyshare_multi_extension(keyshare_groups)
    if keyshare_ext: 
        extensions += keyshare_ext
        
    # CRITICAL FIX: Ensure += is used to append the trailing GREASE
    extensions += struct.pack("!HH", get_grease(), 1) + b'\x00'

    # 5. Calculate size for Padding (Avoid F5 BIG-IP bug range: 256-511 bytes)
    # 2 (version) + 32 (random) + 1 (sess_len) + len(sess) + 2 (cipher_len) + len(ciphers) + 2 (comp) + 2 (ext_len) + len(ext)
    current_size = 2 + 32 + 1 + len(session_id) + 2 + len(cipher_bytes) + 2 + 2 + len(extensions)
    
    padding_ext = build_padding_extension(current_size + 4) # +4 for the Handshake header
    extensions += padding_ext

    # 6. Final Record Assembly
    extensions_block = struct.pack("!H", len(extensions)) + extensions
    handshake_body = legacy_version + random_bytes + session_id_block + cipher_suites + compression + extensions_block
    
    # Handshake Header (Type 1, 3-byte length)
    handshake = b'\x01' + struct.pack("!I", len(handshake_body))[1:] + handshake_body
    
    # TLS Record Header (Type 22, TLS 1.0 (0301), 2-byte length)
    record = b'\x16\x03\x01' + struct.pack("!H", len(handshake)) + handshake
    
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