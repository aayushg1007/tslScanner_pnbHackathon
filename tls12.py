import os
import struct
from ext import *
from config import *
def build_client_hello(hostname, cipher_ids):
    random_bytes = os.urandom(32)
    legacy_version = b'\x03\x03'
    session_id = b'\x00'

    cipher_bytes = b''.join(struct.pack("!H", cid) for cid in cipher_ids)
    cipher_suites = struct.pack("!H", len(cipher_bytes)) + cipher_bytes

    compression = b'\x01\x00'
    ec_points = b'\x01\x00'
    ec_points_ext = struct.pack("!HH", 0x000b, len(ec_points) + 1) + struct.pack("B", len(ec_points)) + ec_points

    extensions = (
        build_sni_extension(hostname) +
        build_supported_groups_extension(list(GROUPS.values())) +
        build_signature_algorithms_extension() +
        ec_points_ext
    )

    extensions = struct.pack("!H", len(extensions)) + extensions
    handshake_body = legacy_version + random_bytes + session_id + cipher_suites + compression + extensions
    handshake = b'\x01' + struct.pack("!I", len(handshake_body))[1:] + handshake_body
    return b'\x16\x03\x01' + struct.pack("!H", len(handshake)) + handshake

def parse_server_key_exchange(data):
    if not data: return {}
    ptr = 0
    while ptr + 5 <= len(data):
        content_type = data[ptr]
        record_len = struct.unpack("!H", data[ptr+3:ptr+5])[0]
        ptr += 5
        record_end = min(ptr + record_len, len(data))

        if content_type == TLSRecordType.HANDSHAKE:
            hs_ptr = ptr
            while hs_ptr + 4 <= record_end:
                hs_type = data[hs_ptr]
                hs_len = int.from_bytes(data[hs_ptr+1:hs_ptr+4], byteorder='big')
                hs_ptr += 4
                
                if hs_type == TLSHandshakeType.SERVER_KEY_EXCHANGE:
                    params_ptr = hs_ptr
                    if params_ptr < record_end and data[params_ptr] == 0x03: # named_curve
                        params_ptr += 1
                        if params_ptr + 2 > record_end: break
                        curve_id = struct.unpack("!H", data[params_ptr:params_ptr+2])[0]
                        params_ptr += 2
                        
                        if params_ptr + 1 > record_end: break
                        pubkey_len = data[params_ptr] # Read the length of the public key
                        params_ptr += 1
                        if params_ptr + pubkey_len > hs_ptr + hs_len: break # Boundary check
                        params_ptr += pubkey_len # Skip over the ephemeral public key
                        
                        if params_ptr + 2 <= record_end:
                            sig_algo = struct.unpack("!H", data[params_ptr:params_ptr+2])[0]
                            return {"curve_id": hex(curve_id), "signature_algorithm": hex(sig_algo)}
                hs_ptr += hs_len
        ptr = record_end
    return {}
