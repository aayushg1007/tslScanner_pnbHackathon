import struct
from config import *
import asyncio
import datetime
def parse_server_hello(data):
    if not data: return None
    if data[0] == TLSRecordType.ALERT:
        if len(data) >= 7:
            return {
                "alert": True,
                "level": "fatal" if data[5] == 2 else "warning",
                "description_code": hex(data[6])
            }
        return {"alert": True} # Fallback for malformed alerts

    if len(data) < 5 or data[0] != TLSRecordType.HANDSHAKE: 
        return None
    record_len = struct.unpack("!H", data[3:5])[0]
    if len(data) < 5 + record_len or len(data) < 9 or data[5] != TLSHandshakeType.SERVER_HELLO: 
        return None

    ptr = 9
    if ptr + 34 > len(data): return None

    legacy_version = struct.unpack("!H", data[ptr:ptr+2])[0]
    ptr += 2

    server_random = data[ptr:ptr+32]
    ptr += 32

    is_hrr = server_random == HRR_RANDOM
    downgrade = detect_downgrade_marker(server_random)

    if ptr + 1 > len(data): return None
    session_id_len = data[ptr]
    session_id = data[ptr+1:ptr+1+session_id_len]
    ptr += 1 + session_id_len

    if ptr + 3 > len(data): return None
    cipher_suite = struct.unpack("!H", data[ptr:ptr+2])[0]
    ptr += 3

    if ptr + 2 > len(data):
        return {
            "hrr": is_hrr, 
            "cipher_suite": hex(cipher_suite),
            "selected_group": None, 
            "tls_version": None,  
            "downgrade_marker": downgrade,
        }

    ext_len = struct.unpack("!H", data[ptr:ptr+2])[0]
    ptr += 2
    end = min(ptr + ext_len, len(data))

    selected_group, supported_version, cookie = None, None, None
    while ptr + 4 <= end:
        ext_type = struct.unpack("!H", data[ptr:ptr+2])[0]
        ext_size = struct.unpack("!H", data[ptr+2:ptr+4])[0]
        if ptr + 4 + ext_size > end: break
        ext_data = data[ptr+4:ptr+4+ext_size]

        if ext_type == TLSExtension.SUPPORTED_VERSIONS and len(ext_data) >= 2:
            supported_version = struct.unpack("!H", ext_data[0:2])[0]
        if ext_type == TLSExtension.KEY_SHARE and len(ext_data) >= 2:
            selected_group = struct.unpack("!H", ext_data[0:2])[0]
        if ext_type == TLSExtension.COOKIE:
            cookie = ext_data
        ptr += 4 + ext_size

    return {
        "hrr": is_hrr,
        "cipher_suite": hex(cipher_suite) if cipher_suite else None,
        "selected_group": hex(selected_group) if selected_group else None,
        "tls_version": hex(supported_version) if supported_version else None,
        "cookie": cookie,
        "downgrade_marker": downgrade,
    }

def detect_downgrade_marker(random_bytes):
    if random_bytes[-8:] == b"DOWNGRD\x01": return "TLS1.2_downgrade"
    if random_bytes[-8:] == b"DOWNGRD\x00": return "TLS1.1_downgrade"
    return None


async def async_send_probe(host, port, payload, timeout=3.0, debug=True):
    debug_log_path = f"debug-{datetime.datetime.now().strftime('%Y-%m-%d-%H-%M-%S')}.log"

    try:
        if debug:
            with open(debug_log_path, "a") as f:
                f.write(f"\n[DEBUG] Sending {len(payload)} bytes to {host}:{port}")
                f.write(f"\n[DEBUG] Payload: {payload.hex()}")

        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
        writer.write(payload)
        await writer.drain()

        response = b''
        while len(response) < 16384:
            try:
                chunk = await asyncio.wait_for(reader.read(4096), timeout=0.5)
                if not chunk: break
                response += chunk
            except asyncio.TimeoutError: break
            except Exception: break

        if debug:
            with open(debug_log_path, "a") as f:
                f.write(f"\n[DEBUG] Received {len(response)} bytes")
                f.write(f"\n[DEBUG] Response: {response.hex()}")

        try:
            writer.close()
            await writer.wait_closed()
        except Exception: pass
        return response
    except Exception:
        return None