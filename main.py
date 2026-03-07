import socket
import json
import asyncio
import ssl

from config import *
from tools import *

import tls13
import tls12

from cbomGenerator import CBOMGenerator
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.asymmetric import rsa, ec, dsa, ed25519, ed448

async def extract_tls_certificate_async(host, port, timeout=3.0, retries=2):
    print(f"[*] Extracting Certificate on {host}:{port}...")
    loop = asyncio.get_running_loop()
    def fetch_cert():
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    return ssock.getpeercert(binary_form=True)
        except Exception: return None

    der_cert = None
    for attempt in range(retries + 1):
        der_cert = await loop.run_in_executor(None, fetch_cert)
        if der_cert: break
        if attempt < retries:
            print(f"    [Cert] Attempt {attempt+1} failed, retrying...")
            await asyncio.sleep(0.5)

    if not der_cert:
        print(f"    [Cert] Failed to retrieve certificate")
        return None

    cert = x509.load_der_x509_certificate(der_cert, default_backend())
    public_key = cert.public_key()

    _SIG_OID_MAP = {
        "1.2.840.113549.1.1.11": "SHA256WITHRSAENCRYPTION",   # sha256WithRSAEncryption
        "1.2.840.113549.1.1.12": "SHA384WITHRSAENCRYPTION",
        "1.2.840.113549.1.1.13": "SHA512WITHRSAENCRYPTION",
        "1.2.840.113549.1.1.5":  "SHA1WITHRSAENCRYPTION",
        "1.2.840.10045.4.3.2":   "ECDSA-SHA256",   # ecdsa-with-SHA256
        "1.2.840.10045.4.3.3":   "ECDSA-SHA384",
        "1.2.840.10045.4.3.4":   "ECDSA-SHA512",
    }

    sig_oid = cert.signature_algorithm_oid.dotted_string
    sig_alg_name = _SIG_OID_MAP.get(sig_oid, cert.signature_algorithm_oid._name)
    if isinstance(public_key, ec.EllipticCurvePublicKey) and "RSA" in sig_alg_name.upper():
        sig_alg_name = "ECDSA-SHA256"

    
    if isinstance(public_key, rsa.RSAPublicKey):
        pk_alg = f"RSA-PKCS1-1.5-{public_key.key_size}" 
    elif isinstance(public_key, ec.EllipticCurvePublicKey):
        pk_alg = public_key.curve.name 
    elif isinstance(public_key, ed25519.Ed25519PublicKey):
        pk_alg = "Ed25519"             # Matches pattern: Ed(25519|448)[-(ph|ctx)]
    elif isinstance(public_key, ed448.Ed448PublicKey):
        pk_alg = "Ed448"
    elif isinstance(public_key, dsa.DSAPublicKey):
        pk_alg = f"DSA-{public_key.key_size}" # Matches pattern: DSA[-{length}][-{hash}]
    else:
        pk_alg = "Unknown"
    cert_details = {
        "serial_number": hex(cert.serial_number),
        "subjectName": cert.subject.rfc4514_string(),
        "issuerName": cert.issuer.rfc4514_string(),
        "not_valid_before": cert.not_valid_before_utc.strftime('%Y-%m-%dT%H:%M:%SZ'),
        "not_valid_after": cert.not_valid_after_utc.strftime('%Y-%m-%dT%H:%M:%SZ'),
        "certificateFormat": "X.509",
        "certificateFileExtension": "der",
        "public_key_algorithm": pk_alg,
        "public_key_size": public_key.key_size if hasattr(public_key, 'key_size') else "N/A",
        "signature_algorithm": sig_alg_name,
    }
    return cert_details

async def enumerate_tls13_groups_async(host, port):
    print(f"[*] Enumerating TLS 1.3 Groups on {host}:{port}...")
    results = {}
    group_names = {v: k for k, v in GROUPS.items()}
    available_groups = list(GROUPS.values())

    while available_groups:
        probe_share = [0x001d] if 0x001d in available_groups else [available_groups[0]]
        hello, orig_rand, orig_sess = tls13.build_client_hello(
            hostname=host,
            supported_groups=available_groups, 
            keyshare_groups=probe_share, 
            cipher_ids=[0x1301, 0x1302, 0x1303]
        )
        response = await async_send_probe(host, port, hello)
        parsed = parse_server_hello(response) if response else None

        if not parsed: 
            break

        if parsed.get("hrr"):
            requested_groups_hex = parsed.get("selected_group")
            if not requested_groups_hex: 
                break
            requested_group_id = int(requested_groups_hex, 16)
            name = group_names.get(requested_group_id, requested_groups_hex)
            print(f"    [HRR Triggered] Server requested large PQC share for: {name}")

            retry = tls13.build_tls13_retry_hello(
                hostname=host, 
                supported_groups=available_groups, requested_group=requested_group_id,
                cipher_ids=[0x1301, 0x1302, 0x1303], original_random=orig_rand,
                original_session_id=orig_sess, 
                cookie_data=parsed.get("cookie")
            )
            response = await async_send_probe(host, port, retry)
            parsed = parse_server_hello(response)

        if parsed and not parsed.get("alert") and parsed.get("cipher_suite"):
            negotiated_group_hex = parsed.get("selected_group")
            negotiated_group_id = int(negotiated_group_hex, 16)

            if negotiated_group_id in available_groups:
                group_name = group_names.get(negotiated_group_id, negotiated_group_hex)
                
                # Standardize output
                parsed["accepted"] = True
                results[group_name] = parsed
                
                print(f"    [TLS1.3 Group] {group_name:<30} -> Accepted")
                available_groups.remove(negotiated_group_id)
            else:
                break
        else:
            if parsed and parsed.get("alert"): 
                break

    for gid in available_groups:
        group_name = group_names.get(gid, hex(gid))
        results[group_name] = {"accepted": False}
        print(f"    [TLS1.3 Group] {group_name:<30} -> Rejected")

    return results

async def enumerate_tls12_ciphers_async(host, port):
    print(f"[*] Enumerating TLS 1.2 Ciphers on {host}:{port}...")
    results = {}
    curve_names = {hex(v): k for k, v in GROUPS.items()}

    async def check_cipher(name, cid):
        hello = tls12.build_client_hello(host, [cid])
        response = await async_send_probe(host, port, hello)
        parsed = parse_server_hello(response) if response else {"alert": True}

        if not parsed or parsed.get("alert"):
            results[name] = { "accepted": False }
            print(f"    [TLS1.2 Cipher] {name:<40} -> Rejected")
        else:
            ske_data = tls12.parse_server_key_exchange(response)
            curve_hex = ske_data.get("curve_id")
            key_exchange_details = curve_names.get(curve_hex, curve_hex) if curve_hex else "Static-RSA"
            
            results[name] = { 
                "accepted": True,
                "cipher_suite": parsed.get("cipher_suite"),
                "selected_group": key_exchange_details,
                "tls_version": parsed.get("tls_version"),
                "downgrade_marker": parsed.get("downgrade_marker"),
                "signature_algorithm": ske_data.get('signature_algorithm')
            }
            print(f"    [TLS1.2 Cipher] {name:<40} -> Accepted (Key-Ex: {key_exchange_details}, Sig: {ske_data.get('signature_algorithm')})")

    await asyncio.gather(*[check_cipher(name, cid) for name, cid in TLS12_CIPHERS.items()])
    return results


async def enumerate_tls13_ciphers_async(host, port, anchor_group_id):
    print(f"[*] Enumerating TLS 1.3 Ciphers on {host}:{port} (Iterative Subtraction)...")
    results = {}
    cipher_names = {v: k for k, v in TLS13_CIPHERS.items()}
    available_cipher_ids = list(TLS13_CIPHERS.values())
    
    while available_cipher_ids:
        hello, _, _ = tls13.build_client_hello(
            hostname=host, supported_groups=[anchor_group_id], 
            keyshare_groups=[anchor_group_id], cipher_ids=available_cipher_ids
        )
        response = await async_send_probe(host, port, hello)
        parsed = parse_server_hello(response) if response else None

        if parsed and not parsed.get("alert") and parsed.get("cipher_suite"):
            negotiated_cipher_hex = parsed.get("cipher_suite")
            negotiated_cipher_id = int(negotiated_cipher_hex, 16)

            if negotiated_cipher_id in available_cipher_ids:
                cipher_name = cipher_names.get(negotiated_cipher_id, negotiated_cipher_hex)
                
                parsed["accepted"] = True
                results[cipher_name] = parsed
                
                print(f"    [TLS1.3 Cipher] {cipher_name:<30} [GROUP: {hex(anchor_group_id)}] -> Accepted")
                available_cipher_ids.remove(negotiated_cipher_id)
            else:
                break
        else:
            break

    for cid in available_cipher_ids:
        cipher_name = cipher_names.get(cid, hex(cid))
        results[cipher_name] = { "accepted": False }
        print(f"    [TLS1.3 Cipher] {cipher_name:<30} -> Rejected")

    return results


async def scan_asset(host):
    print(f"\n[SCAN] Starting scan for asset: {host}")
    asset_inventory = {}

    for port in TARGET_PORTS:
        print(f"\n[SCAN] Scanning port {port}...")
        
        cert_res = await extract_tls_certificate_async(host, port)

        groups_res = await enumerate_tls13_groups_async(host, port)
        
        default_group = None
        for name, res in groups_res.items():
            if isinstance(res, dict) and not res.get("alert"):
                default_group = name
                break

        ciphers_res = {}
        default_cipher = None
        
        if default_group:
            anchor_group_id = GROUPS[default_group]
            ciphers_res = await enumerate_tls13_ciphers_async(host, port, anchor_group_id)
            for name, res in ciphers_res.items():
                if isinstance(res, dict) and not res.get("alert"):
                    default_cipher = name
                    break
        else:
            print(f"    [Optimization] Skipping TLS 1.3 Ciphers (No TLS 1.3 Groups supported)")

        tls12_res = await enumerate_tls12_ciphers_async(host, port)

        active_tls12 = any(isinstance(r, dict) for r in tls12_res.values())
        
        if default_group or cert_res or active_tls12:
            asset_inventory[port] = {
                "tls13_capabilities": {
                    "group_capabilities": groups_res,
                    "cipher_capabilities": ciphers_res,
                    "default_negotiation": {
                        "tls_version": "0x304" if default_group else None,
                        "selected_group": hex(GROUPS[default_group]) if default_group else None,
                        "cipher_suite": hex(TLS13_CIPHERS[default_cipher]) if default_cipher else None
                    }
                },
                "tls12_capabilities": tls12_res,
                "certificate_details": cert_res
            }

    return { host: asset_inventory }

def evaluate_cbom(cbom):
    print("\n[EVALUATION] Analyzing CBOM for Cryptographic Posture...")
    
    components = cbom.get("components", [])
    
    tls13_comp = next((c for c in components if c.get("name") == "TLSv1.3"), None)
    tls12_comp = next((c for c in components if c.get("name") == "TLSv1.2"), None)
    
    pqc_supported = False
    pqc_is_preferred = False
    preferred_group_name = "None"
    
    # Check for PQC algorithms anywhere in components
    for c in components:
        if c.get("cryptoProperties", {}).get("assetType") == "algorithm":
            # Check NIST level or name
            props = c.get("cryptoProperties", {}).get("algorithmProperties", {})
            if props.get("nistQuantumSecurityLevel", 0) >= 1 or \
               "kyber" in c.get("name", "").lower() or \
               "mlkem" in c.get("name", "").lower():
                pqc_supported = True

    if tls13_comp:
        # Find default negotiated group ref
        props = tls13_comp.get("properties", [])
        def_group_prop = next((p for p in props if p.get("name") == "defaultNegotiatedGroup"), None)
        
        if def_group_prop:
            ref = def_group_prop.get("ref")
            # Resolve ref
            group_c = next((c for c in components if c.get("bom-ref") == ref), None)
            if group_c:
                preferred_group_name = group_c.get("name", "Unknown")
                # Check if preferred is PQC
                if "kyber" in preferred_group_name.lower() or "mlkem" in preferred_group_name.lower():
                    pqc_is_preferred = True

    tls12_enabled = (tls12_comp is not None)

    status_label = "Vulnerable to HNDL"
    actionable_rec = "No Post-Quantum extensions detected. Upgrade cryptographic libraries to support ML-KEM."

    if pqc_is_preferred and not tls12_enabled:
        status_label = "Fully Quantum Safe"
        actionable_rec = "Post-Quantum Cryptography is the #1 preference and legacy TLS fallback is disabled. Excellent posture."
    elif pqc_is_preferred and tls12_enabled:
        status_label = "Vulnerable to HNDL (Protocol Downgrade Risk)"
        actionable_rec = "CRITICAL: PQC is active and preferred, but TLS 1.2 is still enabled. An active MITM attacker can strip TLS 1.3 to force classical TLS 1.2 negotiation. Disable TLS 1.2."
    elif pqc_supported:
        status_label = "Post Quantum Cryptography (PQC) Ready - Misconfigured Priority"
        actionable_rec = f"PQC is supported, but the server prioritizes classical '{preferred_group_name}'. A passive adversary can record the classical key exchange. Update server config to prioritize ML-KEM."
    elif not pqc_supported and tls12_enabled:
        status_label = "Highly Vulnerable to HNDL"
        actionable_rec = "CRITICAL: Server runs legacy TLS 1.2 exclusively or without PQC. Upgrade infrastructure immediately."
    elif not pqc_supported and not tls12_enabled:
        status_label = "Vulnerable to Harvest Now, Decrypt Later"
        actionable_rec = f"Server uses TLS 1.3 with classical '{preferred_group_name}'. Traffic can be captured now and decrypted later by a quantum computer."

    print(f"    [Status] {status_label}")
    print(f"    [Recommendation] {actionable_rec}")
    
    return {
        "status": status_label,
        "recommendation": actionable_rec
    }

if __name__ == "__main__":
    target = "google.com"
    print(f"[*] Commencing TLS compliance scan on {target}...")
    
    result = asyncio.run(scan_asset(target))
    asset_data = result.get(target, {})

    generator = CBOMGenerator(target, asset_data)
    final_cbom = generator.generate()

    evaluate_cbom(final_cbom)
    
    with open(f"cbom_{target}.json", "w") as f:
        json.dump(final_cbom, f, indent=2)

    