# -*- coding: utf-8 -*-
import uuid
from datetime import datetime, timezone
import socket
import json
import asyncio
import ssl

from config import *
from tools import *

import tls13
import tls12
import ext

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

    # Determine public key algorithm/curve name
    if isinstance(public_key, rsa.RSAPublicKey):
        pk_alg = "RSA"
    elif isinstance(public_key, ec.EllipticCurvePublicKey):
        pk_alg = public_key.curve.name
    elif isinstance(public_key, ed25519.Ed25519PublicKey):
        pk_alg = "Ed25519"  
    elif isinstance(public_key, ed448.Ed448PublicKey):
        pk_alg = "Ed448"
    elif isinstance(public_key, dsa.DSAPublicKey):
        pk_alg = "DSA"
    else:
        pk_alg = "Unknown"

    cert_details = {
        "serial_number": hex(cert.serial_number),
        "subjectName": cert.subject.rfc4514_string(),
        "issuerName": cert.issuer.rfc4514_string(),
        "not_valid_before": cert.not_valid_before_utc.isoformat()+"Z",
        "not_valid_after": cert.not_valid_after_utc.isoformat()+"Z",
        "certificateFormat": "X.509",
        "certificateFileExtension": "der",
        "public_key_algorithm": pk_alg,
        "public_key_size": public_key.key_size if hasattr(public_key, 'key_size') else "N/A",
        "signature_algorithm": cert.signature_algorithm_oid._name.upper()
    }
    return cert_details
# =========================
# ENUMERATION & SCANNING
# =========================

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
                supported_groups=available_groups,
                requested_group=requested_group_id,
                cipher_ids=[0x1301, 0x1302, 0x1303],
                original_random=orig_rand,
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
                results[group_name] = parsed
                print(f"    [TLS1.3 Group] {group_name:<30} -> Accepted")
                
                # Remove the discovered group to force the server to reveal its next preference
                available_groups.remove(negotiated_group_id)
            else:
                break
        else:
            if parsed and parsed.get("alert"):
                break

    # Step 5: Mark whatever is left in our list as rejected
    for gid in available_groups:
        group_name = group_names.get(gid, hex(gid))
        results[group_name] = {"accepted": False}
        print(f"    [TLS1.3 Group] {group_name:<30} -> Rejected")

    return results

async def enumerate_tls12_ciphers_async(host, port):
    # In TLS 1.2, the key exchange (e.g., ECDHE) is coupled to the cipher suite.
    # We cannot enumerate groups directly like in TLS 1.3. Instead, we enumerate
    # cipher suites and then parse the separate ServerKeyExchange message to find
    # the specific elliptic curve the server chose for that cipher.
    print(f"[*] Enumerating TLS 1.2 Ciphers on {host}:{port}...")
    results = {}
    curve_names = {hex(v): k for k, v in GROUPS.items()}

    async def check_cipher(name, cid):
        hello = tls12.build_client_hello(host, [cid])
        response = await async_send_probe(host, port, hello)
        
        # For TLS 1.2, the primary signal of failure is a TLS Alert.
        parsed = parse_server_hello(response) if response else {"alert": True}

        if not parsed or parsed.get("alert"):
            results[name] = { "accepted": False }
            print(f"    [TLS1.2 Cipher] {name:<40} -> Rejected")
        else:
            # If no alert, the handshake was accepted. Now extract the curve from the ServerKeyExchange.
            ske_data = tls12.parse_server_key_exchange(response)
            curve_hex = ske_data.get("curve_id")
            
            key_exchange_details = "Static-RSA" # Default for non-ECDHE ciphers
            if curve_hex:
                key_exchange_details = curve_names.get(curve_hex, curve_hex) # It's a curve
            results[name] = { 
                "accepted": True,
                "cipher_suite": parsed.get("cipher_suite"),
                "selected_group": key_exchange_details,
                "downgrade_marker": parsed.get("downgrade_marker")
            }
            print(f"    [TLS1.2 Cipher] {name:<40} -> Accepted (Key-Ex: {key_exchange_details}, Sig: {ske_data.get('signature_algorithm')})")

    await asyncio.gather(*[check_cipher(name, cid) for name, cid in TLS12_CIPHERS.items()])
    return results

async def enumerate_tls13_ciphers_async(host, port, anchor_group_id):
    print(f"[*] Enumerating TLS 1.3 Ciphers on {host}:{port} (Iterative Subtraction)...")
    results = {}
    
    # Reverse lookup dictionary to map hex IDs back to readable names
    cipher_names = {v: k for k, v in TLS13_CIPHERS.items()}
    
    # Start with the full list of TLS 1.3 ciphers from config.py
    available_cipher_ids = list(TLS13_CIPHERS.values())
    
    while available_cipher_ids:
        # 1. Build ClientHello using the anchor group.
        # We offer ALL remaining ciphers to force the server to pick its highest preference.
        hello, _, _ = tls13.build_client_hello(
            hostname=host,
            supported_groups=[anchor_group_id], 
            keyshare_groups=[anchor_group_id], # Provide the exact key share for the anchor
            cipher_ids=available_cipher_ids
        )
        
        response = await async_send_probe(host, port, hello)
        parsed = parse_server_hello(response) if response else None

        # 2. Check if the server successfully selected a cipher
        if parsed and not parsed.get("alert") and parsed.get("cipher_suite"):
            negotiated_cipher_hex = parsed.get("cipher_suite")
            negotiated_cipher_id = int(negotiated_cipher_hex, 16)

            # Ensure the server picked a cipher we actually offered
            if negotiated_cipher_id in available_cipher_ids:
                cipher_name = cipher_names.get(negotiated_cipher_id, negotiated_cipher_hex)
                results[cipher_name] = parsed
                print(f"    [TLS1.3 Cipher] {cipher_name:<30} [GROUP: {hex(anchor_group_id)}] -> Accepted")
                
                # 3. Iterative Subtraction: Remove the supported cipher to find the next preference
                available_cipher_ids.remove(negotiated_cipher_id)
            else:
                # Server returned an unexpected cipher or forced a fallback
                break
        else:
            # Server rejected the handshake (Alert 40), meaning no remaining ciphers are supported
            break

    # 4. Mark any remaining untested ciphers as rejected
    for cid in available_cipher_ids:
        cipher_name = cipher_names.get(cid, hex(cid))
        results[cipher_name] = { "accepted": False }
        print(f"    [TLS1.3 Cipher] {cipher_name:<30} -> Rejected")

    return results

async def default_tls13_negotiation_async(host, port, group_ids=None, cipher_ids=None):
    print(f"[*] Checking Default TLS 1.3 Negotiation on {host}:{port}...")
    # Optimization: Use provided lists if available, otherwise fallback to all config values
    gids = group_ids if group_ids else list(GROUPS.values())
    cids = cipher_ids if cipher_ids else list(TLS13_CIPHERS.values())
    
    keyshare = [0x001d] if 0x001d in gids else [gids[0]]
    hello, _, _ = tls13.build_client_hello(host, gids, keyshare, cids)
    response = await async_send_probe(host, port, hello)
    parsed = parse_server_hello(response) if response else None
    print(f"    [Default] Negotiated: {parsed.get('cipher_suite') if parsed else 'None'} / Group: {parsed.get('selected_group') if parsed else 'None'}")
    return parsed

# async def scan_asset(host):
#     print(f"\n[SCAN] Starting scan for asset: {host}")
#     asset_inventory = {}

#     for port in TARGET_PORTS:
#         print(f"\n[SCAN] Scanning port {port}...")
        
#         # Phase 1: Check Groups, TLS 1.2, and Certs first
#         groups_res, tls12_res, cert_res = await asyncio.gather(
#             enumerate_tls13_groups_async(host, port),
#             enumerate_tls12_ciphers_async(host, port),
#             extract_tls_certificate_async(host, port)
#         )

#         # Phase 2: Conditional TLS 1.3 Cipher Scan
#         # Only scan ciphers if at least one TLS 1.3 group was supported
#         valid_group_ids = [GROUPS[name] for name, res in groups_res.items() if is_supported(res)]
        
#         ciphers_res = {}
#         if valid_group_ids:
#             ciphers_res = await enumerate_tls13_ciphers_async(host, port)
#         else:
#             print(f"    [Optimization] Skipping TLS 1.3 Ciphers (No TLS 1.3 Groups supported)")

#         # Phase 3: Optimize Default Negotiation
#         valid_cipher_ids = [TLS13_CIPHERS[name] for name, res in ciphers_res.items() if is_supported(res)]

#         # If scan failed to find any (e.g. strict firewall), we pass empty lists which triggers fallback to 'all' in the function
#         default_res = await default_tls13_negotiation_async(host, port, valid_group_ids, valid_cipher_ids)

#         # Bug Fix: Ensure we also map endpoints that ONLY respond to TLS 1.2
#         active_tls12 = any(isinstance(r, dict) for r in tls12_res.values())
#         if default_res or cert_res or active_tls12:
#             asset_inventory[port] = {
#                 "tls13_capabilities": {
#                     "group_capabilities": groups_res,
#                     "cipher_capabilities": ciphers_res,
#                     "default_negotiation": default_res
#                 },
#                 "tls12_capabilities": tls12_res,
#                 "certificate_details": cert_res
#             }

#     return { host: asset_inventory }
async def scan_asset(host):
    print(f"\n[SCAN] Starting scan for asset: {host}")
    asset_inventory = {}

    for port in TARGET_PORTS:
        print(f"\n[SCAN] Scanning port {port}...")
        
        # 1. Certificate Extraction (Independent Phase)
        cert_res = await extract_tls_certificate_async(host, port)

        # 2. TLS 1.3 Group Enumeration (Anchor: Top 3 Ciphers)
        # The first group accepted here is the SERVER DEFAULT GROUP
        groups_res = await enumerate_tls13_groups_async(host, port)
        
        # Extract the default group (first one that didn't alert/reject)
        default_group = None
        for name, res in groups_res.items():
            if isinstance(res, dict) and not res.get("alert"):
                default_group = name
                break

        # 3. TLS 1.3 Cipher Enumeration (Anchor: The server's default group)
        ciphers_res = {}
        default_cipher = None
        
        if default_group:
            # We found a valid TLS 1.3 group, so TLS 1.3 is supported.
            # Look up the hex ID of the default group to use as our anchor.
            anchor_group_id = GROUPS[default_group]
            
            ciphers_res = await enumerate_tls13_ciphers_async(host, port, anchor_group_id)
            
            # The first cipher accepted here is the SERVER DEFAULT CIPHER
            for name, res in ciphers_res.items():
                if isinstance(res, dict) and not res.get("alert"):
                    default_cipher = name
                    break
        else:
            print(f"    [Optimization] Skipping TLS 1.3 Ciphers (No TLS 1.3 Groups supported)")

        # 4. TLS 1.2 Enumeration (Independent Phase)
        tls12_res = await enumerate_tls12_ciphers_async(host, port)

        # 5. Build the CBOM Inventory Block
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
# =========================
# DEBUG & VERIFICATION
# =========================

async def test_handshake_rejection(host):
    port = 443
    print(f"\n[TEST] Verifying Handshake Rejection Logic on {host}:{port}...")
    
    # Send a ClientHello with an INVALID Cipher Suite (0xFFFF)
    # This forces the server to return a TLS Alert (0x15)
    hello, _, _ = tls13.build_client_hello(
        hostname=host, 
        supported_groups=[0x001d], 
        keyshare_groups=[0x001d], 
        cipher_ids=[0xFFFF]
    )
    response = await async_send_probe(host, port, hello)
    
    print(f"[TEST] Raw Response Hex: {response.hex() if response else 'None'}")
    parsed = parse_server_hello(response)
    print(f"[TEST] Parsed Output:    {parsed}\n")

# =========================
# EVALUATION & RUN
# =========================

# =========================
# CYCLONEDX CBOM GENERATION
# =========================

# =========================
# CYCLONEDX CBOM GENERATION
# =========================

def format_identifiers(hex_val):
    """Converts an integer ID like 0x1302 into standard CycloneDX ['0x13', '0x02']"""
    if not isinstance(hex_val, int):
        hex_val = int(hex_val, 16)
    hex_str = f"{hex_val:04x}"
    return [f"0x{hex_str[0:2].upper()}", f"0x{hex_str[2:4].upper()}"]


def generate_cbom(host, asset_inventory):
    bom_serial = f"urn:uuid:{uuid.uuid4()}"
    timestamp = datetime.now(timezone.utc).isoformat()
    
    cbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "serialNumber": bom_serial,
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "component": {
                "type": "application",
                "name": "tls scanner results for " + host,
                "bom-ref": f"target-{host}",
                "version": "1.0"
            }
        },
        "components": [],
        "dependencies": [{"ref": f"target-{host}", "dependsOn": []}]
    }
    
    added_algorithms = set()

    for port, data in asset_inventory.items():
        protocol_ref_13 = f"crypto/protocol/tls@1.3-{port}"
        protocol_ref_12 = f"crypto/protocol/tls@1.2-{port}"
        cert_ref = f"crypto/certificate/{host}-{port}"
        
        tls13_data = data.get("tls13_capabilities", {})
        tls12_data = data.get("tls12_capabilities", {})
        cert_data = data.get("certificate_details") or {}
        
        ordered_tls13_groups = [n for n, r in tls13_data.get("group_capabilities", {}).items() if isinstance(r, dict) and r.get("accepted") is not False and not r.get("alert")]
        ordered_tls13_ciphers = [n for n, r in tls13_data.get("cipher_capabilities", {}).items() if isinstance(r, dict) and r.get("accepted") is not False and not r.get("alert")]
        ordered_tls12_ciphers = [n for n, r in tls12_data.items() if isinstance(r, dict) and r.get("accepted") is not False and not r.get("alert")]

        # ==========================================
        # 1. Map X.509 Certificate Component
        # ==========================================
        if cert_data:
            cbom["components"].append({
                "type": "cryptographic-asset",
                "name": cert_data.get("subject", host),
                "bom-ref": cert_ref,
                "cryptoProperties": {
                    "assetType": "certificate",
                    "certificateProperties": {
                        "subjectName": cert_data.get("subject", "Unknown"),
                        "issuerName": cert_data.get("issuer", "Unknown"),
                        "notValidBefore": cert_data.get("not_valid_before"),
                        "notValidAfter": cert_data.get("not_valid_after"),
                        "certificateFormat": cert_data.get("certificateFormat", "Unknown"),
                        "subjectPublicKeyRef": cert_data.get("public_key_algorithm", "Unknown"),
                        "signatureAlgorithmRef": cert_data.get("signature_algorithm", "Unknown")

                    }
                }
            })
            
            cert_key_type = cert_data.get("public_key_algorithm", "Unknown")

            if cert_key_type in CYCLONEDX_ASSET_MAP:
                asset_info = CYCLONEDX_ASSET_MAP.get(cert_key_type, CYCLONEDX_ASSET_MAP["Unknown"])
                fam_info = CYCLONEDX_FAMILIES.get(asset_info["family"], CYCLONEDX_FAMILIES["Unknown"])
                cert_alg_ref = f"crypto/algorithm/{cert_key_type.lower()}"
                if cert_alg_ref not in added_algorithms:
                    cbom["components"].append({
                        "type": "cryptographic-asset",
                        "name": cert_key_type,
                        "bom-ref": cert_alg_ref,
                        "cryptoProperties": {
                            "assetType": "algorithm",
                            "algorithmProperties": {
                                "algorithmFamily": cert_key_type,
                                "primitive": asset_info.get("primitive", "Unknown"),
                                "executionEnvironment": "software-plain-ram",
                                "certificationLevel": ["none"],
                                "cryptoFunctions": fam_info["functions"],
                                "nistQuantumSecurityLevel": 0
                            }
                        }
                    })
                    added_algorithms.add(cert_alg_ref)

        # ==========================================
        # 2. Key Exchange Groups Mapping (TLS 1.3)
        # ==========================================
        
        for group in ordered_tls13_groups:
            asset_info = CYCLONEDX_ASSET_MAP.get(group, CYCLONEDX_ASSET_MAP["Unknown"])
            fam_info = CYCLONEDX_FAMILIES.get(asset_info["family"], CYCLONEDX_FAMILIES["Unknown"])
            
            alg_ref = f"crypto/algorithm/{group.lower()}"
            if alg_ref not in added_algorithms:
                cbom["components"].append({
                    "type": "cryptographic-asset",
                    "name": group,
                    "bom-ref": alg_ref,
                    "cryptoProperties": {
                        "assetType": "algorithm",
                        "algorithmProperties": {
                            "algorithmFamily": asset_info["family"],
                            "primitive": asset_info.get("primitive", "Unknown"),
                            "executionEnvironment": "software-plain-ram",
                            "certificationLevel": ["none"],
                            "cryptoFunctions": fam_info["functions"],
                            "nistQuantumSecurityLevel": asset_info["nist_level"]
                        }
                    }
                })
                added_algorithms.add(alg_ref)

        # ==========================================
        # 3. TLS Suite Deconstruction (TLS 1.3 & 1.2)
        # ==========================================
        
        # Helper function to deconstruct suites and build dependencies
        def process_cipher_suites(ciphers_list, cipher_id_dict):
            suites_array = []
            for c_name in ciphers_list:
                c_id = cipher_id_dict.get(c_name, 0x0000)
                sub_algorithms = TLS_SUITE_DECONSTRUCTION.get(c_id, [c_name])
                suite_alg_refs = []
                
                for sub_alg in sub_algorithms:
                    asset_info = CYCLONEDX_ASSET_MAP.get(sub_alg, CYCLONEDX_ASSET_MAP["Unknown"])
                    fam_info = CYCLONEDX_FAMILIES.get(asset_info["family"], CYCLONEDX_FAMILIES["Unknown"])
                    alg_ref = f"crypto/algorithm/{sub_alg.lower()}"
                    suite_alg_refs.append(alg_ref)
                    
                    if alg_ref not in added_algorithms:
                        cbom["components"].append({
                            "type": "cryptographic-asset",
                            "name": sub_alg,
                            "bom-ref": alg_ref,
                            "cryptoProperties": {
                                "assetType": "algorithm",
                                "algorithmProperties": {
                                    "algorithmFamily": asset_info["family"],
                                    "primitive": asset_info.get("primitive", "Unknown"),
                                    "executionEnvironment": "software-plain-ram",
                                    "certificationLevel": ["none"],
                                    "cryptoFunctions": fam_info["functions"],
                                    "nistQuantumSecurityLevel": asset_info["nist_level"]
                                }
                            }
                        })
                        added_algorithms.add(alg_ref)

                suites_array.append({
                    "name": c_name,
                    "identifiers": format_identifiers(c_id),
                    "algorithms": suite_alg_refs
                })
            return suites_array

        # Map TLS 1.3 Protocol
        if ordered_tls13_groups and ordered_tls13_ciphers:
            cipher_suites_array_13 = process_cipher_suites(ordered_tls13_ciphers, TLS13_CIPHERS)
            default_group_ref = f"crypto/algorithm/{ordered_tls13_groups[0].lower()}"
            default_cipher_ref = f"crypto/algorithm/{ordered_tls13_ciphers[0].lower()}"
            cbom["components"].append({
                "type": "cryptographic-asset",
                "name": "TLSv1.3",
                "bom-ref": protocol_ref_13,
                "cryptoProperties": {
                    "assetType": "protocol",
                    "protocolProperties": {
                        "type": "tls",
                        "version": "1.3",
                        "cipherSuites": cipher_suites_array_13,
                        "cryptoRefArray": [cert_ref] if cert_data else []
                    }
                },
                "properties": [
                    {
                        "name" : "defaultNegotiatedCipher",
                        "ref": default_cipher_ref
                    },
                    {
                        "name" : "defaultNegotiatedGroup",
                        "ref": default_group_ref
                    }
                ]
            })
            
            cbom["dependencies"][0]["dependsOn"].append(protocol_ref_13)
            group_refs = [f"crypto/algorithm/{g.lower()}" for g in ordered_tls13_groups]
            if group_refs:
                cbom["dependencies"].append({"ref": protocol_ref_13, "dependsOn": group_refs})

        # Map TLS 1.2 Protocol
        if ordered_tls12_ciphers:
            cipher_suites_array_12 = process_cipher_suites(ordered_tls12_ciphers, TLS12_CIPHERS)

            cbom["components"].append({
                "type": "cryptographic-asset",
                "name": "TLSv1.2",
                "bom-ref": protocol_ref_12,
                "cryptoProperties": {
                    "assetType": "protocol",
                    "protocolProperties": {
                        "type": "tls",
                        "version": "1.2",
                        "cipherSuites": cipher_suites_array_12,
                        "cryptoRefArray": [cert_ref] if cert_data else []
                    }
                }
            })
            
            cbom["dependencies"][0]["dependsOn"].append(protocol_ref_12)

    # Note: Retain your existing hackathon evaluation label logic here and map to cbom["metadata"]["component"]["properties"]
    
    return cbom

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
    # Ensure scan_asset is imported or defined above this
    target = "example.com"  # Replace with your target asset
    
    print(f"[*] Commencing TLS compliance scan on {target}...")
    
    result = asyncio.run(scan_asset(target))
    asset_data = result.get(target, {})
    # Generate and print the final CycloneDX 1.6 CBOM
    final_cbom = generate_cbom(target, asset_data)
    # Evaluate the CBOM
    evaluate_cbom(final_cbom)
    # Save directly to a file for hackathon submission
    with open(f"cbom_{target}.json", "w") as f:
        json.dump(final_cbom, f, indent=2)
    # print(f"\n[+] CBOM successfully generated: cbom_{target}.json")

    