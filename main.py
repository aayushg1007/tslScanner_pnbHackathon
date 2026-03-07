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

from schemaParser import parser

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
# CYCLONEDX CBOM GENERATION
# =========================

def format_identifiers(hex_val):
    """Converts an integer ID like 0x1302 into standard CycloneDX ['0x13', '0x02']"""
    if not isinstance(hex_val, int):
        hex_val = int(hex_val, 16)
    hex_str = f"{hex_val:04x}"
    return [f"0x{hex_str[0:2].upper()}", f"0x{hex_str[2:4].upper()}"]

def get_functions_for_primitive(primitive):
    if not primitive: return []
    p = primitive.lower()
    if "signature" in p: return ["sign", "verify"]
    if "pke" in p: return ["encrypt", "decrypt", "keygen"]
    if "kem" in p: return ["keygen", "encapsulate", "decapsulate"]
    if "key-agree" in p: return ["keygen", "keyderive"]
    if "ae" in p: return ["keygen", "encrypt", "decrypt"]
    if "block-cipher" in p: return ["encrypt", "decrypt", "keygen"]
    if "stream-cipher" in p: return ["encrypt", "decrypt", "keygen"]
    if "hash" in p: return ["digest"]
    if "mac" in p: return ["tag", "verify"]
    if "kdf" in p: return ["keyderive"]
    if "xof" in p: return ["digest"]
    if "combiner" in p: return ["keyderive", "keygen"]
    return []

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
            "tools": [{"name": "tlsScanner", "version": "1.0"}],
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

    # --- Helper: Dynamically builds strictly compliant Algorithm Components ---
    def add_algorithm_component(alg_name):
        alg_ref = f"crypto/algorithm/{alg_name.lower()}"

        isCombiner = alg_name in HYBRID_DECONSTRUCTION
        crypto_data = parser.analyze(alg_name, isCombiner=isCombiner)
        if(crypto_data["family"]=="ECDH"):
            alg_ref = f"crypto/algorithm/ecdh-curve{alg_name.lower().replace('-', '')}"
        
        if alg_ref not in added_algorithms and not isCombiner:
            # Dynamically assign mandatory cryptoFunctions based on the parsed primitive
            funcs = get_functions_for_primitive(crypto_data["primitive"])
            alg_component = {
                "type": "cryptographic-asset",
                "name": alg_name,
                "bom-ref": alg_ref,
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": crypto_data["primitive"],
                        "executionEnvironment": "software-plain-ram",
                        "certificationLevel": ["none"],
                        "cryptoFunctions": funcs,
                        "nistQuantumSecurityLevel": crypto_data["nist_level"],
                        **({"classicalSecurityLevel": crypto_data["classical_level"]} if crypto_data["classical_level"] else {}),
                    }
                }
            }
            if crypto_data.get("family"):
                alg_component["cryptoProperties"]["algorithmProperties"]["algorithmFamily"] = crypto_data["family"]
            if crypto_data.get("mode"):
                alg_component["cryptoProperties"]["algorithmProperties"]["mode"] = crypto_data["mode"]
            if crypto_data.get("oid"):
                alg_component["cryptoProperties"]["oid"] = crypto_data["oid"]
            if crypto_data.get("ellipticCurve"):
                alg_component["cryptoProperties"]["algorithmProperties"]["ellipticCurve"] = crypto_data["ellipticCurve"]

            cbom["components"].append(alg_component)
            added_algorithms.add(alg_ref)
                
        return alg_ref

    for port, data in asset_inventory.items():
        protocol_ref_13 = f"crypto/protocol/tls@1.3-{port}"
        protocol_ref_12 = f"crypto/protocol/tls@1.2-{port}"
        cert_ref = f"crypto/certificate/{host}-{port}"
        pub_key_ref = f"crypto/public-key/{host}-{port}"
        
        tls13_data = data.get("tls13_capabilities", {})
        tls12_data = data.get("tls12_capabilities", {})
        cert_data = data.get("certificate_details") or {}
        
        ordered_tls13_groups = [n for n, r in tls13_data.get("group_capabilities", {}).items() if isinstance(r, dict) and r.get("accepted") is not False and not r.get("alert")]
        ordered_tls13_ciphers = [n for n, r in tls13_data.get("cipher_capabilities", {}).items() if isinstance(r, dict) and r.get("accepted") is not False and not r.get("alert")]
        ordered_tls12_ciphers = [n for n, r in tls12_data.items() if isinstance(r, dict) and r.get("accepted") is not False and not r.get("alert")]

        # ==========================================
        # 1. Map Keys & Certificates (CERT-IN Compliant)
        # ==========================================
        if cert_data:
            cert_key_alg = cert_data.get("public_key_algorithm", "Unknown")
            cert_sig_alg = cert_data.get("signature_algorithm", "Unknown")
            sig_alg_ref = add_algorithm_component(cert_sig_alg)
            pk_alg_ref = add_algorithm_component(cert_key_alg)

            # Standalone Public Key Component
            key_id = f"key-{uuid.uuid4().hex[:8]}"
            cbom["components"].append({
                "type": "cryptographic-asset",
                "name": f"{host} Public Key",
                "bom-ref": pub_key_ref,
                "cryptoProperties": {
                    "assetType": "related-crypto-material",
                    "relatedCryptoMaterialProperties": {
                        "type": "public-key",
                        "id": key_id,
                        "state": "active",
                        "size": cert_data.get("public_key_size", 2048),
                        "algorithmRef": pk_alg_ref,
                        "creationDate": cert_data.get("not_valid_before"),
                        "activationDate": cert_data.get("not_valid_before")
                    }
                }
            })

            # The Certificate Component
            cbom["components"].append({
                "type": "cryptographic-asset",
                "name": cert_data.get("subjectName", host),
                "bom-ref": cert_ref,
                "cryptoProperties": {
                    "assetType": "certificate",
                    "certificateProperties": {
                        "serialNumber": cert_data.get("serial_number"),
                        "subjectName": cert_data.get("subjectName", "Unknown"),
                        "issuerName": cert_data.get("issuerName", "Unknown"),
                        "notValidBefore": cert_data.get("not_valid_before"),
                        "notValidAfter": cert_data.get("not_valid_after"),
                        "certificateFormat": cert_data.get("certificateFormat", "X.509"),
                        "certificateExtension": cert_data.get("certificateExtension", "der"),
                        "certificateFileExtension": cert_data.get("certificateFileExtension", "crt"),
                        "subjectPublicKeyRef": pub_key_ref,
                        "signatureAlgorithmRef": sig_alg_ref
                    }
                }
            })
            
            # Explicitly link the public key to its governing algorithm
            cbom["dependencies"].append({"ref": pub_key_ref, "dependsOn": [pk_alg_ref]})

        # ==========================================
        # 2. Key Exchange Groups Mapping (TLS 1.3)
        # ==========================================
        protocol_13_dependencies = []
        for group in ordered_tls13_groups:
            # Deconstruct hybrids into valid schema patterns (e.g., X25519MLKEM768 -> X25519 & ML-KEM-768)
            parent_alg_ref = add_algorithm_component(group)
            protocol_13_dependencies.append(parent_alg_ref)

            sub_groups = HYBRID_DECONSTRUCTION.get(group, [group])

            # 2. If it is a hybrid, deconstruct it and link the children to the parent
            if len(sub_groups)>1:
                child_refs = []
                for sub_group in sub_groups:
                    child_ref = add_algorithm_component(sub_group)
                    child_refs.append(child_ref)
                
                if parent_alg_ref not in add_algorithm_component(sub_group):
                    pqc_child_name = sub_groups[-1]
                    pqc_data = parser.analyze(pqc_child_name)
                    cbom["components"].append({
                        "type": "cryptographic-asset",
                        "name": group,
                        "bom-ref": parent_alg_ref,
                        "cryptoProperties": {
                            "assetType": "algorithm",
                            "algorithmProperties": {
                                "primitive": "kem",
                                "executionEnvironment": "software-plain-ram",
                                "certificationLevel": ["none"],
                                "cryptoFunctions": ["keygen", "encapsulate", "decapsulate"],
                                "nistQuantumSecurityLevel": pqc_data.get("nist_level", 0),
                                "classicalSecurityLevel": 128,
                                "algorithmFamily": "ML-KEM"
                            }
                        }
                    })
                    added_algorithms.add(parent_alg_ref)

                cbom["dependencies"].append({
                    "ref": parent_alg_ref, 
                    "dependsOn": child_refs
                })

        # ==========================================
        # 3. TLS Suite Deconstruction (TLS 1.3 & 1.2)
        # ==========================================
        def process_cipher_suites(ciphers_list, cipher_id_dict):
            suites_array = []
            for c_name in ciphers_list:
                c_id = cipher_id_dict.get(c_name, 0x0000)
                sub_algorithms = TLS_SUITE_DECONSTRUCTION.get(c_id, [c_name])
                suite_alg_refs = []
                
                for sub_alg in sub_algorithms:
                    suite_alg_refs.append(add_algorithm_component(sub_alg))

                suites_array.append({
                    "name": c_name,
                    "identifiers": format_identifiers(c_id),
                    "algorithms": suite_alg_refs
                })
            return suites_array

        # Map TLS 1.3 Protocol
        if ordered_tls13_groups and ordered_tls13_ciphers:
            cipher_suites_array_13 = process_cipher_suites(ordered_tls13_ciphers, TLS13_CIPHERS)
            
            # Calculate the default negotiated references for explicit properties
            default_group_name = ordered_tls13_groups[0]
            default_group_ref = add_algorithm_component(default_group_name)

            default_cipher_name = ordered_tls13_ciphers[0]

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
                        "value": default_cipher_name
                    },
                    {
                        "name" : "defaultNegotiatedGroup",
                        "value": default_group_name
                    }
                ]
            })
            
            cbom["dependencies"][0]["dependsOn"].append(protocol_ref_13)
            if protocol_13_dependencies:
                # Deduplicate dependencies via set
                cbom["dependencies"].append({"ref": protocol_ref_13, "dependsOn": list(set(protocol_13_dependencies))})

        # Map TLS 1.2 Protocol
        if ordered_tls12_ciphers:
            tls12_dep_refs = set()
            cipher_suites_array_12 = process_cipher_suites(ordered_tls12_ciphers, TLS12_CIPHERS)
            for c_name in ordered_tls12_ciphers:
                c_id = TLS12_CIPHERS.get(c_name, 0x0000)
                for sub_alg in TLS_SUITE_DECONSTRUCTION.get(c_id, [c_name]):
                    tls12_dep_refs.add(add_algorithm_component(sub_alg))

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
            if tls12_dep_refs:
                cbom["dependencies"].append({"ref": protocol_ref_12, "dependsOn": list(tls12_dep_refs)})
            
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
    target = "google.com"  # Replace with your target asset
    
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

    