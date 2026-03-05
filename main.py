# -*- coding: utf-8 -*-

import socket
import struct
import os
import json
import asyncio
import ssl

from config import *
from tools import *

import tls13
import tls12

from cryptography import x509
from cryptography.hazmat.backends import default_backend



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

    print(f"    [Cert] Subject: {cert.subject.rfc4514_string()}")
    return {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "not_valid_before": cert.not_valid_before_utc.isoformat(),
        "not_valid_after": cert.not_valid_after_utc.isoformat(),
        "public_key_algorithm": public_key.__class__.__name__,
        "key_size": public_key.key_size if hasattr(public_key, 'key_size') else "N/A"
    }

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
        hello = tls13.build_client_hello(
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

            hello_retry = tls13.build_client_hello(host,
                supported_groups=available_groups, 
                keyshare_groups=[requested_group_id], 
                cipher_ids=[0x1301, 0x1302, 0x1303]
            )
            response = await async_send_probe(host, port, hello_retry)
            parsed = parse_server_hello(response) if response else None

        if parsed and not parsed.get("alert") and parsed.get("selected_group"):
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
        hello = tls13.build_client_hello(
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
    
    hello = tls13.build_client_hello(host, gids, cids)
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
    hello = tls13.build_client_hello(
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

def generate_cbom_and_evaluate(host, asset_inventory):
    cbom_report = {"target_asset": host, "endpoints": []}

    for port, data in asset_inventory.items():
        tls_data = data.get("tls13_capabilities", {})
        tls12_data = data.get("tls12_capabilities", {})
        cert_data = data.get("certificate_details") or {}
        negotiation = tls_data.get("default_negotiation") or {}

        endpoint_cbom = {
            "port": port,
            "tls_version": negotiation.get("tls_version", "Unknown"),
            "cipher_suite": negotiation.get("cipher_suite", "Unknown"),
            "default_key_exchange": negotiation.get("selected_group", "Unknown"),
            "supported_pqc_groups": [],
            "supported_classical_groups": [],
            "tls12_key_exchange_params": {},
            "certificate": cert_data
        }

        group_caps = tls_data.get("group_capabilities", {})
        for group_name, result in group_caps.items():
            if isinstance(result, dict):
                if "Kyber" in group_name or "ML-KEM" in group_name:
                    endpoint_cbom["supported_pqc_groups"].append(group_name)
                else:
                    endpoint_cbom["supported_classical_groups"].append(group_name)

        for cipher_name, result in tls12_data.items():
            if result.get("status") == "Accepted":
                params = result.get("key_exchange_params")
                if params and params.get("type") != "Static-RSA":
                    endpoint_cbom["tls12_key_exchange_params"][cipher_name] = params

        # Bug Fix: hex(0x0304) is "0x304", not "0x0304"
        tls13_supported = negotiation.get("tls_version") == "0x304"
        
        # Bug Fix: Verify it's a dict so we don't accidentally count "Rejected" strings as vulnerable
        tls12_supported = any(res.get("status") == "Accepted" for res in tls12_data.values())

        # Check for Static RSA (No Forward Secrecy).
        # This check correctly identifies ciphers like 'TLS_RSA_WITH_...' while excluding
        # 'TLS_DHE_RSA_...' and 'TLS_ECDHE_RSA_...' because "DHE" is a substring of "ECDHE".
        static_rsa_exposed = any(
            res.get("status") == "Accepted" and "RSA" in name and "DHE" not in name for name, res in tls12_data.items()
        )

        endpoint_cbom["tls12_supported"] = tls12_supported
        endpoint_cbom["static_rsa_exposed"] = static_rsa_exposed
        endpoint_cbom["downgrade_vulnerable"] = tls13_supported and tls12_supported and static_rsa_exposed

        # Labeling Logic (Aligned with Hackathon rules)
        is_pqc_ready = len(endpoint_cbom["supported_pqc_groups"]) > 0
        default_group_hex = negotiation.get("selected_group")
        negotiated_pqc = default_group_hex in ["0x6399", "0x639a"]

        evaluation = {}

        if negotiated_pqc and not tls12_supported:
            evaluation["status_label"] = "Fully Quantum Safe"
            evaluation["actionable_recommendation"] = "Hybrid PQC enforced and classical downgrade vectors successfully disabled."
        elif negotiated_pqc and tls12_supported:
            evaluation["status_label"] = "Vulnerable to HNDL (Downgrade Risk)"
            evaluation["actionable_recommendation"] = "CRITICAL: PQC is active, but TLS 1.2 is enabled. An attacker can force a classical connection. Disable TLS 1.2."
        elif is_pqc_ready:
            evaluation["status_label"] = "Post Quantum Cryptography (PQC) Ready"
            evaluation["actionable_recommendation"] = "PQC is supported but not configured as the default priority. Update server preferences."
        elif not tls13_supported and tls12_supported:
            evaluation["status_label"] = "Highly Vulnerable to HNDL"
            evaluation["actionable_recommendation"] = "CRITICAL: Server is running legacy TLS 1.2 exclusively. Upgrade infrastructure immediately."
        else:
            evaluation["status_label"] = "Vulnerable to HNDL"
            evaluation["actionable_recommendation"] = "No Post-Quantum extensions detected. Upgrade cryptographic libraries to support ML-KEM."

        cbom_report["endpoints"].append({
            "inventory_discovery": endpoint_cbom,
            "quantum_evaluation": evaluation
        })

    return cbom_report

if __name__ == "__main__":
    
    target = "pq.cloudflareresearch.com"
    
    # Run the full scan and get the raw inventory
    result = asyncio.run(scan_asset(target))
    asset_data = result.get(target, {})
    print(json.dumps(asset_data, indent=2))
    # Generate the final evaluated report from the inventory
    # final_report = generate_cbom_and_evaluate(target, asset_data)
    # print(json.dumps(final_report, indent=2))