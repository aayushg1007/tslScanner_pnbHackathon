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
    async def check_group(name, gid):
        hello = tls13.build_client_hello(host, [gid], [0x1301])
        response = await async_send_probe(host, port, hello)
        parsed = parse_server_hello(response) if response else None

        if parsed:
            results[name] = parsed
            
    await asyncio.gather(*[check_group(name, gid) for name, gid in GROUPS.items()])
    return results

async def enumerate_tls12_ciphers_async(host, port):
    print(f"[*] Enumerating TLS 1.2 Ciphers on {host}:{port}...")
    results = {}
    curve_names = {hex(v): k for k, v in GROUPS.items()}

    async def check_cipher(name, cid):
        hello = tls12.build_client_hello(host, [cid])
        response = await async_send_probe(host, port, hello)
        parsed = parse_server_hello(response) if response else None

        if parsed:
            if parsed.get("cipher_suite") == hex(cid):
                curve_hex = tls12.extract_fallback_curve(response)
                parsed["fallback_curve_hex"] = curve_hex
                parsed["fallback_curve_name"] = curve_names.get(curve_hex, "Unknown/RSA")
                results[name] = parsed
            elif parsed.get("alert"):
                results[name] = "Rejected (Alert 0x15)"
            else:
                results[name] = None
        else:
            results[name] = "Timeout/Dropped"
        
        status = "Accepted" if isinstance(results[name], dict) else "Rejected"
        print(f"    [TLS1.2 Cipher] {name:<40} -> {status}")

    await asyncio.gather(*[check_cipher(name, cid) for name, cid in TLS12_CIPHERS.items()])
    return results

async def enumerate_tls13_ciphers_async(host, port):
    print(f"[*] Enumerating TLS 1.3 Ciphers on {host}:{port}...")
    results = {}
    async def check_cipher(name, cid):
        hello = tls13.build_client_hello(host, [0x001d], [cid])
        response = await async_send_probe(host, port, hello)
        parsed = parse_server_hello(response) if response else None
        results[name] = parsed
        status = "Accepted" if parsed and not parsed.get("alert") else "Rejected"
        print(f"    [TLS1.3 Cipher] {name:<30} -> {status}")
    await asyncio.gather(*[check_cipher(name, cid) for name, cid in TLS13_CIPHERS.items()])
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

async def scan_asset(host):
    print(f"\n[SCAN] Starting scan for asset: {host}")
    asset_inventory = {}

    # Helper to determine if a result indicates support
    def is_supported(res):
        return isinstance(res, dict) and not res.get("alert")

    for port in TARGET_PORTS:
        print(f"\n[SCAN] Scanning port {port}...")
        
        # Phase 1: Check Groups, TLS 1.2, and Certs first
        groups_res, tls12_res, cert_res = await asyncio.gather(
            enumerate_tls13_groups_async(host, port),
            enumerate_tls12_ciphers_async(host, port),
            extract_tls_certificate_async(host, port)
        )

        # Phase 2: Conditional TLS 1.3 Cipher Scan
        # Only scan ciphers if at least one TLS 1.3 group was supported
        valid_group_ids = [GROUPS[name] for name, res in groups_res.items() if is_supported(res)]
        
        ciphers_res = {}
        if valid_group_ids:
            ciphers_res = await enumerate_tls13_ciphers_async(host, port)
        else:
            print(f"    [Optimization] Skipping TLS 1.3 Ciphers (No TLS 1.3 Groups supported)")

        # Phase 3: Optimize Default Negotiation
        valid_cipher_ids = [TLS13_CIPHERS[name] for name, res in ciphers_res.items() if is_supported(res)]

        # If scan failed to find any (e.g. strict firewall), we pass empty lists which triggers fallback to 'all' in the function
        default_res = await default_tls13_negotiation_async(host, port, valid_group_ids, valid_cipher_ids)

        # Bug Fix: Ensure we also map endpoints that ONLY respond to TLS 1.2
        active_tls12 = any(isinstance(r, dict) for r in tls12_res.values())
        if default_res or cert_res or active_tls12:
            asset_inventory[port] = {
                "tls13_capabilities": {
                    "group_capabilities": groups_res,
                    "cipher_capabilities": ciphers_res,
                    "default_negotiation": default_res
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
    hello = tls13.build_client_hello(host, [0x001d], [0xFFFF])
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
            "certificate": cert_data
        }

        group_caps = tls_data.get("group_capabilities", {})
        for group_name, result in group_caps.items():
            if isinstance(result, dict):
                if "Kyber" in group_name or "ML-KEM" in group_name:
                    endpoint_cbom["supported_pqc_groups"].append(group_name)
                else:
                    endpoint_cbom["supported_classical_groups"].append(group_name)

        # Bug Fix: hex(0x0304) is "0x304", not "0x0304"
        tls13_supported = negotiation.get("tls_version") == "0x304"
        
        # Bug Fix: Verify it's a dict so we don't accidentally count "Rejected" strings as vulnerable
        tls12_supported = any(isinstance(result, dict) for result in tls12_data.values())

        # Check for Static RSA (No Forward Secrecy).
        # Note: "DHE" not in name handles both DHE and ECDHE (since "DHE" is a substring of "ECDHE").
        static_rsa_exposed = any(
            isinstance(res, dict) and "RSA" in name and "DHE" not in name for name, res in tls12_data.items()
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
        
    # result = asyncio.run(scan_asset(target))
    # asset_data = result.get(target, {})
    print(json.dumps(asyncio.run(scan_asset(target)), indent=2))

    # final_report = generate_cbom_and_evaluate(target, asset_data)
    # print(json.dumps(final_report, indent=2))