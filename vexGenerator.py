import json
import uuid
from datetime import datetime, timezone

class VEXGenerator:
    def __init__(self, cbom_filepath):
        self.cbom_filepath = cbom_filepath
        with open(cbom_filepath, 'r') as f:
            self.cbom = json.load(f)

        self.pqc_oids = {
            "2.16.840.1.101.3.4.4.1",  # ML-KEM-512
            "2.16.840.1.101.3.4.4.2",  # ML-KEM-768
            "2.16.840.1.101.3.4.4.3",  # ML-KEM-1024
            "2.16.840.1.101.3.4.3.17", # ML-DSA-44
            "2.16.840.1.101.3.4.3.18", # ML-DSA-65
            "2.16.840.1.101.3.4.3.19", # ML-DSA-87
        }
        
        # PQC Algorithm Families/Names
        self.pqc_names = [
            "ML-KEM", "KYBER", "ML-DSA", "DILITHIUM", 
            "SLH-DSA", "SPHINCS", "XMSS", "FRODO"
        ]
        self.vex = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.7",
            "serialNumber": f"urn:uuid:{uuid.uuid4()}",
            "version": 1,
            "metadata": {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "tools": [{"name": "tlsScanner-VEX-Module", "version": "1.0"}],
                "component": {
                    "type": "application",
                    "name": f"VEX Document for {self.cbom['metadata']['component']['name']}"
                }
            },
            "vulnerabilities": []
        }

        self._build_dependency_map()

    def _build_dependency_map(self):
        self.parent_map = {}
        for dep in self.cbom.get("dependencies", []):
            parent_ref = dep.get("ref")
            for child_ref in dep.get("dependsOn", []):
                if child_ref not in self.parent_map:
                    self.parent_map[child_ref] = []
                self.parent_map[child_ref].append(parent_ref)
    
    def _is_safely_shielded(self, bom_ref):
        """
        Determines if a classical algorithm is ONLY used inside a post-quantum hybrid.
        """
        parents = self.parent_map.get(bom_ref, [])
        if not parents:
            return False # Orphaned components are assumed exposed
            
        for parent_ref in parents:
            # If the TLS protocol or a certificate directly calls this algorithm, it's exposed.
            if "protocol" in parent_ref or "public-key" in parent_ref or "certificate" in parent_ref:
                return False
                
            # If the parent is another algorithm, we check if that parent is a combiner
            parent_comp = next((c for c in self.cbom.get("components", []) if c.get("bom-ref") == parent_ref), {})
            props = parent_comp.get("cryptoProperties", {}).get("algorithmProperties", {})
            
            # If the parent is NOT a combiner, the shield is invalid
            if props.get("primitive") != "combiner":
                return False
                
        # If the loop completes, ALL parents are hybrid combiners. It is safely shielded.
        return True
    
    def _evaluate_component(self, component):
        props = component.get("cryptoProperties", {}).get("algorithmProperties", {})
        classical_level = props.get("classicalSecurityLevel")
        nist_q_level = props.get("nistQuantumSecurityLevel", 0)
        primitive = props.get("primitive")
        mode = props.get("mode", "")
        name = component.get("name", "").upper()
        bom_ref = component.get("bom-ref")
        oid = component.get("cryptoProperties", {}).get("oid", "")

        # 1. IMMEDIATE THREAT: Mathematically Broken (Must be first)
        if any(weak in name for weak in ["SHA-1", "MD5", "3DES", "RC4"]):
            return {
                "id": f"WEAK-CRYPTO-{name}",
                "description": f"The algorithm {name} is cryptographically broken or severely deprecated.",
                "analysis": {
                    "state": "affected",
                    "justification": "requires_environment_unsupported",
                    "detail": f"{name} provides insufficient security margin against modern cryptanalysis."
                },
                "affects": [{"ref": bom_ref}]
            }
            
        # 2. SEVERE THREAT: Insufficient bits < 112
        if classical_level is not None and classical_level > 0 and classical_level < 112:
            return {
                "id": f"INSUFFICIENT-STRENGTH-{name}",
                "description": f"The algorithm {name} has a classical security level of {classical_level} bits, below the 112-bit minimum.",
                "analysis": {
                    "state": "affected",
                    "justification": "requires_environment_unsupported",
                    "detail": "Key sizes or mathematical properties offer insufficient protection against brute-force attacks."
                },
                "affects": [{"ref": bom_ref}]
            }

        # 3. ARCHITECTURAL THREAT: CBC Mode
        if mode == "cbc":
             return {
                "id": f"VULN-MODE-{name}",
                "description": f"The algorithm {name} utilizes CBC mode, which is vulnerable to padding oracle attacks in TLS.",
                "analysis": {
                    "state": "affected",
                    "justification": "requires_environment_unsupported",
                    "detail": "CBC mode is deprecated in modern TLS architectures. AEAD like GCM should be used."
                },
                "affects": [{"ref": bom_ref}]
            }

        # 4. QUANTUM THREAT: Shor's Algorithm
        if self._is_safely_shielded(bom_ref):
            return None

        is_quantum_safe = (oid in self.pqc_oids) or any(pq in name for pq in self.pqc_names)
        if not is_quantum_safe:
            # Threat Model 1: Store Now, Decrypt Later (Immediate Threat for Key Exchange)
            if primitive in ["key-agree"]:
                return {
                    "id": f"VULN-SNDL-{name}",
                    "description": f"The Key Exchange algorithm {name} is vulnerable to Store Now, Decrypt Later (SNDL) attacks.",
                    "analysis": {
                        "state": "affected",
                        "justification": "requires_environment_unsupported",
                        "detail": "Traffic recorded today can be decrypted by a future quantum computer running Shor's algorithm. Disable standalone classical curves to prevent downgrade attacks."
                    },
                    "affects": [{"ref": bom_ref}]
                }
            # Threat Model 2: Future Forgery (Long-term Threat for Signatures)
            elif primitive in ["signature", "public-key"]:
                return {
                    "id": f"VULN-FORGERY-{name}",
                    "description": f"The Signature algorithm {name} is vulnerable to future quantum forgery.",
                    "analysis": {
                        "state": "affected",
                        "justification": "requires_environment_unsupported",
                        "detail": "While not vulnerable to SNDL, a future quantum computer could forge signatures and impersonate this server. Migrate to PQC signatures (e.g., ML-DSA)."
                    },
                    "affects": [{"ref": bom_ref}]
                }
        # if primitive in ["signature", "key-agree", "public-key"]:

        #     is_quantum_safe = (oid in self.pqc_oids) or any(pq in name for pq in self.pqc_names)
        #     if not is_quantum_safe:
        #         return {
        #             "id": f"VULN-SHOR-{name}",
        #             "description": f"The asymmetric algorithm {name} is vulnerable to quantum cryptanalysis via Shor's Algorithm.",
        #             "analysis": {
        #                 "state": "affected",
        #                 "justification": "requires_environment_unsupported",
        #                 "detail": "Algorithm relies on integer factorization or discrete logarithms, which are broken by quantum computers."
        #             },
        #             "affects": [{"ref": bom_ref}]
        #         }

        # # 5. QUANTUM THREAT: Grover's Algorithm
        # elif primitive in ["block-cipher", "stream-cipher", "ae", "hash"]:
        #     if nist_q_level == 0:
        #         return {
        #             "id": f"VULN-GROVER-{name}",
        #             "description": f"The symmetric algorithm {name} provides insufficient protection against Grover's Algorithm.",
        #             "analysis": {
        #                 "state": "affected",
        #                 "justification": "requires_environment_unsupported",
        #                 "detail": "Grover's algorithm reduces symmetric security margins. Key sizes must be doubled."
        #             },
        #             "affects": [{"ref": bom_ref}]
        #         }

        return None
    
    def generate_vex(self, output_filepath):
        components = self.cbom.get("components", [])
        added_vulns = set()

        for comp in components:
            crypto_props = comp.get("cryptoProperties", {})
            
            # 1. Evaluate standard algorithms
            if comp.get("type") == "cryptographic-asset" and "algorithmProperties" in crypto_props:
                vuln = self._evaluate_component(comp)
                if vuln and vuln["id"] not in added_vulns:
                    self.vex["vulnerabilities"].append(vuln)
                    added_vulns.add(vuln["id"])
                    
            # 2. Evaluate protocols for Cipher Suite flaws (PFS)
            elif comp.get("type") == "cryptographic-asset" and "protocolProperties" in crypto_props:
                protocol_ref = comp.get("bom-ref")
                cipher_suites = crypto_props["protocolProperties"].get("cipherSuites", [])
                
                for suite in cipher_suites:
                    suite_name = suite.get("name", "").upper()
                    if suite_name.startswith("TLS_RSA_WITH_"):
                        vuln_id = f"VULN-NO-PFS-{suite_name}"
                        if vuln_id not in added_vulns:
                            self.vex["vulnerabilities"].append({
                                "id": vuln_id,
                                "description": f"The cipher suite {suite_name} uses standard RSA key exchange, which does not support Perfect Forward Secrecy (PFS).",
                                "analysis": {
                                    "state": "affected",
                                    "justification": "requires_environment_unsupported",
                                    "detail": "Without ephemeral key exchange (like ECDHE or DHE), past traffic can be decrypted if the server's private key is ever compromised."
                                },
                                # Link the vulnerability to the specific protocol component
                                "affects": [{"ref": protocol_ref}] 
                            })
                            added_vulns.add(vuln_id)

        with open(output_filepath, 'w') as f:
            json.dump(self.vex, f, indent=2)
