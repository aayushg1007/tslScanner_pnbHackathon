import uuid
from datetime import datetime, timezone
from schemaParser import parser
from config import HYBRID_DECONSTRUCTION, TLS_SUITE_DECONSTRUCTION, TLS13_CIPHERS, TLS12_CIPHERS
from schemaParser import parser

class CBOMGenerator:
    def __init__(self, host, asset_inventory):
        self.host = host
        self.asset_inventory = asset_inventory
        self.added_algorithms = set()
        self.cbom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.7",
            "serialNumber": f"urn:uuid:{uuid.uuid4()}",
            "version": 1,
            "metadata": {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "tools": [{"name": "tlsScanner", "version": "1.0"}],
                "component": {
                    "type": "application",
                    "name": f"tls scanner results for {host}",
                    "bom-ref": f"target-{host}",
                    "version": "1.0"
                }
            },
            "components": [],
            "dependencies": [{"ref": f"target-{host}", "dependsOn": []}]
        }

    def _get_functions_for_primitive(self, primitive):
        if not primitive: return []
        p = primitive.lower()
        mapping = {
            "signature": ["sign", "verify"], 
            "pke": ["encrypt", "decrypt", "keygen"],
            "kem": ["keygen", "encapsulate", "decapsulate"], 
            "key-agree": ["keygen", "keyderive"],
            "ae": ["keygen", "encrypt", "decrypt"], 
            "block-cipher": ["encrypt", "decrypt", "keygen"],
            "stream-cipher": ["encrypt", "decrypt", "keygen"], 
            "hash": ["digest"],
            "mac": ["tag", "verify"], 
            "kdf": ["keyderive"], 
            "xof": ["digest"],
            "combiner": ["keyderive", "keygen"]
        }
        return next((funcs for key, funcs in mapping.items() if key in p), [])

    def add_algorithm_component(self, alg_name):
        alg_ref = f"crypto/algorithm/{alg_name.lower()}"
        isCombiner = alg_name in HYBRID_DECONSTRUCTION
        crypto_data = parser.analyze(alg_name, isCombiner=isCombiner)
        
        if alg_ref not in self.added_algorithms:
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
                        "cryptoFunctions": self._get_functions_for_primitive(crypto_data["primitive"]),
                        "nistQuantumSecurityLevel": crypto_data["nist_level"],
                    }
                }
            }
            if crypto_data.get("classical_level") is not None:
                alg_component["cryptoProperties"]["algorithmProperties"]["classicalSecurityLevel"] = crypto_data["classical_level"]
                if crypto_data["classical_level"] == 0:
                    alg_component["properties"] = [{"name": "Note", "value": "Requires parameterization"}]
            if crypto_data.get("family"):
                alg_component["cryptoProperties"]["algorithmProperties"]["algorithmFamily"] = crypto_data["family"]
            if crypto_data.get("mode"):
                alg_component["cryptoProperties"]["algorithmProperties"]["mode"] = crypto_data["mode"]
            if crypto_data.get("oid"):
                alg_component["cryptoProperties"]["oid"] = crypto_data["oid"]
            if crypto_data.get("ellipticCurve"):
                alg_component["cryptoProperties"]["algorithmProperties"]["ellipticCurve"] = crypto_data["ellipticCurve"]

            self.cbom["components"].append(alg_component)
            self.added_algorithms.add(alg_ref)
                
        return alg_ref

    def _build_certificate(self, port, cert_data):
        cert_ref = f"crypto/certificate/{self.host}-{port}"
        pub_key_ref = f"crypto/public-key/{self.host}-{port}"
        
        sig_alg_ref = self.add_algorithm_component(cert_data.get("signature_algorithm", "Unknown"))
        pk_alg_ref = self.add_algorithm_component(cert_data.get("public_key_algorithm", "Unknown"))

        self.cbom["components"].extend([{
            "type": "cryptographic-asset", "name": f"{self.host} Public Key", "bom-ref": pub_key_ref,
            "cryptoProperties": {
                "assetType": "key",
                "relatedCryptoMaterialProperties": {
                    "type": "public-key", 
                    "id": f"key-{uuid.uuid4().hex[:8]}", 
                    "state": "active",
                    "size": cert_data.get("public_key_size", 2048), 
                    "algorithmRef": pk_alg_ref,
                    "creationDate": cert_data.get("not_valid_before"), "activationDate": cert_data.get("not_valid_before")
                }
            }
        }, {
            "type": "cryptographic-asset", "name": cert_data.get("subjectName", self.host), "bom-ref": cert_ref,
            "cryptoProperties": {
                "assetType": "certificate",
                "certificateProperties": {
                    "serialNumber": cert_data.get("serial_number"), 
                    "subjectName": cert_data.get("subjectName", "Unknown"),
                    "issuerName": cert_data.get("issuerName", "Unknown"), "notValidBefore": cert_data.get("not_valid_before"),
                    "notValidAfter": cert_data.get("not_valid_after"), "certificateFormat": cert_data.get("certificateFormat", "X.509"),
                    "certificateExtension": cert_data.get("certificateExtension", "crt"), 
                    "certificateFileExtension": cert_data.get("certificateFileExtension", "crt"),
                    "subjectPublicKeyRef": pub_key_ref, 
                    "signatureAlgorithmRef": sig_alg_ref,
                    "signatureAlgorithmOid": cert_data.get("signature_algorithm_oid")
                }
            }
        }])
        self.cbom["dependencies"].append({"ref": pub_key_ref, "dependsOn": [pk_alg_ref]})
        return cert_ref

    def _process_cipher_suites(self, ciphers_list, cipher_id_dict):
        suites_array = []
        for c_name in ciphers_list:
            c_id = cipher_id_dict.get(c_name, 0x0000)
            suite_alg_refs = [self.add_algorithm_component(sub_alg) for sub_alg in TLS_SUITE_DECONSTRUCTION.get(c_id, [c_name])]
            suites_array.append({
                "name": c_name, "identifiers": format_identifiers(c_id), "algorithms": suite_alg_refs
            })
        return suites_array

    def generate(self):
        for port, data in self.asset_inventory.items():
            protocol_ref_13, protocol_ref_12 = f"crypto/protocol/tls@1.3-{port}", f"crypto/protocol/tls@1.2-{port}"
            
            tls13_data, tls12_data = data.get("tls13_capabilities", {}), data.get("tls12_capabilities", {})
            ordered_tls13_groups = [n for n, r in tls13_data.get("group_capabilities", {}).items() if isinstance(r, dict) and r.get("accepted")]
            ordered_tls13_ciphers = [n for n, r in tls13_data.get("cipher_capabilities", {}).items() if isinstance(r, dict) and r.get("accepted")]
            ordered_tls12_ciphers = [n for n, r in tls12_data.items() if isinstance(r, dict) and r.get("accepted") and not r.get("alert")]
            cert_ref = self._build_certificate(port, data.get("certificate_details")) if data.get("certificate_details") else None

            # Process TLS 1.3 Groups & Combiners
            protocol_13_dependencies = []
            for group in ordered_tls13_groups:
                parent_alg_ref = self.add_algorithm_component(group)
                protocol_13_dependencies.append(parent_alg_ref)

                sub_groups = HYBRID_DECONSTRUCTION.get(group, [group])
                if len(sub_groups) > 1:
                    child_refs = [self.add_algorithm_component(sub) for sub in sub_groups]
                    self.cbom["dependencies"].append({"ref": parent_alg_ref, "dependsOn": child_refs})

            # Process TLS 1.3
            if ordered_tls13_groups and ordered_tls13_ciphers:
                self.cbom["components"].append({
                    "type": "cryptographic-asset", "name": "TLSv1.3", "bom-ref": protocol_ref_13,
                    "cryptoProperties": {
                        "assetType": "protocol",
                        "protocolProperties": {
                            "type": "tls", "version": "1.3", "cipherSuites": self._process_cipher_suites(ordered_tls13_ciphers, TLS13_CIPHERS),
                            "cryptoRefArray": [cert_ref] if cert_ref else []
                        }
                    },
                    "properties": [
                        {"name": "defaultNegotiatedCipher", 
                         "value": ordered_tls13_ciphers[0]},
                        {"name": "defaultNegotiatedGroup", 
                         "value": self.add_algorithm_component(ordered_tls13_groups[0])}
                    ]
                })
                self.cbom["dependencies"][0]["dependsOn"].append(protocol_ref_13)
                if protocol_13_dependencies:
                    self.cbom["dependencies"].append({"ref": protocol_ref_13, "dependsOn": list(set(protocol_13_dependencies))})

            # Process TLS 1.2
            if ordered_tls12_ciphers:
                tls12_dep_refs = {self.add_algorithm_component(sub_alg) for c_name in ordered_tls12_ciphers 
                                  for sub_alg in TLS_SUITE_DECONSTRUCTION.get(TLS12_CIPHERS.get(c_name, 0x0000), [c_name])}
                self.cbom["components"].append({
                    "type": "cryptographic-asset", "name": "TLSv1.2", "bom-ref": protocol_ref_12,
                    "cryptoProperties": {
                        "assetType": "protocol",
                        "protocolProperties": {
                            "type": "tls", "version": "1.2", "cipherSuites": self._process_cipher_suites(ordered_tls12_ciphers, TLS12_CIPHERS),
                            "cryptoRefArray": [cert_ref] if cert_ref else []
                        }
                    }
                })
                self.cbom["dependencies"][0]["dependsOn"].append(protocol_ref_12)
                if tls12_dep_refs:
                    self.cbom["dependencies"].append({"ref": protocol_ref_12, "dependsOn": list(tls12_dep_refs)})
                    
        return self.cbom

def format_identifiers(hex_val):
    if not isinstance(hex_val, int): hex_val = int(hex_val, 16)
    return [f"0x{f'{hex_val:04x}'[0:2].upper()}", f"0x{f'{hex_val:04x}'[2:4].upper()}"]
