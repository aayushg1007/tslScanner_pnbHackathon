import json
import re
import os

class CycloneDXSchemaParser:
    def __init__(self, schema_path='cryptography-defs.json'):
        self.schema_path = schema_path
        self.algorithms = []
        self.curves_registry = {}
        
        self.fallback_oids = {
            "SHA256RSAENCRYPTION":   "1.2.840.113549.1.1.11", 
            "SHA384RSAENCRYPTION":   "1.2.840.113549.1.1.12", 
            "SHA512RSAENCRYPTION":   "1.2.840.113549.1.1.13", 
            "SHA1RSAENCRYPTION":     "1.2.840.113549.1.1.5",  
            "AES128GCM": "2.16.840.1.101.3.4.1.6", "AES256GCM": "2.16.840.1.101.3.4.1.46",
            "AES128CCM": "2.16.840.1.101.3.4.1.7", "AES128CBC": "2.16.840.1.101.3.4.1.2",
            "CHACHA20POLY1305": "1.2.840.113549.1.9.16.3.18", 
            "SHA1": "1.3.14.3.2.26",
            "SHA256": "2.16.840.1.101.3.4.2.1", 
            "SHA384": "2.16.840.1.101.3.4.2.2",
            "MLKEM512": "2.16.840.1.101.3.4.4.1", 
            "MLKEM768": "2.16.840.1.101.3.4.4.2", 
            "MLKEM1024": "2.16.840.1.101.3.4.4.3",
            "ECDSASHA256": "1.2.840.10045.4.3.2", 
            "ECDSASHA384": "1.2.840.10045.4.3.3",
            "RSAPSS": "1.2.840.113549.1.1.10",
            "X25519":          "1.3.101.110",            
            "ECDSA":           "1.2.840.10045.4.3.2",    
            "RSAPKCS115":      "1.2.840.113549.1.1.1",   
            "3DES":            "1.2.840.113549.3.7",
            "ECDHE":           "1.3.132.1.12",
        }
        
        self._load_schema()

    def _load_schema(self):
        if not os.path.exists(self.schema_path):
            print(f"[!] Warning: {self.schema_path} not found.")
            return

        with open(self.schema_path, 'r') as f:
            data = json.load(f)

        target_curves = ["nist", "secg"]
        for ec_group in data.get("ellipticCurves", []):
            curve_category = ec_group.get("name")
            if curve_category not in target_curves: continue
            for curve in ec_group.get("curves", []):
                self._register_curve(curve, curve_category)

        for alg in data.get("algorithms", []):
            family = alg.get("family")
            for variant in alg.get("variant", []):
                if pattern_str := variant.get("pattern"):
                    regex_str = self._transpile_pattern(pattern_str)
                    self.algorithms.append({
                        "family": family,
                        "primitive": variant.get("primitive"),
                        "regex": re.compile(f"^{regex_str}$", re.IGNORECASE)
                    })

    def _register_curve(self, curve, category):
        oid = curve.get("oid")
        original_name = curve.get("name")
        curve_def = {
            "oid": oid, 
            "family": "ECDH", 
            "primitive": "key-agree",
            "original_name": original_name, 
            "path": f"{category}/{original_name}"
        }
        self.curves_registry[original_name.lower()] = curve_def
        for alias in curve.get("aliases", []):
            self.curves_registry[alias.get("name").lower()] = curve_def

    def _transpile_pattern(self, pattern):
        res = pattern.replace('+', r'\+')
        res = re.sub(r'\{[^}]+\}', r'[a-zA-Z0-9_]+', res)
        while True:
            new_res = re.sub(r'\[([^\[\]]*)\]', r'(?:\1)?', res)
            if new_res == res: break
            res = new_res
        return res

    def _extract_mode(self, normalized_name):
        mode_map = {
            "GCM": "gcm", "CCM": "ccm", "CBC": "cbc", "ECB": "ecb",
            "CTR": "ctr", "OFB": "ofb", "CFB": "cfb", "XTS": "xts",
            "POLY1305": "stream",
        }
        return next((v for k, v in mode_map.items() if k in normalized_name), None)

    def _detect_compound_signature(self, normalized_name):
        compound_sig_families = {"RSAENCRYPTION": "RSASSA-PKCS1", "RSAPSS": "RSASSA-PSS", "ECDSA": "ECDSA", "DSA": "DSA"}
        hit = None
        for suffix, fam in compound_sig_families.items():
            if normalized_name.endswith(suffix) and normalized_name != suffix:
                if suffix == "DSA" and normalized_name.endswith("ECDSA"):
                    continue
                hit = fam
                break
                
        if not hit:
            prefixes = {"ECDSA-": "ECDSA", "DSA-": "DSA"}
            hit = next((fam for prefix, fam in prefixes.items() if normalized_name.startswith(prefix)), None)
        return hit

    def _assign_security_levels(self, clean_name, bit_len, is_combiner):
        nist_level = 0
        classical_level = bit_len

        if "RSA" in clean_name:
            if bit_len >= 15360: classical_level = 256
            elif bit_len >= 7680: classical_level = 192
            elif bit_len >= 3072: classical_level = 128
            elif bit_len >= 2048: classical_level = 112
            else: classical_level = 80            
        elif "MLKEM" in clean_name or "KYBER" in clean_name:
            classical_level = {512: 128, 768: 192, 1024: 256}.get(bit_len, bit_len)
            nist_level = {512: 1, 768: 3, 1024: 5}.get(bit_len, 0)
        elif "AES" in clean_name:
            nist_level = {128: 1, 192: 3, 256: 5}.get(bit_len, 0)
        elif "SHA" in clean_name:
            nist_level = {256: 2, 384: 4, 512: 5}.get(bit_len, 0)
        elif "EC" in clean_name or "X25519" in clean_name or "X448" in clean_name or "ED25519" in clean_name or "ED448" in clean_name:
            if bit_len >= 512: classical_level = 256
            elif bit_len >= 384: classical_level = 192
            elif bit_len >= 256: classical_level = 128
            elif bit_len >= 224: classical_level = 112
            elif bit_len >= 160: classical_level = 80
            else: classical_level = 0
        
        return classical_level, nist_level
    
    def _handle_implicit_strengths(self, normalized_name, clean_name):
        if "CHACHA20" in normalized_name: return 256, 5
        if "X25519" in normalized_name or "SECP256" in normalized_name or "ED25519" in normalized_name: return 128, 0
        if "SECP384" in normalized_name: return 192, 0
        if "SECP521" in normalized_name or "X448" in normalized_name or "ED448" in normalized_name: return 256, 0
        if "SHA1" in clean_name: return 80, 0
        if "3DES" in normalized_name or "TRIPLEDES" in normalized_name: return 112, 0
        return None, 0

    def analyze(self, alg_name, isCombiner=False):
        if isCombiner:
            return {
                "primitive": "combiner", 
                "nist_level": 0, 
                "classical_level": 0, 
                "oid": None, 
                "family": None
            }

        normalized_name = alg_name.upper().replace("WITH", "").replace("--", "-").replace("__", "_")
        clean_name = normalized_name.replace("-", "").replace("_", "")

        props = {
            "family": None, 
            "primitive": "unknown", 
            "classical_level": None, 
            "nist_level": 0, 
            "mode": self._extract_mode(normalized_name), 
            "oid": None, 
            "original_name": alg_name
        }

        # 1. Family & Primitive Assignment
        if compound_fam := self._detect_compound_signature(normalized_name):
            props.update({"primitive": "signature", "family": compound_fam, "cryptoFunctions": ["sign", "verify"]})
        else:
            for alg in self.algorithms:
                if alg["regex"].match(normalized_name):
                    props.update({"family": alg["family"], "primitive": alg["primitive"]})
                    break

        # 2. Curve Registry Fallback
        if curve_data := self.curves_registry.get(alg_name.lower()):
            if props["family"] is None:
                props.update({"family": curve_data["family"], "primitive": curve_data["primitive"], "ellipticCurve": curve_data["path"]})
            props["original_name"] = curve_data.get("original_name", alg_name)

        # 3. Security Levels Extraction
        if match := re.search(r'(128|192|224|256|384|512|768|1024)', normalized_name):
            bit_len = int(match.group(1))
            if props["primitive"] == "signature" and "SHA" in clean_name:
                props["classical_level"] = {256: 128, 384: 192, 512: 256}.get(bit_len, 0)
                props["nist_level"] = {256: 2, 384: 4, 512: 5}.get(bit_len, 0)
            else:
                props["classical_level"], props["nist_level"] = self._assign_security_levels(clean_name, bit_len, isCombiner)
        else:
            implicit_classical, implicit_nist = self._handle_implicit_strengths(normalized_name, clean_name)
            if implicit_classical is not None:
                props["classical_level"] = implicit_classical
                props["nist_level"] = implicit_nist
            else:
                props["classical_level"] = 0

        # 4. Strict OID Resolution
        props["oid"] = curve_data.get("oid") if curve_data else self.fallback_oids.get(clean_name)
        if not props["oid"]:
            props["oid"] = next((v for k, v in self.fallback_oids.items() if k in clean_name), None)

        return props

parser = CycloneDXSchemaParser()