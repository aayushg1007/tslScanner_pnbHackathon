import json
import re
import os

class CycloneDXSchemaParser:
    def __init__(self, schema_path='cryptography-defs.json'):
        self.schema_path = schema_path
        self.algorithms = []
        self.curves = []
        self.curves_registry = {}
        
        self.fallback_oids = {
            "SHA256RSAENCRYPTION":   "1.2.840.113549.1.1.11",  # sha256WithRSAEncryption (RFC 4055)
            "SHA384RSAENCRYPTION":   "1.2.840.113549.1.1.12",  # sha384WithRSAEncryption
            "SHA512RSAENCRYPTION":   "1.2.840.113549.1.1.13",  # sha512WithRSAEncryption
            "SHA1RSAENCRYPTION":     "1.2.840.113549.1.1.5",   # sha1WithRSAEncryption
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
            "X25519":          "1.3.101.110",            # id-X25519 (RFC 8410)
            "ECDSA":           "1.2.840.10045.4.3.2",    # ecdsa-with-SHA256 as canonical ECDSA ref
            "RSAPKCS115":      "1.2.840.113549.1.1.1",   # rsaEncryption (RFC 3447)
            "3DES":            "1.2.840.113549.3.7",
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
            if curve_category not in target_curves:
                continue
            for curve in ec_group.get("curves", []):
                oid = curve.get("oid")
                original_name = curve.get("name")
                self.curves_registry[original_name.lower()] = {
                    "oid": oid,
                    "family": "ECDH",
                    "primitive": "key-agree",
                    "original_name": original_name,
                    "path": f"{curve_category}/{original_name}"
                }
                for alias in curve.get("aliases", []):
                    self.curves_registry[alias.get("name").lower()] = {
                        "oid": oid,
                        "family": "ECDH",
                        "primitive": "key-agree",
                        "original_name": original_name,
                        "path": f"{curve_category}/{original_name}"
                    }


        # 2. Transpile CycloneDX patterns to Python Regex
        for alg in data.get("algorithms", []):
            family = alg.get("family")
            for variant in alg.get("variant", []):
                pattern_str = variant.get("pattern")
                primitive = variant.get("primitive")
                if pattern_str:
                    regex_str = self._transpile_pattern(pattern_str)
                    self.algorithms.append({
                        "family": family,
                        "primitive": primitive,
                        "regex": re.compile(f"^{regex_str}$", re.IGNORECASE)
                    })

    def _transpile_pattern(self, pattern):
        """Converts CycloneDX custom syntax into valid Python Regex"""
        # Escape literal characters used in crypto names
        res = pattern.replace('+', r'\+')
        
        # Convert variables like {tagLength} to match any alphanumeric string
        # We use an explicit character class to avoid Python re.sub escape sequence errors
        res = re.sub(r'\{[^}]+\}', r'[a-zA-Z0-9_]+', res)
        
        # Convert CycloneDX optional blocks [...] to Regex optional non-capturing groups (?:...)?
        # We use a while loop to evaluate innermost brackets first. This gracefully
        # handles nested optional blocks like [-(XCBC_MAC[_96])]
        while True:
            # Matches a bracket pair that does NOT contain other brackets inside it
            new_res = re.sub(r'\[([^\[\]]*)\]', r'(?:\1)?', res)
            if new_res == res:
                break
            res = new_res
            
        return res
    
    def analyze(self, alg_name, isCombiner=False):
        if isCombiner:
            props = {
                "primitive": "combiner",
                "nist_level": 0,
                "classical_level": 0,
                "oid": None,
                "family": None,
            }
            return props
    
        props = {
            "family": "Unknown", 
            "primitive": "unknown",
            "classical_level": None, 
            "nist_level": 0, 
            "mode": None, 
            "oid": None,
            "original_name": alg_name
        }

        alg_upper = alg_name.upper()
        normalized_name = alg_upper.replace("WITH", "").replace("--", "-").replace("__", "_")
        _COMPOUND_SIG_FAMILIES = {
            "RSAENCRYPTION": "RSASSA-PKCS1",
            "RSAPSS":        "RSASSA-PSS",
            "ECDSA":         "ECDSA",
            "DSA":           "DSA",
        }
        _compound_hit = next(
            (fam for suffix, fam in _COMPOUND_SIG_FAMILIES.items()
            if normalized_name.endswith(suffix) and normalized_name != suffix),
            None
        )
        if not _compound_hit:
            _COMPOUND_SIG_PREFIXES = {"ECDSA-": "ECDSA", "DSA-": "DSA"}
            _compound_hit = next(
                (fam for prefix, fam in _COMPOUND_SIG_PREFIXES.items()
                 if normalized_name.startswith(prefix)),
                None
            )
        _MODE_MAP = {
            "GCM": "gcm", "CCM": "ccm", "CBC": "cbc", "ECB": "ecb",
            "CTR": "ctr", "OFB": "ofb", "CFB": "cfb", "XTS": "xts",
            "POLY1305": "stream",
        }

        for _mk, _mv in _MODE_MAP.items():
            if _mk in normalized_name:
                props["mode"] = _mv
                break
        clean_name = normalized_name.replace("-", "").replace("_", "")        

        if _compound_hit:
            props["primitive"] = "signature"
            props["family"] = _compound_hit
            props["cryptoFunctions"] = ["sign", "verify"]
        
        for alg in self.algorithms:
            if alg["regex"].match(normalized_name):
                props["family"] = alg["family"]
                props["primitive"] = alg["primitive"]
                break
                
        curve_data = self.curves_registry.get(alg_name.lower())
        if props["family"] == "Unknown" and curve_data:
            props["family"] = curve_data["family"]
            props["primitive"] = curve_data["primitive"]
            props["ellipticCurve"] = curve_data["path"]
        
        if curve_data:
            props["original_name"] = curve_data.get("original_name", alg_name)
      
        
        # --- 4. PARAMETER EXTRACTION ---
        match = re.search(r'(128|192|224|256|384|512|768|1024)', normalized_name)
        if match and not isCombiner:
            bit_len = int(match.group(1))
            # A. Assign Classical Security Level
            if "MLKEM" in clean_name or "KYBER" in clean_name:   # was: normalized_name
                if bit_len == 512: props["classical_level"] = 128
                elif bit_len == 768: props["classical_level"] = 192
                elif bit_len == 1024: props["classical_level"] = 256
            else:
                props["classical_level"] = bit_len

            # B. Assign NIST Quantum Security Level
            if "MLKEM" in clean_name or "KYBER" in clean_name:   # was: normalized_name
                if bit_len == 512: props["nist_level"] = 1
                elif bit_len == 768: props["nist_level"] = 3
                elif bit_len == 1024: props["nist_level"] = 5
            elif "AES" in clean_name:                             # was: normalized_name
                if bit_len == 128: props["nist_level"] = 1
                elif bit_len == 192: props["nist_level"] = 3
                elif bit_len == 256: props["nist_level"] = 5
            elif "SHA" in clean_name:                             # was: normalized_name
                if bit_len == 256: props["nist_level"] = 2
                elif bit_len == 384: props["nist_level"] = 4
                elif bit_len == 512: props["nist_level"] = 5


        # --- Handle Implicit Strengths (ChaCha20 & Curves) ---
        if "CHACHA20" in normalized_name:
            props["classical_level"] = 256
            props["nist_level"] = 5 # ChaCha20 uses a 256-bit key, equivalent to AES-256
        elif "X25519" in normalized_name or "SECP256" in normalized_name: 
            props["classical_level"] = 128
            props["nist_level"] = 0 # Asymmetric classical curves are broken by Shor's algorithm (Level 0)
        elif "SECP384" in normalized_name: 
            props["classical_level"] = 192
            props["nist_level"] = 0
        elif "SECP521" in normalized_name or "X448" in normalized_name: 
            props["classical_level"] = 256
            props["nist_level"] = 0
        elif "SHA1" in clean_name:
            # SHA-1 preimage resistance ~160 bits; collision resistance ~80 bits
            props["classical_level"] = 80
        elif "3DES" in normalized_name or "TRIPLEDES" in normalized_name:
            # 3DES-EDE effective security ~112 bits
            props["classical_level"] = 112
        
        # --- 5. STRICT OID RESOLUTION ---
        clean_name = normalized_name.replace("-", "").replace("_", "")
        
        # Prioritize exact curve match, then exact fallback match, then substring fallback
        oid = self.curves_registry.get(alg_name, {}).get("oid") if alg_name in self.curves_registry else None
        if not oid:
            oid = self.fallback_oids.get(clean_name)
        if not oid:
            oid = next((v for k, v in self.fallback_oids.items() if k in clean_name), None)
            
        props["oid"] = oid

        return props

# Instantiate a global parser object to be used by main.py
parser = CycloneDXSchemaParser()