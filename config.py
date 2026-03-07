import os
from enum import IntEnum

HRR_RANDOM = bytes.fromhex(
    "CF21AD74E59A6111BE1D8C021E65B891"
    "C2A211167ABB8C5E079E09E2C8A8339C"
)

TLS13_CIPHERS = {
    "TLS_AES_128_GCM_SHA256": 0x1301,
    "TLS_AES_256_GCM_SHA384": 0x1302,
    "TLS_CHACHA20_POLY1305_SHA256": 0x1303,
    "TLS_AES_128_CCM_SHA256": 0x1304,
    "TLS_AES_128_CCM_8_SHA256": 0x1305,
}

TLS12_CIPHERS = {
    "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256": 0xc02f,
    "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384": 0xc030,
    "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256": 0xc02b,
    "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384": 0xc02c,
    "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256": 0x009e,
    "TLS_RSA_WITH_AES_128_GCM_SHA256": 0x009c,
    "TLS_RSA_WITH_AES_128_CBC_SHA": 0x002f,
    "TLS_RSA_WITH_3DES_EDE_CBC_SHA": 0x000a,
}

GROUPS = {
    "secp256r1": 0x0017,          # Schema handles curves via direct name match, not regex
    "secp384r1": 0x0018,
    "secp521r1": 0x0019,
    "X25519": 0x001d,             # Matches regex: x25519|x448
    "X448": 0x001e,
    
    # FIPS 203: ML-KEM-(512|768|1024)
    "ML-KEM-512": 0x0200,         
    "ML-KEM-768": 0x0201,
    "ML-KEM-1024": 0x0202,
    
    # We leave the draft hybrids here for network scanning, but we will 
    # deconstruct them in CBOM generation because no regex pattern exists for them.
    # "X25519Kyber768Draft00": 0x6399,
    # "SecP256r1Kyber768Draft00": 0x639a,
    "X25519MLKEM768": 0x11EC,
    "SecP256r1MLKEM768": 0x11EB,
    "SecP384r1MLKEM1024": 0x11ED,
}

TARGET_PORTS = [
    443, 
    # 8443, 
    # 8080, 
    # 1194, 
    # 10443
    ]

PRECOMPUTED_KEY_SHARES = {
    0x0017: bytes.fromhex("046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"),
    0x0018: bytes.fromhex("04aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab73617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f"),
    0x001d: bytes.fromhex("0900000000000000000000000000000000000000000000000000000000000000"),
    0x001e: bytes.fromhex("0500000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
    0x6399: os.urandom(1216),
    0x639a: os.urandom(1216),
    0x0200: os.urandom(800),   # ML-KEM-512
    0x0201: os.urandom(1184),  # ML-KEM-768
    0x0202: os.urandom(1568),  # ML-KEM-1024
    0x11EC: os.urandom(1216),  # X25519 (32) + ML-KEM-768 (1184)
    0x11EB: os.urandom(1249),  # SecP256r1 (65) + ML-KEM-768 (1184)
    0x11ED: os.urandom(1665),  # SecP384r1 (97) + ML-KEM-1024 (1568)
}

class TLSRecordType(IntEnum):
    CHANGE_CIPHER_SPEC = 0x14  # 20
    ALERT              = 0x15  # 21
    HANDSHAKE          = 0x16  # 22
    APPLICATION_DATA   = 0x17  # 23

class TLSHandshakeType(IntEnum):
    HELLO_REQUEST       = 0x00
    CLIENT_HELLO        = 0x01
    SERVER_HELLO        = 0x02
    CERTIFICATE         = 0x0b
    SERVER_KEY_EXCHANGE = 0x0c
    CERTIFICATE_REQUEST = 0x0d
    SERVER_HELLO_DONE   = 0x0e
    CERTIFICATE_VERIFY  = 0x0f
    CLIENT_KEY_EXCHANGE = 0x10
    FINISHED            = 0x14

class TLSExtension(IntEnum):
    SERVER_NAME          = 0x0000
    SUPPORTED_GROUPS     = 0x000a
    EC_POINT_FORMATS     = 0x000b
    SIGNATURE_ALGORITHMS = 0x000d
    ALPN                 = 0x0010
    SUPPORTED_VERSIONS   = 0x002b
    KEY_SHARE            = 0x0033
    PRE_SHARED_KEY       = 0x0029
    EARLY_DATA           = 0x002a
    COOKIE               = 0x002c


# 1. Authoritative Family Definitions (Source of truth for primitives and functions)
# config.py

# 1. Authoritative Family Definitions (Sourced from CycloneDX cryptography-defs.json)
# Contains the exact family names and their mandatory cryptoFunctions.
# CYCLONEDX_FAMILIES = {
#     "ML-KEM": {"functions": ["keygen", "encapsulate", "decapsulate"]},
#     "ECDH": {"functions": ["keygen", "keyderive"]},
#     "FFDH": {"functions": ["keygen", "keyderive"]},          # Replaces generic 'DHE'
#     "AES": {"functions": ["keygen", "encrypt", "decrypt", "tag"]}, 
#     "ChaCha20": {"functions": ["keygen", "encrypt", "decrypt", "tag"]},
#     "3DES": {"functions": ["encrypt", "decrypt"]},
#     "SHA-2": {"functions": ["digest"]},
#     "SHA-1": {"functions": ["digest"]},
#     "Combiner": {"functions": ["keygen", "keyderive"]},      # For PQC Hybrids
#     "RSASSA-PKCS1": {"functions": ["keygen", "sign", "verify"]}, # Replaces generic 'RSA'
#     "ECDSA": {"functions": ["keygen", "sign", "verify"]},
#     "EdDSA": {"functions": ["keygen", "sign", "verify"]},
#     "DSA": {"functions": ["keygen", "sign", "verify"]},
#     "Unknown": {"functions": []}
# }

# # 2. Asset Mapping 
# # Maps specific algorithms to their official CycloneDX Family and Primitive variant
# CYCLONEDX_ASSET_MAP = {
#     # Post-Quantum & Classical Groups
#     "mlkem512": {"family": "ML-KEM", "primitive": "kem", "nist_level": 1},
#     "mlkem768": {"family": "ML-KEM", "primitive": "kem", "nist_level": 3},
#     "mlkem1024": {"family": "ML-KEM", "primitive": "kem", "nist_level": 5},
#     "X25519": {"family": "ECDH", "primitive": "key-agree", "nist_level": 0},
#     "X448": {"family": "ECDH", "primitive": "key-agree", "nist_level": 0},
#     "secp256r1": {"family": "ECDH", "primitive": "key-agree", "nist_level": 0},
#     "secp384r1": {"family": "ECDH", "primitive": "key-agree", "nist_level": 0},
#     "secp521r1": {"family": "ECDH", "primitive": "key-agree", "nist_level": 0},
    
#     # Hybrid Combiners (Drafts)
#     "X25519Kyber768Draft00": {"family": "Combiner", "primitive": "combiner", "nist_level": 3},
#     "SecP256r1Kyber768Draft00": {"family": "Combiner", "primitive": "combiner", "nist_level": 3},
#     "X25519MLKEM768": {"family": "Combiner", "primitive": "combiner", "nist_level": 3},
#     "SecP256r1MLKEM768": {"family": "Combiner", "primitive": "combiner", "nist_level": 3},
#     "SecP384r1MLKEM1024": {"family": "Combiner", "primitive": "combiner", "nist_level": 5},

#     # Cipher Primitives
#     "AES-128-GCM": {"family": "AES", "primitive": "ae", "nist_level": 1},
#     "AES-256-GCM": {"family": "AES", "primitive": "ae", "nist_level": 1}, # Note: AES-256 is NIST Level 1 against Grover's algorithm
#     "AES-128-CCM": {"family": "AES", "primitive": "ae", "nist_level": 1},
#     "AES-128-CBC": {"family": "AES", "primitive": "block-cipher", "nist_level": 1},
#     "CHACHA20-POLY1305": {"family": "ChaCha20", "primitive": "ae", "nist_level": 1},
#     "3DES-EDE-CBC": {"family": "3DES", "primitive": "block-cipher", "nist_level": 0},
    
#     # Hash Primitives
#     "SHA-256": {"family": "SHA-2", "primitive": "hash", "nist_level": 0},
#     "SHA-384": {"family": "SHA-2", "primitive": "hash", "nist_level": 0},
#     "SHA-1": {"family": "SHA-1", "primitive": "hash", "nist_level": 0},

#     # Authentication/Key Exchange Primitives (Used for TLS 1.2 suite deconstruction)
#     "RSA-PKCS1": {"family": "RSASSA-PKCS1", "primitive": "signature", "nist_level": 0},
#     "ECDSA": {"family": "ECDSA", "primitive": "signature", "nist_level": 0},
#     "ECDH": {"family": "ECDH", "primitive": "key-agree", "nist_level": 0},
#     "FFDH": {"family": "FFDH", "primitive": "key-agree", "nist_level": 0}, 

#     # Certificate Public Key Algorithms
#     "RSA": {"family": "RSASSA-PKCS1", "primitive": "signature", "nist_level": 0},
#     "Ed25519": {"family": "EdDSA", "primitive": "signature", "nist_level": 0},
#     "Ed448": {"family": "EdDSA", "primitive": "signature", "nist_level": 0},
#     "DSA": {"family": "DSA", "primitive": "signature", "nist_level": 0},

#     "Unknown": {"family": "Unknown", "primitive": "unknown", "nist_level": 0}
# }

# 3. TLS Suite Deconstruction
# Unchanged, but relies on the strictly compliant names above
TLS_SUITE_DECONSTRUCTION = {
    # TLS 1.3
    0x1301: ["AES-128-GCM", "SHA-256"],         # Matches: AES[-(128|192|256)][-(GCM|CCM)]
    0x1302: ["AES-256-GCM", "SHA-384"],
    0x1303: ["ChaCha20-Poly1305", "SHA-256"],   # Matches: ChaCha20-Poly1305
    0x1304: ["AES-128-CCM", "SHA-256"],
    0x1305: ["AES-128-CCM-8", "SHA-256"],
    
    # TLS 1.2
    0xc02f: ["ECDHE", "RSA-PKCS1-1.5", "AES-128-GCM", "SHA-256"], # Matches: RSA-PKCS1-1.5[-{digestAlgorithm}]
    0xc030: ["ECDHE", "RSA-PKCS1-1.5", "AES-256-GCM", "SHA-384"],
    0xc02b: ["ECDHE", "ECDSA", "AES-128-GCM", "SHA-256"],         # Matches: ECDSA[-{ellipticCurve}][-{hash}]
    0xc02c: ["ECDHE", "ECDSA", "AES-256-GCM", "SHA-384"],
    0x009e: ["FFDHE", "RSA-PKCS1-1.5", "AES-128-GCM", "SHA-256"],
    0x009c: ["RSA-PKCS1-1.5", "AES-128-GCM", "SHA-256"],
    0x002f: ["RSA-PKCS1-1.5", "AES-128-CBC", "SHA-1"],
    0x000a: ["RSA-PKCS1-1.5", "3DES", "SHA-1"],                  # Matches: 3DES[-{keyLength}][-{mode}]
}

HYBRID_DECONSTRUCTION = {
    # "X25519Kyber768Draft00": ["X25519"], 
    # "SecP256r1Kyber768Draft00": ["secp256r1"],
    "X25519MLKEM768": ["X25519", "ML-KEM-768"],
    "SecP256r1MLKEM768": ["secp256r1", "ML-KEM-768"],
    "SecP384r1MLKEM1024": ["secp384r1", "ML-KEM-1024"]
}