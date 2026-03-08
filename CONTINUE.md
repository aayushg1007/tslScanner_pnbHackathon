# CONTINUE.md - Project Context & Handoff Document

## Project Summary
**Project:** Quantum-Proof Systems Scanner (tlsScanner) for PNB Hackathon 2026.

**Objective:** A Python-based TLS scanning tool designed to enumerate supported TLS 1.2/1.3 cipher suites and key exchange groups, extract strict certificate details, and generate a compliant CycloneDX (v1.7) Cryptographic Bill of Materials (CBOM) paired with an automated Vulnerability Exploitability eXchange (VEX) document.

**Compliance Target:** Strict adherence to CERT-In Technical Guidelines (Version 2.0), NIST SP 800-52/57, and Hackathon SRS Annexure-A.

## Current Status: Stable (Enterprise-Grade Scanner)
The core scanning engine and CBOM/VEX generation modules are mathematically sound, structurally compliant, and highly stealthy.
* **WAF/CDN Evasion Achieved:** The raw ClientHello byte construction actively spoofs a modern browser's TLS envelope. It successfully injects GREASE values, standardizes the extension order, and utilizes the Padding Extension (Type 21) to push payloads to exactly 512 bytes, successfully bypassing enterprise middleboxes and WAF volumetric filters.
* **Objective Cryptographic Inventory:** The scanner flawlessly resolves classical and post-quantum hybrids, mapping them to strict CycloneDX schema variants with accurate OIDs, required crypto functions, and dynamically calculated classical/NIST quantum security levels.

## Most Recent Bug Fixes
1. **Restored Missing TLS Extensions:** Fixed a critical syntax overwrite (`=` vs `+=`) in `tls13.py` that was accidentally deleting the SNI, Supported Versions, and Key Share blocks before applying padding. Payloads are now structurally complete and accepted by modern endpoints like Cloudflare.
2. **Eliminated Over-Normalization Anti-Pattern:** Removed aggressive string mutations (stripping hyphens and dots) in `schemaParser.py`. Re-routed `main.py` and `config.py` to act as the pristine source of truth, emitting compliant CycloneDX names natively (e.g., `RSA-PKCS1-1.5-SHA256`) instead of legacy OpenSSL strings.
3. **Regex Transpiler & Asymmetric Keys:** Patched `schemaParser.py` to use literal `\w+` (avoiding Python `re.error` character class destruction) and expanded the bit-length evaluator to correctly capture and score large asymmetric keys (2048, 3072, 4096).

## Lessons Learned
1. **String Manipulation is Destructive:** Stripping strings to "guess" algorithms breaks the semantic boundaries that regex relies on. Enforce strict, standard naming conventions at the source generation rather than relying on heavy parsing logic.
2. **Raw Sockets Demand Absolute Precision:** When bypassing strict enterprise firewalls, sending a technically valid but slightly anomalous packet (like missing `Supported Versions` while offering TLS 1.3 ciphers) results in immediate Handshake Failures or silent connection drops.
3. **Schema Compliance:** Attempting to force vulnerability states into an objective CBOM breaks the schema entirely. The CBOM must remain a structural map, while contextual evaluations (like SNDL, Future Forgery, or Lack of PFS) belong strictly in the dynamic VEX document.

## Roadmap & Immediate Next Steps
With the Python scanning engine operating flawlessly, development must now shift to fulfilling the enterprise architecture requirements defined in the SRS.

### 1. The Enterprise Dashboard (GUI)
* **The Goal:** Build a central management web console to display the status of scanned public-facing applications and visualize score variations (High, Medium, Low).
* **Implementation Strategy:** Architect a React frontend served by a FastAPI backend. This stack provides a fast, asynchronous bridge to seamlessly execute the existing Python scanning engine, process the CBOM/VEX JSON outputs, and serve the results to the UI.

### 2. Database Integration & Audit Trails
* **The Goal:** Persist the generated CBOMs, VEX threat states, and system logs.
* **Implementation Strategy:** Integrate a relational database (such as PostgreSQL or the SRS-suggested Oracle SQL). Ensure all API responses, scheduled scans, and critical events are logged with timestamps and user IDs to meet the strict audit trail requirement.

### 3. Role-Based Access Control (RBAC)
* **The Goal:** Restrict access to computing facilities based on 'segregation of duty' and 'need-to-know' principles.
* **Implementation Strategy:** Implement authentication logic distinguishing between an "Admin User" (who has the authority to schedule application scans) and a "Checker" (a read-only/auditor role).