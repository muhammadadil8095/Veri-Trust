# Updated Architecture — Unified Two-Door VeriTrust

**Tagline:** *Trust Before You Share*  
**Client Requirement:** VerityGrid Campus  

VeriTrust is a single unified building with two doors, backed by one Flask server (`app.py`), one shared service layer (`service.py`), one logical database (`store.py` / `store_postgres.py`), one Campus Admin governance system, and one SHA-256 hash-chained audit record book (`auditLog.py`).

```
+-----------------------------------------------------------------------------+
|                        PRESENTATION LAYER (SPA + Portal)                    |
|  Door 1: I SEND (Campus Side)          Door 2: I RECEIVE (Organisation)     |
|  - Student Workspace                   - Org Owner & Employee Workspace     |
|  - Campus Issuer Dashboard             - Local Receiver Portal (:5001)      |
|  - Campus Admin Governance Console     - Public Verify Digital Content      |
+-----------------------------------------------------------------------------+
                                      |
                                      v
+-----------------------------------------------------------------------------+
|                       FLASK ROUTE LAYER (app.py)                            |
|  Strict CSP, IP rate limiting, Bearer session tokens, Ed25519 signed APIs   |
+-----------------------------------------------------------------------------+
                                      |
                                      v
+-----------------------------------------------------------------------------+
|                    SHARED SERVICE LAYER (service.py)                        |
|  - Purpose-to-Disclosure Engine (purposeEngine.py)                          |
|  - Consent Narrowing & Expiry (authorization.py)                            |
|  - Document Authenticity & Content Inspection (authenticity.py, contentAuth)|
|  - Cryptography (studentAuth, predicates, zkrange, secureChannel, disclosure)|
|  - Optional PNG Steganography Container (stego.py) & Watermark (watermark.py)|
|  - Hash-Chained Audit Record Book (auditLog.py)                             |
+-----------------------------------------------------------------------------+
                                      |
                                      v
+-----------------------------------------------------------------------------+
|              ONE LOGICAL DATABASE (store.py / store_postgres.py)            |
|  SQLite (dev) / PostgreSQL (target) — encrypted secrets & TOTP seeds        |
+-----------------------------------------------------------------------------+
```
