# Two-Door Workflow Guide — VeriTrust

## Door 1 — I SEND (Campus Side)
1. **Campus Admin** signs in, approves external organisations, configures purpose-based policies, and creates **Campus Issuer** accounts.
2. **Campus Issuer** signs in and issues an Ed25519-signed credential to a student (with Pedersen ZK range commitments on numeric scores). If a mistake is found later, the Issuer issues a corrected replacement (`v2`), automatically marking `v1` as `superseded`.
3. **Student** signs in, inspects their credentials, browses approved openings, and applies using an **Opening Code** + eligible document.
4. When an organisation requests specific fields, the **Student** reviews the purpose, overreach score, and policy classification, then chooses **Approve**, **Narrow**, or **Reject**, along with **Duration** and **Delivery Mode** (`Normal Encrypted Package` or `Deliver as Image (PNG Steganography)`).

## Door 2 — I RECEIVE (Organisation Side)
1. **Organisation Owner** registers an organisation (`recruiter`, `scholarship_provider`, `educational_institution`, `bank_financial_institution`, or `other_institution`) and awaits **Campus Admin** approval.
2. Once approved, the **Owner** creates an **Opening** (receiving an Opening Code) and optionally adds `requester` or `viewer` employees.
3. After a student applies to that opening, an authorised `owner` or `requester` submits a purpose-based request.
4. Once the student approves, the organisation opens the encrypted package (or extracts it from the steganographic PNG carrier) in Door 2 or the **Local Receiver Portal (`:5001`)**, verifying signatures, integrity, expiry, and recipient binding, and inspects the **Four-State Trust Report** (`PASSED`, `FAILED`, `INCONCLUSIVE`, `NOT_APPLICABLE`).

Both doors log every action into the **same SHA-256 hash-chained audit record book** and run on **one Flask backend and one logical database**.
