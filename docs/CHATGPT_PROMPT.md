# What to give ChatGPT (updated: project is feature-complete)

## Step 1: Attach
Upload **VeriTrust.zip** (everything is inside). If zips are not accepted, attach:
1. Context: `README.md`, `docs/DESIGN_AND_COMPARISON.md`, `docs/HANDOFF.md`, `EVALUATION.md`
2. Core: `service.py`, `app.py`, `purposeEngine.py`, `authorization.py`, `zkrange.py`, `receiver_client.py`, `receiver_portal.py`, `store.py`, `store_postgres.py`
3. UI: `static/app.js`, `static/index.html`, `portal_static/portal.js`, `portal_static/index.html`
4. Tests: `test_service.py`, `test_zkIntegration.py`, `test_storeContract.py`

## Step 2: Paste this first message
```
You are helping me finish and present "VeriTrust", my college project: privacy-preserving
document sharing where every disclosure must be Genuine, Necessary and Authorized.
The attached zip is a working, feature-complete project: Flask + sqlite3 (optional PostgreSQL
store), vanilla JS UI, receiver portal, admin policy editor, zero-knowledge range proofs,
323 unit tests (python3 -W error::DeprecationWarning -m unittest).

Read README.md, docs/DESIGN_AND_COMPARISON.md and EVALUATION.md first.

Rules:
1. Business logic stays in service.py; app.py is a thin Flask layer.
2. Consent may only NARROW what policy allows.
3. Disclosures are built from approved fields only; never "redact afterwards".
4. Never claim security, zero-knowledge or novelty beyond what the code and tests show.
   zkrange.py is my own unaudited implementation; store_postgres.py was never run.
5. Every change needs tests; show test results before and after. Give complete files or exact diffs.
6. No new dependencies without telling me (my environment may be offline).

First reply: summarise the architecture in 10 lines and list the three biggest weaknesses
you see in the project.
```

## Step 3: Tasks to give, one at a time
- **A. Run and fix on my machine.** I will paste errors from install/run (README steps). Fix them.
- **B. Verify PostgreSQL.** Help me run `VERITRUST_PG_DSN=... python3 -m unittest test_storeContract` and fix store_postgres.py.
- **C. Demo script.** 10-minute live demo using `demo.py`, `demo_zk.py`, the student/admin UI and the receiver portal; include what to say at each step.
- **D. Viva prep.** 20 hard questions with honest answers (use the limitations in docs/DESIGN_AND_COMPARISON.md section 5).
- **E. Slides.** 8-slide outline: problem, idea, architecture, 4 differentiators, ZK demo, results with caveats, limitations, future work.
- **F. (Optional) FastAPI port** of app.py, keeping every route and test.
- **G. (Optional) Literature check.** List real prior work for each differentiator so my novelty claim is honest.

## Step 4: Always verify
After pasting any change from ChatGPT run the full test suite, and `python3 evaluation/run_evaluation.py` after logic changes. If something fails, paste the traceback back.
