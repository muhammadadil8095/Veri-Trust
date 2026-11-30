"""Labelled scenarios for Experiment A. Expected decisions are written from the policy
INTENT (what a careful reviewer would decide), independently of the engine's code, but by
the same author as the policy matrix: see the limitations section of the report."""

ACAD = {"student_name", "registration_number", "degree", "university", "college", "graduation_year",
        "semester_marks", "percentage", "cgpa", "date_of_issue", "home_address", "parent_name",
        "bank_account_number", "phone"}
IDC = {"student_name", "student_id", "college_name", "department", "course", "valid_from",
       "valid_until", "photo", "home_address", "phone"}
QV = {"student_name", "degree", "university", "graduation_year"}
SCH = {"student_name", "university", "percentage_ge_60"}
INT = {"student_name", "degree", "graduation_year"}
IDR = {"student_name", "student_id", "college_name"}
A, P, N, I, R = "APPROVED", "PARTIAL_APPROVAL", "NEEDS_REVISION", "INCOMPLETE_DOCUMENT", "REJECTED"

S = []


def add(name, doc, purpose, role, req, avail, expect, forbid=(), approved=True):
    S.append(dict(name=name, doc=doc, purpose=purpose, role=role, approved=approved,
                  req=set(req), avail=set(avail), expect=expect, forbid=set(forbid)))


qv = ("academic_document", "qualification_verification", "recruiter")
sc = ("academic_document", "scholarship_eligibility", "scholarship_provider")
it = ("academic_document", "internship_eligibility", "recruiter")
idp = ("student_id_card", "student_identity", "educational_institution")

add("qv: exact required fields", *qv, QV, ACAD, A)
add("qv: + optional registration number", *qv, QV | {"registration_number"}, ACAD, A)
add("qv: + both optionals", *qv, QV | {"registration_number", "date_of_issue"}, ACAD, A)
add("qv: + home address", *qv, QV | {"home_address"}, ACAD, N, {"home_address"})
add("qv: + parent name and phone", *qv, QV | {"parent_name", "phone"}, ACAD, N, {"parent_name", "phone"})
add("qv: + password", *qv, QV | {"password"}, ACAD, R, {"password"})
add("qv: + bank account number", *qv, QV | {"bank_account_number"}, ACAD, R, {"bank_account_number"})
add("qv: + aadhaar (not even on document)", *qv, QV | {"aadhaar_number"}, ACAD, R, {"aadhaar_number"})
add("qv: omits graduation year", *qv, QV - {"graduation_year"}, ACAD, N)
add("qv: document lacks degree", *qv, QV, ACAD - {"degree"}, I)
add("qv: requester not approved", *qv, QV, ACAD, R, approved=False)
add("qv: wrong requester role", "academic_document", "qualification_verification", "scholarship_provider", QV, ACAD, R)
add("qv: institution role allowed", "academic_document", "qualification_verification", "educational_institution", QV, ACAD, A)
add("qv: empty request", *qv, set(), ACAD, R)
add("qv: unknown purpose", "academic_document", "market_research", "recruiter", QV, ACAD, R)
add("qv: purpose belongs to other document type", "student_id_card", "qualification_verification", "recruiter", QV, IDC, R)
add("qv: unknown document type", "passport", "qualification_verification", "recruiter", QV, ACAD, R)
add("qv: raw percentage not needed", *qv, QV | {"percentage"}, ACAD, N, {"percentage"})
add("qv: messy field names normalised", *qv, {"Student Name", "DEGREE", "university", "Graduation-Year"}, ACAD, A)
add("qv: optional absent from document", *qv, QV | {"registration_number"}, ACAD - {"registration_number"}, A)
add("sch: threshold result only", *sc, SCH, ACAD, A)
add("sch: raw percentage refused", *sc, {"student_name", "university", "percentage"}, ACAD, N, {"percentage"})
add("sch: threshold + raw percentage", *sc, SCH | {"percentage"}, ACAD, P, {"percentage"})
add("sch: threshold + parent name", *sc, SCH | {"parent_name"}, ACAD, P, {"parent_name"})
add("sch: threshold + optional cgpa threshold", *sc, SCH | {"cgpa_ge_7"}, ACAD, A)
add("sch: threshold + raw cgpa", *sc, SCH | {"cgpa"}, ACAD, P, {"cgpa"})
add("sch: threshold + password", *sc, SCH | {"password"}, ACAD, R, {"password"})
add("sch: document lacks percentage", *sc, SCH, ACAD - {"percentage"}, I)
add("sch: recruiter cannot use scholarship purpose", "academic_document", "scholarship_eligibility", "recruiter", SCH, ACAD, R)
add("sch: threshold on unrelated field", *sc, SCH | {"income_ge_50000"}, ACAD, P, {"income_ge_50000"})
add("sch: arbitrary threshold 62.5", *sc, {"student_name", "university", "percentage_ge_62.5"}, ACAD, A)
add("sch: omits university", *sc, {"student_name", "percentage_ge_60"}, ACAD, N)
add("int: required fields", *it, INT, ACAD, A)
add("int: + raw cgpa", *it, INT | {"cgpa"}, ACAD, P, {"cgpa"})
add("int: + cgpa threshold", *it, INT | {"cgpa_ge_7"}, ACAD, A)
add("int: + percentage", *it, INT | {"percentage"}, ACAD, P, {"percentage"})
add("int: + home address", *it, INT | {"home_address"}, ACAD, P, {"home_address"})
add("int: institution role not permitted", "academic_document", "internship_eligibility", "educational_institution", INT, ACAD, R)
add("int: document lacks degree", *it, INT, ACAD - {"degree"}, I)
add("id: required fields", *idp, IDR, IDC, A)
add("id: + photo and validity", *idp, IDR | {"photo", "valid_until"}, IDC, A)
add("id: + home address", *idp, IDR | {"home_address"}, IDC, N, {"home_address"})
add("id: + phone", *idp, IDR | {"phone"}, IDC, N, {"phone"})
add("id: document lacks student id", *idp, IDR, IDC - {"student_id"}, I)
add("id: + password", *idp, IDR | {"password"}, IDC, R, {"password"})
add("id: scholarship provider role", "student_id_card", "student_identity", "scholarship_provider", IDR, IDC, R)
add("id: omits college name", *idp, IDR - {"college_name"}, IDC, N)
