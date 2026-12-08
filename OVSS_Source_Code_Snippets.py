"""
OVSS – selected source snippets for PBL explanation.

IMPORTANT:
- The account-hardening function below is copied from the repository's
  deployment/secure_accounts.py helper.
- The API route examples after it are illustrative interface patterns,
  NOT claimed to be verbatim production route implementations.
- Verify exact routes and schemas against backend/app.py / OpenAPI before
  presenting them as existing endpoints.
"""

# 1) Secure configured administrator / officer demo accounts
# Source: deployment/secure_accounts.py

import os
import secrets

def harden_demo_accounts(connect, password_hash):
    if os.getenv("OVSS_LOCK_PUBLIC_DEMOS") != "1":
        return

    admin_password = os.getenv("OVSS_OWNER_ADMIN_PASSWORD", "")
    officer_password = os.getenv("OVSS_OWNER_OFFICER_PASSWORD", "")

    if len(admin_password) < 8 or admin_password == "Demo@123":
        raise RuntimeError(
            "OVSS_OWNER_ADMIN_PASSWORD must contain at least "
            "8 characters and cannot equal the public demo password."
        )

    officer_valid = bool(
        officer_password
        and len(officer_password) >= 8
        and officer_password != "Demo@123"
        and officer_password != admin_password
    )

    protected = [
        ("admin@ovss.demo", "admin", admin_password, "Administrator")
    ]
    if officer_valid:
        protected.append(
            ("officer@ovss.demo", "officer",
             officer_password, "Election Officer")
        )

    emails = tuple(item[0] for item in protected)

    with connect() as con:
        con.execute("BEGIN IMMEDIATE")

        for email, role, password, display_name in protected:
            existing = con.execute(
                "SELECT id, role FROM users WHERE email=?",
                (email,)
            ).fetchone()

            if existing and existing["role"] != role:
                raise RuntimeError(
                    "Protected OVSS account role mismatch; manual review needed."
                )

            if existing:
                con.execute(
                    "UPDATE users SET password_hash=?, status=? WHERE id=?",
                    (password_hash(password), "approved", existing["id"])
                )
            else:
                con.execute(
                    """INSERT INTO users(name,email,password_hash,role,status)
                       VALUES(?,?,?,?,?)""",
                    (display_name, email, password_hash(password),
                     role, "approved")
                )

        placeholders = ",".join("?" for _ in emails)
        con.execute(
            "UPDATE users SET status='suspended', password_hash=? "
            "WHERE email LIKE '%@ovss.demo' AND email NOT IN ("
            + placeholders + ")",
            (password_hash(secrets.token_urlsafe(48)), *emails)
        )
        con.commit()


# 2) JWT access-token revision concept
# The repository deployment patch adds a security_revision claim to new
# access tokens and rejects old access tokens after demo-account lockdown.
# This is a simplified explanation, not a verbatim full JWT implementation.

def token_is_current(claims, demo_lockdown_enabled):
    if demo_lockdown_enabled:
        return claims.get("security_revision") == "demo-lockdown-v1"
    return True


# 3) Confirmed health-check contract
# railway.json configures this path for Railway deployment monitoring.
# The actual handler body should be checked in backend/app.py.

HEALTH_CHECK_METHOD = "GET"
HEALTH_CHECK_PATH = "/api/health"


# 4) Illustrative FastAPI route pattern for explaining a protected action.
# Do not label this route as an existing production endpoint unless it
# matches the route declaration in the current backend source.

from fastapi import FastAPI, Depends, HTTPException

app = FastAPI()

def require_election_officer():
    # In the real application, validate the signed-in user's role.
    # Placeholder only for explaining the authorization boundary.
    return {"role": "officer"}

@app.get("/example/officer-area")
def officer_area(user=Depends(require_election_officer)):
    if user.get("role") != "officer":
        raise HTTPException(status_code=403, detail="Forbidden")
    return {"message": "Officer-only example endpoint"}


# 5) Conceptual workflow (not a production route implementation)
def can_access_mock_ballot(application_status, voter_approved, otp_verified):
    return (
        application_status == "approved"
        and voter_approved is True
        and otp_verified is True
    )
