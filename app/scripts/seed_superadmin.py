"""
One-time creation of the single SUPERADMIN account.
Run from the project root:  python -m scripts.seed_superadmin
The password is read interactively and is never stored anywhere but as a bcrypt hash.
"""
from dotenv import load_dotenv
load_dotenv()

import getpass
import re
import sys
import bcrypt
from core.constants import ROLE_SUPERADMIN, STATUS_APPROVED
from storage.db import close_pool, get_db_connection, release_db_connection

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def main() -> int:
    db = get_db_connection()
    try:
        with db.cursor() as cur:
            cur.execute("SELECT username FROM portal_users WHERE role = %s", (ROLE_SUPERADMIN,))
            existing = cur.fetchone()
        if existing:
            print(f"A superadmin already exists ({existing[0]}). Nothing to do.")
            return 1

        name     = input("Name: ").strip()
        username = input("Username: ").strip().lower()
        email    = input("Email: ").strip().lower()
        mobile   = input("Mobile: ").strip()
        password = getpass.getpass("Password (min 12 chars): ")
        confirm  = getpass.getpass("Confirm password: ")

        if not name or len(name) > 100 or not re.fullmatch(r"[a-z0-9_]{3,50}", username):
            print("Invalid name (max 100 chars) or username (3-50 chars, lowercase letters/numbers/underscore).")
            return 1
        if not _EMAIL_RE.match(email):
            print("Invalid email.")
            return 1
        if not re.fullmatch(r"\+[1-9][0-9]{6,14}", mobile):
            print("Invalid mobile.")
            return 1
        if len(password) < 12 or password != confirm:
            print("Password must be at least 12 characters and match the confirmation.")
            return 1

        hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=12)).decode()
        with db.cursor() as cur:
            cur.execute(
                """
                INSERT INTO portal_users (name, mobile, username, email, password_hash, role, status, is_active)
                VALUES (%s, %s, %s, %s, %s, %s, %s, TRUE)
                """,
                (name, mobile, username, email, hashed, ROLE_SUPERADMIN, STATUS_APPROVED),
            )
        db.commit()
        print(f"Superadmin '{username}' created.")
        return 0

    except Exception as exc:
        db.rollback()
        print(f"Failed: {exc}")
        return 1
    finally:
        release_db_connection(db)
        close_pool()


if __name__ == "__main__":
    sys.exit(main())