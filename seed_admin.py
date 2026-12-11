import os

import bcrypt
from dotenv import load_dotenv

from app import query

load_dotenv()


def main():
    name = os.getenv("ADMIN_NAME", "Portal Admin")
    email = os.getenv("ADMIN_EMAIL", "").strip().lower()
    password = os.getenv("ADMIN_PASSWORD", "")
    if not email or not password:
        raise RuntimeError("Set ADMIN_EMAIL and ADMIN_PASSWORD in your .env file.")
    password_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()
    query(
        "INSERT INTO users (name,email,password_hash,role) VALUES (%s,%s,%s,'admin') "
        "ON DUPLICATE KEY UPDATE name=VALUES(name),password_hash=VALUES(password_hash),role='admin'",
        (name, email, password_hash),
        commit=True,
    )
    print(f"Admin account ready: {email}")


if __name__ == "__main__":
    main()
