import hashlib
import hmac
import os
import re
import secrets
import threading
from datetime import datetime, timedelta, timezone

from pymongo import ASCENDING, MongoClient
from pymongo.errors import PyMongoError


class DatabaseUnavailable(RuntimeError):
    pass


class EmailAlreadyRegistered(RuntimeError):
    pass


_client = None
_database = None
_database_lock = threading.Lock()
_SCRYPT_N = 2**14
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_LENGTH = 64
_SESSION_COOKIE_NAME = "ai_study_session"
_SESSION_DURATION = timedelta(hours=24)
_REMEMBERED_SESSION_DURATION = timedelta(days=30)


def _get_database():
    global _client, _database

    if _database is not None:
        return _database

    with _database_lock:
        if _database is not None:
            return _database

        uri = os.getenv("MONGODB_URI", "mongodb://127.0.0.1:27017")

        try:
            client = MongoClient(uri, serverSelectionTimeoutMS=5000)
            client.admin.command("ping")
            database = client[os.getenv("MONGODB_DATABASE", "ai_study_assistant")]
            database.users.create_index([("email", ASCENDING)], unique=True)
            database.sessions.create_index([("token_hash", ASCENDING)], unique=True)
            database.sessions.create_index(
                [("expires_at", ASCENDING)], expireAfterSeconds=0
            )
        except PyMongoError as error:
            raise DatabaseUnavailable(
                "Could not connect to MongoDB. Check that MongoDB is running and MONGODB_URI is correct."
            ) from error

        _client = client
        _database = database
        return _database


def _normalise_email(email):
    if not isinstance(email, str):
        raise ValueError("Please enter a valid email address.")

    email = email.strip().lower()
    if len(email) > 254 or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email):
        raise ValueError("Please enter a valid email address.")
    return email


def _password_hash(password):
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        dklen=_SCRYPT_LENGTH,
    )
    return "scrypt${}${}${}${}${}".format(
        _SCRYPT_N, _SCRYPT_R, _SCRYPT_P, salt.hex(), digest.hex()
    )


def _verify_password(password, encoded_hash):
    try:
        algorithm, n, r, p, salt_hex, digest_hex = encoded_hash.split("$")
        if algorithm != "scrypt":
            return False
        expected = bytes.fromhex(digest_hex)
        actual = hashlib.scrypt(
            password.encode("utf-8"),
            salt=bytes.fromhex(salt_hex),
            n=int(n),
            r=int(r),
            p=int(p),
            dklen=len(expected),
        )
    except (AttributeError, ValueError, TypeError):
        return False
    return hmac.compare_digest(actual, expected)


def create_user(name, email, password):
    if not isinstance(name, str):
        raise ValueError("Please enter your full name.")

    name = name.strip()
    if not re.fullmatch(r"[A-Za-z\s'-]{2,50}", name):
        raise ValueError(
            "Name must be 2–50 characters and use only letters, spaces, apostrophes, or hyphens."
        )
    if not isinstance(password, str) or len(password) < 6:
        raise ValueError("Password must be at least 6 characters long.")
    if len(password) > 128:
        raise ValueError("Password must be 128 characters or fewer.")
    if not re.search(r"[A-Za-z]", password) or not re.search(r"\d", password):
        raise ValueError("Password must include both letters and numbers.")

    email = _normalise_email(email)
    database = _get_database()
    document = {
        "name": name,
        "email": email,
        "password_hash": _password_hash(password),
        "created_at": datetime.now(timezone.utc),
    }

    try:
        result = database.users.insert_one(document)
    except PyMongoError as error:
        if getattr(error, "code", None) == 11000:
            raise EmailAlreadyRegistered(
                "This email is already registered. Please sign in instead."
            ) from error
        raise DatabaseUnavailable("Could not save your account to MongoDB.") from error

    document["_id"] = result.inserted_id
    return document


def authenticate_user(email, password):
    if not isinstance(password, str) or not password or len(password) > 128:
        return None

    email = _normalise_email(email)
    database = _get_database()
    user = database.users.find_one({"email": email})
    if not user or not _verify_password(password, user.get("password_hash")):
        return None
    return user


def create_session(user_id, remember_me=False):
    database = _get_database()
    duration = (
        _REMEMBERED_SESSION_DURATION if remember_me else _SESSION_DURATION
    )
    token = secrets.token_urlsafe(32)
    document = {
        "token_hash": hashlib.sha256(token.encode("utf-8")).hexdigest(),
        "user_id": user_id,
        "created_at": datetime.now(timezone.utc),
        "expires_at": datetime.now(timezone.utc) + duration,
    }

    try:
        database.sessions.insert_one(document)
    except PyMongoError as error:
        raise DatabaseUnavailable("Could not create a sign-in session.") from error
    return token, int(duration.total_seconds())


def get_user_for_session(token):
    if not token:
        return None

    database = _get_database()
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    try:
        session = database.sessions.find_one({
            "token_hash": token_hash,
            "expires_at": {"$gt": datetime.now(timezone.utc)},
        })
        if not session:
            return None
        return database.users.find_one({"_id": session["user_id"]})
    except PyMongoError as error:
        raise DatabaseUnavailable("Could not check the sign-in session.") from error


def delete_session(token):
    if not token:
        return

    database = _get_database()
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    try:
        database.sessions.delete_one({"token_hash": token_hash})
    except PyMongoError as error:
        raise DatabaseUnavailable("Could not end the sign-in session.") from error


def session_cookie(token, max_age):
    attributes = [
        f"{_SESSION_COOKIE_NAME}={token}",
        "Path=/",
        "HttpOnly",
        "SameSite=Lax",
        f"Max-Age={max_age}",
    ]
    if os.getenv("COOKIE_SECURE", "").lower() == "true":
        attributes.append("Secure")
    return "; ".join(attributes)


def cleared_session_cookie():
    return (
        f"{_SESSION_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0"
    )


def session_token_from_cookie(cookie_header):
    if not cookie_header:
        return None
    for item in cookie_header.split(";"):
        name, separator, value = item.strip().partition("=")
        if separator and name == _SESSION_COOKIE_NAME:
            return value
    return None


def public_user(user):
    return {"name": user["name"], "email": user["email"]}
