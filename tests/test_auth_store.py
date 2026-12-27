from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from pymongo.errors import DuplicateKeyError

import auth_store


class FakeCollection:
    def __init__(self, is_users=False):
        self.documents = []
        self.is_users = is_users
        self.next_id = 1

    def insert_one(self, document):
        if self.is_users and any(
            existing["email"] == document["email"] for existing in self.documents
        ):
            raise DuplicateKeyError("duplicate email", code=11000)

        stored = dict(document)
        stored["_id"] = self.next_id
        self.next_id += 1
        self.documents.append(stored)
        return SimpleNamespace(inserted_id=stored["_id"])

    def find_one(self, query):
        for document in self.documents:
            if any(
                document.get(key) != value
                for key, value in query.items()
                if not isinstance(value, dict)
            ):
                continue
            expiry = query.get("expires_at", {}).get("$gt")
            if expiry is not None and not document["expires_at"] > expiry:
                continue
            return document
        return None

    def delete_one(self, query):
        self.documents = [
            document for document in self.documents
            if any(document.get(key) != value for key, value in query.items())
        ]


class FakeDatabase:
    def __init__(self):
        self.users = FakeCollection(is_users=True)
        self.sessions = FakeCollection()


class AuthStoreTests(TestCase):
    def setUp(self):
        self.database = FakeDatabase()
        self.database_patch = patch.object(auth_store, "_database", self.database)
        self.database_patch.start()

    def tearDown(self):
        self.database_patch.stop()

    def test_registration_hashes_password_and_login_is_case_insensitive(self):
        user = auth_store.create_user("A Student", "Student@Example.com", "study123")

        self.assertNotEqual(user["password_hash"], "study123")
        self.assertNotIn("password", user)
        authenticated = auth_store.authenticate_user("STUDENT@example.com", "study123")
        self.assertEqual(authenticated["_id"], user["_id"])
        self.assertIsNone(auth_store.authenticate_user("student@example.com", "wrong123"))

    def test_duplicate_email_is_rejected_case_insensitively(self):
        auth_store.create_user("A Student", "student@example.com", "study123")

        with self.assertRaises(auth_store.EmailAlreadyRegistered):
            auth_store.create_user("Another Student", "STUDENT@example.com", "study123")

    def test_session_token_is_hashed_and_can_be_revoked(self):
        user = auth_store.create_user("A Student", "student@example.com", "study123")
        token, max_age = auth_store.create_session(user["_id"])

        self.assertGreater(max_age, 0)
        self.assertNotEqual(
            self.database.sessions.documents[0]["token_hash"], token
        )
        self.assertEqual(auth_store.get_user_for_session(token)["_id"], user["_id"])
        auth_store.delete_session(token)
        self.assertIsNone(auth_store.get_user_for_session(token))

    def test_invalid_email_and_password_are_rejected(self):
        with self.assertRaises(ValueError):
            auth_store.create_user("A Student", "not-an-email", "study123")
        with self.assertRaises(ValueError):
            auth_store.create_user("A Student", "student@example.com", "weakpw")

    def test_session_cookie_is_http_only_and_same_site(self):
        cookie = auth_store.session_cookie("opaque-token", 3600)

        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Lax", cookie)
        self.assertEqual(
            auth_store.session_token_from_cookie(
                "theme=dark; " + cookie.split(";")[0]
            ),
            "opaque-token",
        )
        self.assertEqual(auth_store.session_token_from_cookie(auth_store.cleared_session_cookie()), "")
