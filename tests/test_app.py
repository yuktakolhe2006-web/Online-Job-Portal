import os
import unittest
from unittest.mock import patch

import jwt

from app import app


class PortalSmokeTests(unittest.TestCase):
    def setUp(self):
        self.client = app.test_client()

    def test_health_endpoint_does_not_require_database(self):
        response = self.client.get("/api/health")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["status"], "ok")

    def test_homepage_and_assets_are_served(self):
        for path in ("/", "/styles.css", "/app.js"):
            with self.subTest(path=path):
                response = self.client.get(path)
                self.assertEqual(response.status_code, 200)
                response.close()

    def test_environment_files_are_not_served(self):
        self.assertEqual(self.client.get("/public/.env").status_code, 404)

    def test_candidate_routes_require_a_session(self):
        response = self.client.get("/api/applications/mine")
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.get_json()["message"], "Please log in to continue.")

    def test_recruiter_can_publish_a_job_without_connecting_to_mysql(self):
        secret = "test-secret-for-session-signing-32"
        token = jwt.encode({"id": 7, "role": "recruiter"}, secret, algorithm="HS256")
        payload = {
            "title": "Product Designer",
            "company": "Good Work Studio",
            "location": "Remote",
            "category": "Design",
            "job_type": "Full-time",
            "description": "Work with a kind, collaborative team.",
        }
        with patch.dict(os.environ, {"JWT_SECRET": secret}):
            with patch("app.query", return_value=42) as database_query:
                response = self.client.post(
                    "/api/jobs",
                    json=payload,
                    headers={"Authorization": f"Bearer {token}"},
                )
        self.assertEqual(response.status_code, 201)
        self.assertEqual(response.get_json()["id"], 42)
        self.assertEqual(
            database_query.call_args.args[1],
            (7, "Product Designer", "Good Work Studio", "Remote", "Design",
             "Full-time", None, "Work with a kind, collaborative team.", ""),
        )
        self.assertTrue(database_query.call_args.kwargs["commit"])


if __name__ == "__main__":
    unittest.main()
