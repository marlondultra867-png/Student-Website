import http.cookiejar
import json
import os
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import HTTPCookieProcessor, Request, build_opener
from unittest.mock import patch

import server as application


class StudentLoginApiTests(unittest.TestCase):
    def setUp(self):
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.previous_database = application.DATABASE
        self.previous_password_iterations = application.PASSWORD_ITERATIONS
        self.previous_username = os.environ.get("NSSU_ADMIN_USERNAME")
        self.previous_password = os.environ.get("NSSU_ADMIN_PASSWORD")
        application.DATABASE = Path(self.temporary_directory.name) / "test.sqlite3"
        application.PASSWORD_ITERATIONS = 10_000
        os.environ["NSSU_ADMIN_USERNAME"] = "test-instructor"
        os.environ["NSSU_ADMIN_PASSWORD"] = "TestInstructor123!"
        application.initialize_database()

        self.httpd = application.ThreadingHTTPServer(
            ("127.0.0.1", 0), application.ApplicationHandler
        )
        self.base_url = f"http://127.0.0.1:{self.httpd.server_port}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.opener = build_opener(HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def tearDown(self):
        self.httpd.shutdown()
        self.thread.join(timeout=5)
        self.httpd.server_close()
        application.DATABASE = self.previous_database
        application.PASSWORD_ITERATIONS = self.previous_password_iterations
        if self.previous_username is None:
            os.environ.pop("NSSU_ADMIN_USERNAME", None)
        else:
            os.environ["NSSU_ADMIN_USERNAME"] = self.previous_username
        if self.previous_password is None:
            os.environ.pop("NSSU_ADMIN_PASSWORD", None)
        else:
            os.environ["NSSU_ADMIN_PASSWORD"] = self.previous_password
        self.temporary_directory.cleanup()

    def post_json(self, path, payload, opener=None):
        request = Request(
            self.base_url + path,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            response = (opener or self.opener).open(request, timeout=5)
        except HTTPError as error:
            response = error
        with response:
            self.assertIn("application/json", response.headers.get("Content-Type", ""))
            return response.status, json.loads(response.read().decode("utf-8"))

    def test_registration_creates_account_and_student_can_log_in(self):
        registration_status, registration = self.post_json(
            "/api/register",
            {
                "full_name": "Registration Test Student",
                "student_id": "TEST-LOGIN-001",
                "email": "registration-test@example.invalid",
                "course": "BS Information Technology",
                "password": "StudentTest123!",
                "section_id": "",
            },
        )
        self.assertEqual(registration_status, 200)
        self.assertTrue(registration["authenticated"])
        self.assertEqual(registration["role"], "student")
        self.assertEqual(registration["student"]["student_id"], "TEST-LOGIN-001")

        self.post_json("/api/logout", {})
        login_status, login = self.post_json(
            "/api/login/student",
            {"student_id": "TEST-LOGIN-001", "password": "StudentTest123!"},
        )
        self.assertEqual(login_status, 200)
        self.assertTrue(login["authenticated"])
        self.assertEqual(login["role"], "student")

        with self.opener.open(self.base_url + "/api/student/grades", timeout=5) as response:
            self.assertEqual(response.status, 200)
            self.assertEqual(
                json.loads(response.read().decode("utf-8"))["student"]["student_id"],
                "TEST-LOGIN-001",
            )

    def test_invalid_student_password_returns_json_401(self):
        self.post_json(
            "/api/register",
            {
                "full_name": "Wrong Password Test",
                "student_id": "TEST-LOGIN-002",
                "email": "wrong-password@example.invalid",
                "course": "BS Information Technology",
                "password": "StudentTest123!",
                "section_id": "",
            },
        )
        self.post_json("/api/logout", {})
        status, response = self.post_json(
            "/api/login/student",
            {"student_id": "TEST-LOGIN-002", "password": "incorrect-password"},
        )
        self.assertEqual(status, 401)
        self.assertIn("incorrect", response["error"].lower())

    def test_instructor_login_returns_json_and_authenticates(self):
        status, response = self.post_json(
            "/api/login/instructor",
            {"username": "test-instructor", "password": "TestInstructor123!"},
        )
        self.assertEqual(status, 200)
        self.assertTrue(response["authenticated"])
        self.assertEqual(response["role"], "instructor")

    def test_unknown_api_route_returns_json_not_html(self):
        request = Request(self.base_url + "/api/missing", method="GET")
        try:
            response = self.opener.open(request, timeout=5)
        except HTTPError as error:
            response = error
        with response:
            self.assertEqual(response.status, 404)
            self.assertIn("application/json", response.headers.get("Content-Type", ""))
            self.assertIn("error", json.loads(response.read().decode("utf-8")))

    def test_login_database_error_returns_json_500(self):
        with patch.object(
            application,
            "connect_db",
            side_effect=sqlite3.OperationalError("simulated database outage"),
        ):
            status, response = self.post_json(
                "/api/login/student",
                {"student_id": "TEST-LOGIN-001", "password": "StudentTest123!"},
            )
        self.assertEqual(status, 500)
        self.assertEqual(
            response["error"], "A server error occurred. Please try again."
        )


if __name__ == "__main__":
    unittest.main()
