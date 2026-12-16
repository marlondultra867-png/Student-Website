import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import sqlite3
import sys
import time
from contextlib import contextmanager
from decimal import Decimal, ROUND_HALF_UP
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse


ROOT = Path(__file__).resolve().parent
DATABASE = ROOT / "nssu_grades.sqlite3"
HOST = "127.0.0.1"
PORT = int(os.environ.get("NSSU_PORT", "8000"))
SESSION_LIFETIME = 8 * 60 * 60
PASSWORD_ITERATIONS = 310_000
PASSWORD_MIN_LENGTH = 8
COOKIE_NAME = "NSSU_SESSION"
STUDENT_ID_PATTERN = re.compile(r"^[A-Za-z0-9._-]{2,30}$")


@contextmanager
def connect_db():
    connection = sqlite3.connect(DATABASE, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    try:
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def hash_password(password):
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PASSWORD_ITERATIONS
    )
    return f"pbkdf2_sha256${PASSWORD_ITERATIONS}${salt.hex()}${digest.hex()}"


def verify_password(password, encoded):
    try:
        algorithm, rounds, salt_hex, digest_hex = encoded.split("$")
        if algorithm != "pbkdf2_sha256":
            return False
        candidate = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), int(rounds)
        )
        return hmac.compare_digest(candidate.hex(), digest_hex)
    except (ValueError, TypeError):
        return False


def initialize_database():
    with connect_db() as db:
        db.executescript(
            """
            CREATE TABLE IF NOT EXISTS instructors (
                id INTEGER PRIMARY KEY,
                username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                password_hash TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sections (
                id INTEGER PRIMARY KEY,
                name TEXT NOT NULL UNIQUE COLLATE NOCASE
            );
            CREATE TABLE IF NOT EXISTS subjects (
                id INTEGER PRIMARY KEY,
                code TEXT NOT NULL UNIQUE COLLATE NOCASE,
                name TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS students (
                id INTEGER PRIMARY KEY,
                student_id TEXT NOT NULL UNIQUE COLLATE NOCASE,
                full_name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE COLLATE NOCASE,
                course TEXT NOT NULL,
                section_id INTEGER REFERENCES sections(id) ON DELETE SET NULL,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS grades (
                id INTEGER PRIMARY KEY,
                student_pk INTEGER NOT NULL REFERENCES students(id) ON DELETE CASCADE,
                subject_id INTEGER NOT NULL REFERENCES subjects(id) ON DELETE CASCADE,
                quiz_scores TEXT NOT NULL,
                activity_scores TEXT NOT NULL,
                midterm REAL NOT NULL CHECK(midterm >= 0 AND midterm <= 100),
                final_exam REAL NOT NULL CHECK(final_exam >= 0 AND final_exam <= 100),
                updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(student_pk, subject_id)
            );
            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                role TEXT NOT NULL CHECK(role IN ('instructor', 'student')),
                account_id INTEGER NOT NULL,
                expires_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_grades_student ON grades(student_pk);
            """
        )
        db.execute("INSERT OR IGNORE INTO sections(name) VALUES (?)", ("BSIT 2A",))
        db.execute(
            "INSERT OR IGNORE INTO subjects(code, name) VALUES (?, ?)",
            ("IT-201", "Data Structures"),
        )
        if db.execute("SELECT COUNT(*) FROM instructors").fetchone()[0] == 0:
            username = os.environ.get("NSSU_ADMIN_USERNAME", "instructor").strip()
            password = os.environ.get("NSSU_ADMIN_PASSWORD") or secrets.token_urlsafe(18)
            if len(username) < 3 or len(password) < PASSWORD_MIN_LENGTH:
                raise RuntimeError(
                    "NSSU_ADMIN_USERNAME must be at least 3 characters and "
                    "NSSU_ADMIN_PASSWORD must be at least 8 characters."
                )
            db.execute(
                "INSERT INTO instructors(username, password_hash) VALUES (?, ?)",
                (username, hash_password(password)),
            )
            if "NSSU_ADMIN_PASSWORD" not in os.environ:
                print(
                    "\nFirst-run instructor credentials (save this password now):\n"
                    f"  Username: {username}\n  Password: {password}\n",
                    file=sys.stderr,
                    flush=True,
                )


def clean_text(value, label, maximum=100, minimum=1):
    if not isinstance(value, str):
        raise ValueError(f"{label} is required.")
    value = value.strip()
    if not minimum <= len(value) <= maximum:
        raise ValueError(f"{label} must be between {minimum} and {maximum} characters.")
    return value


def parse_scores(value, label):
    if not isinstance(value, str):
        raise ValueError(f"Enter one or more {label.lower()} from 0 to 100.")
    pieces = [piece.strip() for piece in value.split(",")]
    if not pieces or any(not piece for piece in pieces):
        raise ValueError(f"Enter {label.lower()} as comma-separated numbers from 0 to 100.")
    if len(pieces) > 100:
        raise ValueError(f"Enter no more than 100 {label.lower()} at a time.")
    values = []
    for piece in pieces:
        try:
            score = float(piece)
        except ValueError:
            raise ValueError(f"Every {label.lower()} must be a number from 0 to 100.")
        if not 0 <= score <= 100:
            raise ValueError(f"Every {label.lower()} must be between 0 and 100.")
        values.append(score)
    return values


def parse_exam(value, label):
    try:
        number = float(value)
    except (TypeError, ValueError):
        raise ValueError(f"{label} must be a number from 0 to 100.")
    if not 0 <= number <= 100:
        raise ValueError(f"{label} must be between 0 and 100.")
    return number


def grade_result(quiz_scores, activity_scores, midterm, final_exam):
    quiz_average = sum(Decimal(str(score)) for score in quiz_scores) / len(quiz_scores)
    activity_average = sum(Decimal(str(score)) for score in activity_scores) / len(activity_scores)
    weighted_total = (
        quiz_average * Decimal("0.20")
        + activity_average * Decimal("0.20")
        + Decimal(str(midterm)) * Decimal("0.30")
        + Decimal(str(final_exam)) * Decimal("0.30")
    )
    total = float(weighted_total.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP))
    quiz_average = float(quiz_average.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP))
    activity_average = float(activity_average.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP))
    bands = [
        (97, "1.00"),
        (94, "1.25"),
        (91, "1.50"),
        (88, "1.75"),
        (85, "2.00"),
        (82, "2.25"),
        (79, "2.50"),
        (76, "2.75"),
        (75, "3.00"),
    ]
    equivalent = next((grade for cutoff, grade in bands if total >= cutoff), "5.00")
    if total >= 95:
        remark = "Outstanding"
    elif total >= 90:
        remark = "Excellent"
    elif total >= 85:
        remark = "Very Good"
    elif total >= 80:
        remark = "Good"
    elif total >= 75:
        remark = "Satisfactory"
    else:
        remark = "Failed"
    return {
        "quiz_average": round(quiz_average, 2),
        "activity_average": round(activity_average, 2),
        "midterm": round(midterm, 2),
        "final": round(final_exam, 2),
        "total": total,
        "equivalent": equivalent,
        "status": "Passed" if total >= 75 else "Failed",
        "remark": remark,
    }


def public_student(row):
    return {
        "id": row["id"],
        "student_id": row["student_id"],
        "full_name": row["full_name"],
        "email": row["email"],
        "course": row["course"],
        "section_id": row["section_id"],
        "section_name": row["section_name"],
    }


def read_student_grades(db, student_pk):
    rows = db.execute(
        """
        SELECT g.*, s.code AS subject_code, s.name AS subject_name
        FROM grades g JOIN subjects s ON s.id = g.subject_id
        WHERE g.student_pk = ?
        ORDER BY s.code
        """,
        (student_pk,),
    ).fetchall()
    grades = []
    for row in rows:
        quizzes = json.loads(row["quiz_scores"])
        activities = json.loads(row["activity_scores"])
        result = grade_result(quizzes, activities, row["midterm"], row["final_exam"])
        grades.append(
            {
                "subject_id": row["subject_id"],
                "subject_code": row["subject_code"],
                "subject_name": row["subject_name"],
                "quiz_scores": quizzes,
                "activity_scores": activities,
                **result,
            }
        )
    return grades


class ApplicationHandler(BaseHTTPRequestHandler):
    server_version = "NSSUAcademicPortal/1.0"

    def send_error(self, code, message=None, explain=None):
        if urlparse(self.path).path.startswith("/api/"):
            self.send_json(
                code,
                {"error": message or "The API request could not be completed."},
            )
            return
        super().send_error(code, message, explain)

    def send_security_headers(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "font-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; "
            "base-uri 'self'; form-action 'self'",
        )

    def send_json(self, status, data, extra_headers=None):
        payload = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_security_headers()
        if extra_headers:
            for name, value in extra_headers.items():
                self.send_header(name, value)
        self.end_headers()
        self.wfile.write(payload)

    def read_body(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            raise ValueError("Invalid request size.")
        if length < 1 or length > 1_000_000:
            raise ValueError("Request must contain valid JSON under 1 MB.")
        try:
            body = json.loads(self.rfile.read(length).decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise ValueError("Request must contain valid JSON.")
        if not isinstance(body, dict):
            raise ValueError("Request must be a JSON object.")
        return body

    def check_origin(self):
        origin = self.headers.get("Origin")
        if origin and urlparse(origin).netloc != self.headers.get("Host"):
            self.send_json(403, {"error": "Request origin was not accepted."})
            return False
        return True

    def get_session(self, db):
        cookie = SimpleCookie()
        cookie.load(self.headers.get("Cookie", ""))
        morsel = cookie.get(COOKIE_NAME)
        if not morsel:
            return None
        token_hash = hashlib.sha256(morsel.value.encode("utf-8")).hexdigest()
        row = db.execute(
            "SELECT role, account_id, expires_at FROM sessions WHERE token_hash = ?",
            (token_hash,),
        ).fetchone()
        if not row:
            return None
        if row["expires_at"] < int(time.time()):
            db.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
            return None
        return {"role": row["role"], "account_id": row["account_id"]}

    def require_role(self, db, role):
        session = self.get_session(db)
        if not session or session["role"] != role:
            self.send_json(401, {"error": "Please sign in with the required account."})
            return None
        return session

    def do_GET(self):
        path = urlparse(self.path).path
        if path in ("/", "/index.html", "/style.css", "/script.js"):
            return self.serve_asset(path)
        try:
            with connect_db() as db:
                if path == "/api/public-sections":
                    sections = [
                        dict(row)
                        for row in db.execute("SELECT id, name FROM sections ORDER BY name")
                    ]
                    return self.send_json(200, {"sections": sections})

                if path == "/api/session":
                    session = self.get_session(db)
                    if not session:
                        return self.send_json(200, {"authenticated": False})
                    if session["role"] == "instructor":
                        user = db.execute(
                            "SELECT username FROM instructors WHERE id = ?",
                            (session["account_id"],),
                        ).fetchone()
                        if not user:
                            return self.send_json(200, {"authenticated": False})
                        return self.send_json(
                            200,
                            {"authenticated": True, "role": "instructor", "name": user["username"]},
                        )
                    row = db.execute(
                        """
                        SELECT st.*, sec.name AS section_name FROM students st
                        LEFT JOIN sections sec ON sec.id = st.section_id WHERE st.id = ?
                        """,
                        (session["account_id"],),
                    ).fetchone()
                    if not row:
                        return self.send_json(200, {"authenticated": False})
                    return self.send_json(
                        200,
                        {"authenticated": True, "role": "student", "student": public_student(row)},
                    )

                if path == "/api/meta":
                    if not self.require_role(db, "instructor"):
                        return
                    sections = [
                        dict(row)
                        for row in db.execute("SELECT id, name FROM sections ORDER BY name")
                    ]
                    subjects = [
                        dict(row)
                        for row in db.execute("SELECT id, code, name FROM subjects ORDER BY code")
                    ]
                    return self.send_json(200, {"sections": sections, "subjects": subjects})

                if path == "/api/records":
                    if not self.require_role(db, "instructor"):
                        return
                    rows = db.execute(
                        """
                        SELECT st.*, sec.name AS section_name FROM students st
                        LEFT JOIN sections sec ON sec.id = st.section_id
                        ORDER BY st.full_name COLLATE NOCASE
                        """
                    ).fetchall()
                    records = []
                    for row in rows:
                        student = public_student(row)
                        student["grades"] = read_student_grades(db, row["id"])
                        records.append(student)
                    return self.send_json(200, {"records": records})

                if path == "/api/student/grades":
                    session = self.require_role(db, "student")
                    if not session:
                        return
                    row = db.execute(
                        """
                        SELECT st.*, sec.name AS section_name FROM students st
                        LEFT JOIN sections sec ON sec.id = st.section_id WHERE st.id = ?
                        """,
                        (session["account_id"],),
                    ).fetchone()
                    if not row:
                        return self.send_json(404, {"error": "Student account was not found."})
                    return self.send_json(
                        200,
                        {"student": public_student(row), "grades": read_student_grades(db, row["id"])},
                    )
            self.send_error(404, "Not found")
        except (sqlite3.Error, OSError) as exc:
            print(f"Request failed: {exc}", file=sys.stderr, flush=True)
            self.send_json(500, {"error": "A server error occurred. Please try again."})
        except Exception:
            logging.exception("Unexpected API error while handling GET %s", path)
            self.send_json(500, {"error": "A server error occurred. Please try again."})

    def serve_asset(self, path):
        relative = "index.html" if path == "/" else path.lstrip("/")
        if relative not in {"index.html", "style.css", "script.js"}:
            return self.send_error(404)
        try:
            content = (ROOT / relative).read_bytes()
        except OSError:
            return self.send_error(404)
        content_type = (
            "text/html; charset=utf-8"
            if relative.endswith(".html")
            else "text/css; charset=utf-8"
            if relative.endswith(".css")
            else "text/javascript; charset=utf-8"
        )
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-cache")
        self.send_security_headers()
        self.end_headers()
        self.wfile.write(content)

    def create_session(self, db, role, account_id, response):
        previous_cookie = SimpleCookie()
        previous_cookie.load(self.headers.get("Cookie", ""))
        previous_session = previous_cookie.get(COOKIE_NAME)
        if previous_session:
            previous_hash = hashlib.sha256(previous_session.value.encode("utf-8")).hexdigest()
            db.execute("DELETE FROM sessions WHERE token_hash = ?", (previous_hash,))
        token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        expires_at = int(time.time()) + SESSION_LIFETIME
        db.execute(
            "INSERT INTO sessions(token_hash, role, account_id, expires_at) VALUES (?, ?, ?, ?)",
            (token_hash, role, account_id, expires_at),
        )
        db.execute("DELETE FROM sessions WHERE expires_at < ?", (int(time.time()),))
        db.commit()
        response["authenticated"] = True
        return self.send_json(
            200,
            response,
            {
                "Set-Cookie": (
                    f"{COOKIE_NAME}={token}; HttpOnly; SameSite=Strict; Path=/; "
                    f"Max-Age={SESSION_LIFETIME}"
                )
            },
        )

    def do_POST(self):
        if not self.check_origin():
            return
        path = urlparse(self.path).path
        try:
            body = self.read_body()
        except ValueError as exc:
            return self.send_json(400, {"error": str(exc)})
        try:
            if path == "/api/login/instructor":
                username = clean_text(body.get("username"), "Username", 100)
                password = clean_text(body.get("password"), "Password", 200, 1)
                with connect_db() as db:
                    row = db.execute(
                        "SELECT id, password_hash FROM instructors WHERE username = ?",
                        (username,),
                    ).fetchone()
                    if not row or not verify_password(password, row["password_hash"]):
                        return self.send_json(401, {"error": "The username or password is incorrect."})
                    return self.create_session(db,
                        "instructor", row["id"], {"role": "instructor", "name": username}
                    )

            if path == "/api/login/student":
                student_id = clean_text(body.get("student_id"), "Student ID", 30)
                password = clean_text(body.get("password"), "Password", 200, 1)
                with connect_db() as db:
                    row = db.execute(
                        """
                        SELECT st.*, sec.name AS section_name FROM students st
                        LEFT JOIN sections sec ON sec.id = st.section_id
                        WHERE st.student_id = ?
                        """,
                        (student_id,),
                    ).fetchone()
                    if not row or not verify_password(password, row["password_hash"]):
                        return self.send_json(401, {"error": "The Student ID or password is incorrect."})
                    return self.create_session(db,
                        "student",
                        row["id"],
                        {"role": "student", "student": public_student(row)},
                    )

            if path == "/api/register":
                full_name = clean_text(body.get("full_name"), "Full name", 100)
                student_id = clean_text(body.get("student_id"), "Student ID", 30)
                if not STUDENT_ID_PATTERN.fullmatch(student_id):
                    raise ValueError("Student ID may contain letters, numbers, dots, underscores, and hyphens.")
                email = clean_text(body.get("email"), "Email address", 254).lower()
                if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
                    raise ValueError("Enter a valid email address.")
                course = clean_text(body.get("course"), "Program / course", 100)
                password = clean_text(body.get("password"), "Password", 200, PASSWORD_MIN_LENGTH)
                section_id = body.get("section_id") or None
                with connect_db() as db:
                    if section_id is not None:
                        section_id = int(section_id)
                        if not db.execute("SELECT 1 FROM sections WHERE id=?", (section_id,)).fetchone():
                            raise ValueError("Select an available section.")
                    cursor = db.execute(
                        """
                        INSERT INTO students(student_id, full_name, email, course, section_id, password_hash)
                        VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (student_id, full_name, email, course, section_id, hash_password(password)),
                    )
                    row = db.execute(
                        """
                        SELECT st.*, sec.name AS section_name FROM students st
                        LEFT JOIN sections sec ON sec.id = st.section_id WHERE st.id = ?
                        """,
                        (cursor.lastrowid,),
                    ).fetchone()
                    return self.create_session(db,
                        "student", row["id"], {"role": "student", "student": public_student(row)}
                    )

            if path == "/api/logout":
                with connect_db() as db:
                    cookie = SimpleCookie()
                    cookie.load(self.headers.get("Cookie", ""))
                    morsel = cookie.get(COOKIE_NAME)
                    if morsel:
                        token_hash = hashlib.sha256(morsel.value.encode("utf-8")).hexdigest()
                        db.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
                return self.send_json(
                    200,
                    {"ok": True},
                    {"Set-Cookie": f"{COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"},
                )

            if path in ("/api/students", "/api/sample"):
                with connect_db() as db:
                    if not self.require_role(db, "instructor"):
                        return
                    if path == "/api/students":
                        return self.create_student(db, body)
                    return self.load_sample_data(db)

            if path == "/api/grades":
                with connect_db() as db:
                    if not self.require_role(db, "instructor"):
                        return
                    try:
                        student_pk = int(body.get("student_pk", 0))
                    except (TypeError, ValueError):
                        raise ValueError("Select a valid student.")
                    return self.save_grade(db, student_pk, body)

            if path in ("/api/sections", "/api/subjects"):
                with connect_db() as db:
                    if not self.require_role(db, "instructor"):
                        return
                    return self.create_entity(db, path, body)
            self.send_json(404, {"error": "Endpoint not found."})
        except ValueError as exc:
            self.send_json(400, {"error": str(exc)})
        except sqlite3.IntegrityError as exc:
            message = str(exc).lower()
            if "students.student_id" in message:
                return self.send_json(409, {"error": "That Student ID is already in use."})
            if "students.email" in message:
                return self.send_json(409, {"error": "That email address is already in use."})
            if "sections.name" in message:
                return self.send_json(409, {"error": "That section already exists."})
            if "subjects.code" in message:
                return self.send_json(409, {"error": "That subject code already exists."})
            self.send_json(409, {"error": "This change conflicts with an existing class record."})
        except sqlite3.Error as exc:
            print(f"Request failed: {exc}", file=sys.stderr, flush=True)
            self.send_json(500, {"error": "A server error occurred. Please try again."})
        except Exception:
            logging.exception("Unexpected API error while handling POST %s", path)
            self.send_json(500, {"error": "A server error occurred. Please try again."})

    def create_student(self, db, body):
        full_name = clean_text(body.get("full_name"), "Full name", 100)
        student_id = clean_text(body.get("student_id"), "Student ID", 30)
        if not STUDENT_ID_PATTERN.fullmatch(student_id):
            raise ValueError("Student ID may contain letters, numbers, dots, underscores, and hyphens.")
        email = clean_text(body.get("email"), "Email address", 254).lower()
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
            raise ValueError("Enter a valid email address.")
        course = clean_text(body.get("course"), "Program / course", 100)
        password = clean_text(body.get("password"), "Initial password", 200, PASSWORD_MIN_LENGTH)
        section_id = body.get("section_id") or None
        if section_id is not None:
            section_id = int(section_id)
            if not db.execute("SELECT 1 FROM sections WHERE id=?", (section_id,)).fetchone():
                raise ValueError("Select an available section.")
        cursor = db.execute(
            """
            INSERT INTO students(student_id, full_name, email, course, section_id, password_hash)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (student_id, full_name, email, course, section_id, hash_password(password)),
        )
        self.send_json(201, {"ok": True, "student_pk": cursor.lastrowid})

    def save_grade(self, db, student_pk, body):
        if not db.execute("SELECT 1 FROM students WHERE id=?", (student_pk,)).fetchone():
            return self.send_json(404, {"error": "Student account was not found."})
        try:
            subject_id = int(body.get("subject_id", 0))
        except (TypeError, ValueError):
            raise ValueError("Select a valid subject.")
        if not db.execute("SELECT 1 FROM subjects WHERE id=?", (subject_id,)).fetchone():
            raise ValueError("Select a valid subject.")
        quizzes = parse_scores(body.get("quizzes"), "Quiz scores")
        activities = parse_scores(body.get("activities"), "Activity scores")
        midterm = parse_exam(body.get("midterm"), "Midterm exam")
        final_exam = parse_exam(body.get("final"), "Final exam")
        db.execute(
            """
            INSERT INTO grades(student_pk, subject_id, quiz_scores, activity_scores, midterm, final_exam)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(student_pk, subject_id) DO UPDATE SET
                quiz_scores=excluded.quiz_scores, activity_scores=excluded.activity_scores,
                midterm=excluded.midterm, final_exam=excluded.final_exam, updated_at=CURRENT_TIMESTAMP
            """,
            (student_pk, subject_id, json.dumps(quizzes), json.dumps(activities), midterm, final_exam),
        )
        self.send_json(200, {"ok": True, "grade": grade_result(quizzes, activities, midterm, final_exam)})

    def create_entity(self, db, path, body):
        name = clean_text(body.get("name"), "Name", 100)
        if path == "/api/sections":
            cursor = db.execute("INSERT INTO sections(name) VALUES (?)", (name,))
            return self.send_json(201, {"ok": True, "id": cursor.lastrowid, "name": name})
        code = clean_text(body.get("code"), "Subject code", 30)
        cursor = db.execute("INSERT INTO subjects(code, name) VALUES (?, ?)", (code, name))
        return self.send_json(201, {"ok": True, "id": cursor.lastrowid, "code": code, "name": name})

    def load_sample_data(self, db):
        db.execute("INSERT OR IGNORE INTO sections(name) VALUES (?)", ("BSIT 2A",))
        db.execute(
            "INSERT OR IGNORE INTO subjects(code, name) VALUES (?, ?)",
            ("IT-201", "Data Structures"),
        )
        section_id = db.execute("SELECT id FROM sections WHERE name=?", ("BSIT 2A",)).fetchone()["id"]
        subject_id = db.execute("SELECT id FROM subjects WHERE code=?", ("IT-201",)).fetchone()["id"]
        samples = [
            ("NSSU-2026-001", "Mikaela Reyes", "mikaela.reyes@example.edu.ph", "BS Information Technology", [92, 88, 95], [91, 94], 90, 94),
            ("NSSU-2026-002", "Joshua Dela Cruz", "joshua.delacruz@example.edu.ph", "BS Information Technology", [85, 90, 87], [88, 91], 84, 89),
            ("NSSU-2026-003", "Andrea Villanueva", "andrea.villanueva@example.edu.ph", "BS Information Technology", [78, 82, 80], [84, 76], 79, 81),
            ("NSSU-2026-004", "Paolo Mendoza", "paolo.mendoza@example.edu.ph", "BS Information Technology", [66, 72, 70], [74, 69], 68, 73),
        ]
        created = 0
        for student_id, name, email, course, quizzes, activities, midterm, final_exam in samples:
            existing = db.execute("SELECT id FROM students WHERE student_id=?", (student_id,)).fetchone()
            if existing:
                student_pk = existing["id"]
            else:
                cursor = db.execute(
                    """
                    INSERT INTO students(student_id, full_name, email, course, section_id, password_hash)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (student_id, name, email, course, section_id, hash_password("DemoPass123!")),
                )
                student_pk = cursor.lastrowid
                created += 1
            db.execute(
                """
                INSERT INTO grades(student_pk, subject_id, quiz_scores, activity_scores, midterm, final_exam)
                VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(student_pk, subject_id) DO NOTHING
                """,
                (student_pk, subject_id, json.dumps(quizzes), json.dumps(activities), midterm, final_exam),
            )
        self.send_json(
            200,
            {
                "ok": True,
                "message": f"Sample data ready. {created} student account(s) added; demo student password: DemoPass123!",
            },
        )

    def do_PUT(self):
        if not self.check_origin():
            return
        match = re.fullmatch(r"/api/(students|sections|subjects)/(\d+)", urlparse(self.path).path)
        if not match:
            return self.send_json(404, {"error": "Endpoint not found."})
        try:
            body = self.read_body()
            kind, raw_id = match.groups()
            entity_id = int(raw_id)
            with connect_db() as db:
                if not self.require_role(db, "instructor"):
                    return
                if kind == "students":
                    full_name = clean_text(body.get("full_name"), "Full name", 100)
                    student_id = clean_text(body.get("student_id"), "Student ID", 30)
                    if not STUDENT_ID_PATTERN.fullmatch(student_id):
                        raise ValueError("Student ID may contain letters, numbers, dots, underscores, and hyphens.")
                    email = clean_text(body.get("email"), "Email address", 254).lower()
                    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
                        raise ValueError("Enter a valid email address.")
                    course = clean_text(body.get("course"), "Program / course", 100)
                    section_id = body.get("section_id") or None
                    if section_id is not None:
                        section_id = int(section_id)
                        if not db.execute("SELECT 1 FROM sections WHERE id=?", (section_id,)).fetchone():
                            raise ValueError("Select an available section.")
                    password = body.get("password", "").strip()
                    if password and len(password) < PASSWORD_MIN_LENGTH:
                        raise ValueError("A new password must have at least 8 characters.")
                    if password:
                        db.execute(
                            "DELETE FROM sessions WHERE role='student' AND account_id=?",
                            (entity_id,),
                        )
                        db.execute(
                            """
                            UPDATE students SET student_id=?, full_name=?, email=?, course=?, section_id=?, password_hash=?
                            WHERE id=?
                            """,
                            (student_id, full_name, email, course, section_id, hash_password(password), entity_id),
                        )
                    else:
                        db.execute(
                            """
                            UPDATE students SET student_id=?, full_name=?, email=?, course=?, section_id=?
                            WHERE id=?
                            """,
                            (student_id, full_name, email, course, section_id, entity_id),
                        )
                    if not db.execute("SELECT changes()").fetchone()[0]:
                        return self.send_json(404, {"error": "Student account was not found."})
                    return self.send_json(200, {"ok": True})

                if kind == "sections":
                    name = clean_text(body.get("name"), "Section name", 100)
                    cursor = db.execute("UPDATE sections SET name=? WHERE id=?", (name, entity_id))
                else:
                    code = clean_text(body.get("code"), "Subject code", 30)
                    name = clean_text(body.get("name"), "Subject name", 100)
                    cursor = db.execute(
                        "UPDATE subjects SET code=?, name=? WHERE id=?", (code, name, entity_id)
                    )
                if cursor.rowcount == 0:
                    return self.send_json(404, {"error": "That class entry was not found."})
                return self.send_json(200, {"ok": True})
        except ValueError as exc:
            self.send_json(400, {"error": str(exc)})
        except sqlite3.IntegrityError as exc:
            message = str(exc).lower()
            if "students.student_id" in message:
                return self.send_json(409, {"error": "That Student ID is already in use."})
            if "students.email" in message:
                return self.send_json(409, {"error": "That email address is already in use."})
            if "sections.name" in message:
                return self.send_json(409, {"error": "That section already exists."})
            if "subjects.code" in message:
                return self.send_json(409, {"error": "That subject code already exists."})
            self.send_json(409, {"error": "This change conflicts with an existing class record."})
        except sqlite3.Error as exc:
            print(f"Request failed: {exc}", file=sys.stderr, flush=True)
            self.send_json(500, {"error": "A server error occurred. Please try again."})
        except Exception:
            logging.exception("Unexpected API error while handling PUT %s", path)
            self.send_json(500, {"error": "A server error occurred. Please try again."})

    def do_DELETE(self):
        if not self.check_origin():
            return
        path = urlparse(self.path).path
        match = re.fullmatch(r"/api/(students|sections|subjects)/(\d+)", path)
        try:
            with connect_db() as db:
                if not self.require_role(db, "instructor"):
                    return
                if path == "/api/grades":
                    db.execute("DELETE FROM grades")
                    return self.send_json(200, {"ok": True})
                if not match:
                    return self.send_json(404, {"error": "Endpoint not found."})
                kind, raw_id = match.groups()
                table = {"students": "students", "sections": "sections", "subjects": "subjects"}[kind]
                if kind == "students":
                    db.execute(
                        "DELETE FROM sessions WHERE role='student' AND account_id=?",
                        (int(raw_id),),
                    )
                cursor = db.execute(f"DELETE FROM {table} WHERE id=?", (int(raw_id),))
                if cursor.rowcount == 0:
                    return self.send_json(404, {"error": "That record was not found."})
                return self.send_json(200, {"ok": True})
        except sqlite3.Error as exc:
            print(f"Request failed: {exc}", file=sys.stderr, flush=True)
            self.send_json(500, {"error": "A server error occurred. Please try again."})
        except Exception:
            logging.exception("Unexpected API error while handling DELETE %s", path)
            self.send_json(500, {"error": "A server error occurred. Please try again."})


def main():
    initialize_database()
    server = ThreadingHTTPServer((HOST, PORT), ApplicationHandler)
    print(f"NSSU Student Grade Management System: http://{HOST}:{PORT}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nServer stopped.", flush=True)
    finally:
        server.server_close()


if __name__ == "__main__":
    main()