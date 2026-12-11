import os
import re
import secrets
from datetime import datetime, timedelta, timezone
from functools import wraps
from pathlib import Path

import bcrypt
import jwt
import mysql.connector
from dotenv import load_dotenv
from flask import Flask, abort, jsonify, request, send_from_directory
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from werkzeug.exceptions import HTTPException, RequestEntityTooLarge
from werkzeug.utils import secure_filename

ROOT = Path(__file__).resolve().parent
PUBLIC = ROOT / "public"
UPLOADS = ROOT / "uploads"
UPLOADS.mkdir(exist_ok=True)
load_dotenv(ROOT / ".env")

app = Flask(__name__, static_folder=None)
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024
limiter = Limiter(get_remote_address, app=app, storage_uri="memory://", default_limits=[])

TOKEN_COOKIE = "token"
TOKEN_LIFETIME = timedelta(days=1)
ALLOWED_ROLES = {"candidate", "recruiter", "admin"}
JOB_TYPES = {"Full-time", "Part-time", "Contract", "Internship", "Remote"}
APPLICATION_STATUSES = {"Submitted", "Under Review", "Shortlisted", "Rejected", "Hired"}
_connection_pool = None


def connection_pool():
    global _connection_pool
    if _connection_pool is None:
        _connection_pool = mysql.connector.pooling.MySQLConnectionPool(
            pool_name="careernest",
            pool_size=8,
            host=os.getenv("DB_HOST", "localhost"),
            port=int(os.getenv("DB_PORT", "3306")),
            user=os.getenv("DB_USER", "root"),
            password=os.getenv("DB_PASSWORD", ""),
            database=os.getenv("DB_NAME", "job_portal"),
            charset="utf8mb4",
        )
    return _connection_pool


def query(sql, params=(), *, one=False, commit=False):
    connection = connection_pool().get_connection()
    cursor = connection.cursor(dictionary=True)
    try:
        cursor.execute(sql, params)
        if commit:
            connection.commit()
            return cursor.lastrowid
        return cursor.fetchone() if one else cursor.fetchall()
    finally:
        cursor.close()
        connection.close()


def safe_user(user):
    fields = ("id", "name", "email", "role", "phone", "location", "headline", "skills", "resume_path")
    return {field: user.get(field) for field in fields}


def json_body():
    return request.get_json(silent=True) or {}


def issue_token(user):
    secret = os.getenv("JWT_SECRET")
    if not secret:
        raise RuntimeError("Set JWT_SECRET in your .env file before starting the server.")
    return jwt.encode(
        {"id": user["id"], "name": user["name"], "email": user["email"],
         "role": user["role"], "exp": datetime.now(timezone.utc) + TOKEN_LIFETIME},
        secret,
        algorithm="HS256",
    )


def sign_in(response, user):
    response.set_cookie(
        TOKEN_COOKIE,
        issue_token(user),
        httponly=True,
        secure=os.getenv("NODE_ENV") == "production",
        samesite="Lax",
        max_age=int(TOKEN_LIFETIME.total_seconds()),
    )
    return response


def require_auth(*roles):
    def decorate(handler):
        @wraps(handler)
        def wrapped(*args, **kwargs):
            token = request.cookies.get(TOKEN_COOKIE)
            if not token:
                token = (request.headers.get("Authorization", "").removeprefix("Bearer ")).strip()
            if not token:
                return jsonify(message="Please log in to continue."), 401
            try:
                user = jwt.decode(token, os.getenv("JWT_SECRET", ""), algorithms=["HS256"])
            except jwt.ExpiredSignatureError:
                return jsonify(message="Your session has expired. Please log in again."), 401
            except jwt.InvalidTokenError:
                return jsonify(message="Your session is invalid. Please log in again."), 401
            if roles and user.get("role") not in roles:
                return jsonify(message="You do not have permission to perform this action."), 403
            request.user = user
            return handler(*args, **kwargs)
        return wrapped
    return decorate


def owns_job(job_id):
    job = query("SELECT recruiter_id FROM jobs WHERE id=%s", (job_id,), one=True)
    if not job:
        return None, (jsonify(message="Job not found."), 404)
    if request.user["role"] != "admin" and job["recruiter_id"] != request.user["id"]:
        return None, (jsonify(message="You can only manage your own jobs."), 403)
    return job, None


@app.get("/")
def home():
    return send_from_directory(PUBLIC, "index.html")


@app.get("/styles.css")
def styles():
    return send_from_directory(PUBLIC, "styles.css")


@app.get("/app.js")
def frontend_script():
    return send_from_directory(PUBLIC, "app.js")


@app.get("/api/health")
def health():
    return jsonify(status="ok", app="Online Job Portal")


@app.post("/api/auth/register")
@limiter.limit("30 per 15 minutes")
def register():
    body = json_body()
    name = str(body.get("name", "")).strip()
    email = str(body.get("email", "")).strip().lower()
    password = body.get("password", "")
    role = body.get("role", "candidate")
    if not name or not email or not isinstance(password, str):
        return jsonify(message="Name, email and password are required."), 400
    if len(name) > 100 or len(email) > 150 or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        return jsonify(message="Please enter a valid name and email address."), 400
    if len(password) < 8:
        return jsonify(message="Password must contain at least 8 characters."), 400
    if len(password.encode()) > 72:
        return jsonify(message="Please choose a password no longer than 72 bytes."), 400
    if role not in {"candidate", "recruiter"}:
        return jsonify(message="Invalid account type."), 400
    password_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()
    try:
        user_id = query(
            "INSERT INTO users (name,email,password_hash,role) VALUES (%s,%s,%s,%s)",
            (name, email, password_hash, role), commit=True,
        )
    except mysql.connector.IntegrityError as error:
        if error.errno == 1062:
            return jsonify(message="An account with this email already exists."), 409
        raise
    user = query("SELECT * FROM users WHERE id=%s", (user_id,), one=True)
    return sign_in(jsonify(user=safe_user(user)), user), 201


@app.post("/api/auth/login")
@limiter.limit("30 per 15 minutes")
def login():
    body = json_body()
    email = str(body.get("email", "")).strip().lower()
    password = body.get("password", "")
    if not isinstance(password, str) or len(password.encode()) > 72:
        return jsonify(message="Invalid email or password."), 401
    user = query("SELECT * FROM users WHERE email=%s", (email,), one=True)
    valid = user and bcrypt.checkpw(
        password.encode(), user["password_hash"].encode()
    )
    if not valid:
        return jsonify(message="Invalid email or password."), 401
    return sign_in(jsonify(user=safe_user(user)), user)


@app.post("/api/auth/logout")
def logout():
    response = jsonify(message="Logged out.")
    response.delete_cookie(TOKEN_COOKIE, httponly=True, samesite="Lax",
                           secure=os.getenv("NODE_ENV") == "production")
    return response


@app.get("/api/auth/me")
@require_auth()
def current_session():
    user = query("SELECT * FROM users WHERE id=%s", (request.user["id"],), one=True)
    if not user:
        return jsonify(message="Account not found."), 401
    return jsonify(user=safe_user(user))


@app.get("/api/jobs")
def list_jobs():
    filters = json_body() if request.method == "POST" else request.args
    sql = (
        "SELECT j.id,j.title,j.company,j.location,j.category,j.job_type,j.salary,"
        "j.description,j.requirements,j.created_at,u.name AS recruiter_name "
        "FROM jobs j JOIN users u ON u.id=j.recruiter_id WHERE j.status='active'"
    )
    params = []
    keyword = str(filters.get("q", "")).strip()
    location = str(filters.get("location", "")).strip()
    category = str(filters.get("category", "")).strip()
    job_type = str(filters.get("type", "")).strip()
    if keyword:
        sql += " AND (j.title LIKE %s OR j.company LIKE %s OR j.description LIKE %s)"
        params.extend([f"%{keyword}%"] * 3)
    if location:
        sql += " AND j.location LIKE %s"
        params.append(f"%{location}%")
    if category:
        sql += " AND j.category=%s"
        params.append(category)
    if job_type:
        sql += " AND j.job_type=%s"
        params.append(job_type)
    sql += " ORDER BY j.created_at DESC"
    return jsonify(jobs=query(sql, tuple(params)))


@app.get("/api/jobs/<int:job_id>")
def get_job(job_id):
    job = query(
        "SELECT j.*,u.name AS recruiter_name FROM jobs j "
        "JOIN users u ON u.id=j.recruiter_id WHERE j.id=%s AND j.status='active'",
        (job_id,), one=True,
    )
    if not job:
        return jsonify(message="Job not found."), 404
    return jsonify(job=job)


@app.post("/api/jobs")
@require_auth("recruiter", "admin")
def create_job():
    body = json_body()
    required = ("title", "company", "location", "category", "description")
    if any(not str(body.get(field, "")).strip() for field in required):
        return jsonify(message="Please complete all required job fields."), 400
    job_type = body.get("job_type", "Full-time")
    if job_type not in JOB_TYPES:
        return jsonify(message="Please choose a valid job type."), 400
    job_id = query(
        "INSERT INTO jobs (recruiter_id,title,company,location,category,job_type,salary,description,requirements) "
        "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)",
        (request.user["id"], *(str(body[field]).strip() for field in required[:4]),
         job_type, body.get("salary") or None, str(body["description"]).strip(),
         str(body.get("requirements", "")).strip()),
        commit=True,
    )
    return jsonify(message="Job published successfully.", id=job_id), 201


@app.put("/api/jobs/<int:job_id>")
@require_auth("recruiter", "admin")
def update_job(job_id):
    _, error = owns_job(job_id)
    if error:
        return error
    body = json_body()
    required = ("title", "company", "location", "category", "description")
    if any(not str(body.get(field, "")).strip() for field in required):
        return jsonify(message="Please complete all required job fields."), 400
    job_type = body.get("job_type", "Full-time")
    if job_type not in JOB_TYPES:
        return jsonify(message="Please choose a valid job type."), 400
    query(
        "UPDATE jobs SET title=%s,company=%s,location=%s,category=%s,job_type=%s,salary=%s,"
        "description=%s,requirements=%s,status=%s WHERE id=%s",
        (str(body["title"]).strip(), str(body["company"]).strip(),
         str(body["location"]).strip(), str(body["category"]).strip(), job_type,
         body.get("salary") or None, str(body["description"]).strip(),
         str(body.get("requirements", "")).strip(),
         "closed" if body.get("status") == "closed" else "active", job_id),
        commit=True,
    )
    return jsonify(message="Job updated.")


@app.delete("/api/jobs/<int:job_id>")
@require_auth("recruiter", "admin")
def delete_job(job_id):
    _, error = owns_job(job_id)
    if error:
        return error
    query("DELETE FROM jobs WHERE id=%s", (job_id,), commit=True)
    return jsonify(message="Job deleted.")


@app.post("/api/applications/<int:job_id>")
@require_auth("candidate")
def apply_for_job(job_id):
    job = query("SELECT id FROM jobs WHERE id=%s AND status='active'", (job_id,), one=True)
    if not job:
        return jsonify(message="This job is no longer available."), 404
    body = json_body()
    cover_letter = str(body.get("cover_letter", ""))[:10000]
    try:
        application_id = query(
            "INSERT INTO applications (job_id,candidate_id,cover_letter) VALUES (%s,%s,%s)",
            (job_id, request.user["id"], cover_letter), commit=True,
        )
    except mysql.connector.IntegrityError as error:
        if error.errno == 1062:
            return jsonify(message="You have already applied for this job."), 409
        raise
    return jsonify(message="Your application has been submitted.", id=application_id), 201


@app.get("/api/applications/mine")
@require_auth("candidate")
def my_applications():
    applications = query(
        "SELECT a.id,a.status,a.applied_at,j.id AS job_id,j.title,j.company,j.location,j.job_type "
        "FROM applications a JOIN jobs j ON j.id=a.job_id WHERE a.candidate_id=%s "
        "ORDER BY a.applied_at DESC",
        (request.user["id"],),
    )
    return jsonify(applications=applications)


@app.get("/api/recruiter/jobs")
@require_auth("recruiter", "admin")
def recruiter_jobs():
    if request.user["role"] == "admin":
        jobs = query(
            "SELECT j.*,(SELECT COUNT(*) FROM applications a WHERE a.job_id=j.id) AS applicant_count "
            "FROM jobs j ORDER BY j.created_at DESC"
        )
    else:
        jobs = query(
            "SELECT j.*,(SELECT COUNT(*) FROM applications a WHERE a.job_id=j.id) AS applicant_count "
            "FROM jobs j WHERE j.recruiter_id=%s ORDER BY j.created_at DESC",
            (request.user["id"],),
        )
    return jsonify(jobs=jobs)


@app.get("/api/recruiter/jobs/<int:job_id>/applications")
@require_auth("recruiter", "admin")
def job_applications(job_id):
    _, error = owns_job(job_id)
    if error:
        return error
    applications = query(
        "SELECT a.id,a.status,a.cover_letter,a.applied_at,u.id AS candidate_id,u.name,u.email,"
        "u.phone,u.location,u.headline,u.skills,u.resume_path FROM applications a "
        "JOIN users u ON u.id=a.candidate_id WHERE a.job_id=%s ORDER BY a.applied_at DESC",
        (job_id,),
    )
    return jsonify(applications=applications)


@app.patch("/api/applications/<int:application_id>/status")
@require_auth("recruiter", "admin")
def update_application_status(application_id):
    status = json_body().get("status")
    if status not in APPLICATION_STATUSES:
        return jsonify(message="Invalid application status."), 400
    application = query(
        "SELECT j.recruiter_id FROM applications a JOIN jobs j ON j.id=a.job_id WHERE a.id=%s",
        (application_id,), one=True,
    )
    if not application:
        return jsonify(message="Application not found."), 404
    if request.user["role"] != "admin" and application["recruiter_id"] != request.user["id"]:
        return jsonify(message="Not your applicant."), 403
    query("UPDATE applications SET status=%s WHERE id=%s", (status, application_id), commit=True)
    return jsonify(message="Application status updated.")


@app.put("/api/profile")
@require_auth()
def update_profile():
    body = json_body()
    name = str(body.get("name", "")).strip()
    if not name:
        return jsonify(message="Your name is required."), 400
    query(
        "UPDATE users SET name=%s,phone=%s,location=%s,headline=%s,skills=%s WHERE id=%s",
        (name, str(body.get("phone", "")).strip(), str(body.get("location", "")).strip(),
         str(body.get("headline", "")).strip(), str(body.get("skills", "")).strip(),
         request.user["id"]),
        commit=True,
    )
    user = query("SELECT * FROM users WHERE id=%s", (request.user["id"],), one=True)
    return jsonify(user=safe_user(user), message="Profile saved.")


@app.post("/api/profile/resume")
@require_auth("candidate")
def upload_resume():
    uploaded = request.files.get("resume")
    if not uploaded or not uploaded.filename:
        return jsonify(message="Choose a resume file."), 400
    filename = secure_filename(uploaded.filename)
    extension = Path(filename).suffix.lower()
    if extension not in {".pdf", ".doc", ".docx"}:
        return jsonify(message="Only PDF, DOC or DOCX resumes are allowed."), 400
    stored_name = f"{datetime.now().timestamp():.0f}-{secrets.token_hex(8)}{extension}"
    uploaded.save(UPLOADS / stored_name)
    resume_path = f"/uploads/{stored_name}"
    query("UPDATE users SET resume_path=%s WHERE id=%s", (resume_path, request.user["id"]), commit=True)
    return jsonify(resume_path=resume_path, message="Resume uploaded.")


@app.get("/uploads/<path:filename>")
@require_auth()
def download_resume(filename):
    requested_path = f"/uploads/{secure_filename(filename)}"
    resume = query("SELECT id FROM users WHERE resume_path=%s", (requested_path,), one=True)
    if not resume:
        abort(404)
    if request.user["role"] != "admin" and resume["id"] != request.user["id"]:
        permitted = query(
            "SELECT 1 AS allowed FROM applications a JOIN jobs j ON j.id=a.job_id "
            "WHERE a.candidate_id=%s AND j.recruiter_id=%s LIMIT 1",
            (resume["id"], request.user["id"]), one=True,
        )
        if not permitted:
            abort(403)
    return send_from_directory(UPLOADS, secure_filename(filename), as_attachment=True)


@app.get("/api/admin/stats")
@require_auth("admin")
def admin_stats():
    users = query("SELECT COUNT(*) AS total FROM users", one=True)
    jobs = query("SELECT COUNT(*) AS total FROM jobs", one=True)
    applications = query("SELECT COUNT(*) AS total FROM applications", one=True)
    latest = query(
        "SELECT id,name,email,role,created_at FROM users ORDER BY created_at DESC LIMIT 12"
    )
    return jsonify(users=users["total"], jobs=jobs["total"],
                   applications=applications["total"], latest=latest)


@app.get("/api/admin/jobs")
@require_auth("admin")
def admin_jobs():
    jobs = query(
        "SELECT j.id,j.title,j.company,j.status,j.created_at,u.name AS recruiter "
        "FROM jobs j JOIN users u ON u.id=j.recruiter_id ORDER BY j.created_at DESC"
    )
    return jsonify(jobs=jobs)


@app.errorhandler(RequestEntityTooLarge)
def request_too_large(_error):
    return jsonify(message="The uploaded file is larger than the 5 MB limit."), 413


@app.errorhandler(Exception)
def handle_error(error):
    if isinstance(error, HTTPException):
        return error
    app.logger.exception("Unhandled request error")
    return jsonify(message="Something went wrong. Please try again."), 500


if __name__ == "__main__":
    if not os.getenv("JWT_SECRET"):
        raise RuntimeError("Set JWT_SECRET in your .env file before starting the server.")
    app.run(host="127.0.0.1", port=int(os.getenv("PORT", "3000")), debug=False)
