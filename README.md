# CareerNest — Online Job Portal

A welcoming, responsive job portal built with HTML, CSS, JavaScript, Python (Flask) and MySQL.

## Features
- Candidate and recruiter registration/login; admin role supported
- Password hashing with bcrypt and signed JWT in an HTTP-only cookie
- Public job search by keyword, location, category and job type
- Recruiters can create and delete their own job listings and review applicants
- Candidates can maintain a profile, upload a resume (PDF/DOC/DOCX, max 5 MB), apply once per job and track application status
- Admin overview with user, job and application counts
- Private resume downloads for the candidate, their job's recruiter, and admins
- Responsive desktop and mobile UI

## Requirements
- Python 3.10 or newer
- MySQL 8 or compatible MySQL server
- pip

## Step-by-step setup (Windows)
1. Install Python 3.10+ and MySQL Community Server.
2. Open the project folder in VS Code and run `py -m venv .venv`, then `.venv\Scripts\activate`.
3. Install dependencies with `py -m pip install -r requirements.txt`.
4. Create the database: open MySQL Workbench, connect to your local MySQL server, open `database/schema.sql`, and execute the whole script. It creates the `job_portal` database and its `users`, `jobs`, and `applications` tables.
5. Copy `.env.example` to a new file named `.env`. Update `DB_USER` and `DB_PASSWORD` for your MySQL account. Set a long, unique `JWT_SECRET` and unique admin credentials.
6. Create the admin account with `py seed_admin.py`.
7. Start CareerNest with `py app.py`.
8. Open http://localhost:3000 in your browser.

## First-time testing
- Candidate: register at the site with account type `Job seeker / Candidate`, then search jobs and apply.
- Recruiter: log out, register with account type `Recruiter / Employer`, open Dashboard → Post a job, then review applicants under My job posts.
- Admin: log in with the credentials configured in `.env`; open Dashboard → Admin overview.

## How the project works
1. `public/index.html`, `public/styles.css`, and `public/app.js` create the user interface and call backend endpoints using `fetch()`.
2. `app.py` serves the site and JSON API, validates requests, verifies signed sessions, and enforces account roles.
3. Python's MySQL connection pool stores account, job, and application data. SQL values are parameterized.
4. `database/schema.sql` creates relational tables. A user can own many jobs; jobs and candidates connect through applications.
5. Resume files are stored in the local `uploads/` directory. Downloads are limited to the candidate, their job's recruiter, and admins.

## Main API routes
| Method | Endpoint | Purpose |
|---|---|---|
| POST | `/api/auth/register` | Create candidate/recruiter account |
| POST | `/api/auth/login` | Log in |
| POST | `/api/auth/logout` | Log out |
| GET | `/api/auth/me` | Current user session |
| GET | `/api/jobs` | Search active jobs |
| GET | `/api/jobs/:id` | Job details |
| POST/PUT/DELETE | `/api/jobs` or `/api/jobs/:id` | Recruiter job management |
| POST | `/api/applications/:jobId` | Apply for a job |
| GET | `/api/applications/mine` | Candidate application history |
| GET | `/api/recruiter/jobs` | Recruiter job list |
| GET | `/api/recruiter/jobs/:id/applications` | View applicants |
| PATCH | `/api/applications/:id/status` | Update application status |
| PUT | `/api/profile` | Update profile |
| POST | `/api/profile/resume` | Upload resume |
| GET | `/api/admin/stats` | Admin dashboard metrics |

## Important notes
- Never upload your `.env` file or real credentials to GitHub. `.env` is ignored by `.gitignore`.
- This is an educational project starter, not a production-ready recruitment service. Before public deployment, add email verification, password reset, upload malware scanning, audit logs, backups, privacy/terms pages, and HTTPS. Use a unique admin password and a strong secret key. Keep `.env` out of source control.
- If MySQL reports an access-denied error, check `DB_USER` and `DB_PASSWORD` in `.env`. If the connection is refused, start MySQL and check the host and port. If port 3000 is busy, change `PORT` in `.env`.
