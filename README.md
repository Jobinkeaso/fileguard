# FileGuard – File Integrity Monitoring System

**FileGuard** is a modular, Python-based **File Integrity Monitoring (FIM)** and defensive cybersecurity application for Windows 11. It monitors authorized files and directories in real time using Watchdog, verifies file integrity with SHA-256 cryptographic baselines, enforces Admin/Viewer RBAC authentication, maintains hash-chained tamper-evident audit logs, dispatches SMTP email notifications on critical events, generates downloadable ReportLab PDF security reports, and visualizes live telemetry in a dark cybersecurity Bootstrap 5 + Chart.js dashboard.

## Complete Project Structure

```text
fileguard/
├── run.py                          # Application entrypoint (starts Flask + integrated runtime)
├── config.py                       # Environment-based Flask, DB, monitoring, and SMTP config
├── requirements.txt                # Python dependencies
├── .env.example                    # Sample environment configuration
├── app/
│   ├── __init__.py                 # Flask factory & integrated FileGuardRuntime (Modules 1-6)
│   ├── routes.py                   # Dashboard views, auth routes, & sidebar navigation pages
│   └── api.py                      # REST API endpoints (/api/*)
├── monitoring/                     # Module 1: Watchdog Real-Time File Monitoring Engine
│   ├── __init__.py
│   ├── directory_monitor.py        # Path validation, allowed roots, target scope
│   ├── event_handler.py            # Watchdog FileSystemEventHandler adapter
│   ├── event_processor.py          # Debouncing, rename/move detection, event pub/sub
│   └── file_watcher.py             # Observer lifecycle & service interruption detection
├── integrity/                      # Module 2: SHA-256 Hashing & Integrity Verification
│   ├── __init__.py
│   ├── hash_engine.py              # Streaming 64 KiB SHA-256 hashing & error retries
│   ├── baseline_manager.py         # Admin-only baseline creation, approvals, & history
│   ├── integrity_checker.py        # Single/batch verification & Member 1 event handler
│   └── verification_scheduler.py   # Periodic background verification scheduler
├── database/                       # Module 3: SQLite Database Layer (7 Tables)
│   ├── __init__.py
│   ├── db.py                       # Thread-safe WAL connections & parameterized queries
│   ├── init_db.py                  # Automatic schema creation & default seeding
│   └── models.py                   # CRUD repositories, SQLiteBaselineStore, & stats queries
├── security/                       # Module 4: Authentication & Role-Based Access Control
│   ├── __init__.py
│   ├── password_manager.py         # Salted password hashing & password strength policy
│   ├── permissions.py              # Admin & Viewer RBAC permission matrix
│   ├── authorization.py            # @login_required, @admin_required, @permission_required
│   └── authentication.py           # Session protection, CSRF tokens, admin user creation
├── alerts/                         # Module 5A: Security Alerts & Severity Classification
│   ├── __init__.py
│   ├── severity.py                 # Critical/High/Medium/Low rules
│   ├── alert_manager.py            # Alert generation, acknowledgement, & SMTP routing
│   └── alert_history.py            # Alert search, filtering, & summary aggregations
├── audit/                          # Module 5B: Hash-Chained Audit Logging
│   ├── __init__.py
│   ├── hash_chain.py               # SHA-256 chain computation primitives
│   ├── audit_logger.py             # Activity logging for auth, configs, baselines, alerts
│   └── audit_verifier.py           # Hash-chain verification & tamper detection
├── notifications/                  # Module 5C: SMTP Email Alert Delivery
│   ├── __init__.py
│   ├── email_templates.py          # Plaintext & HTML alert templates
│   └── email_service.py            # Env-configured SMTP delivery & async dispatch
├── modules/                        # Module 6: Analytics & ReportLab PDF Reporting
│   ├── __init__.py
│   ├── statistics.py               # Dashboard KPIs & 5 real-DB Chart.js datasets
│   └── report_generator.py         # ReportLab PDF security assessment report generator
├── templates/                      # Dark Cybersecurity UI (Bootstrap 5 + Chart.js)
│   ├── base.html
│   ├── dashboard.html
│   ├── monitoring.html
│   ├── directories.html
│   ├── alerts.html
│   ├── integrity.html
│   ├── activity_logs.html
│   ├── reports.html
│   ├── users.html
│   ├── settings.html
│   └── auth/login.html
├── static/
│   ├── css/style.css
│   └── js/dashboard.js
├── monitored_workspace/            # Sample monitored files for testing & demos
│   ├── configs/app_settings.json
│   └── policies/security_policy.conf
└── tests/                          # Full unit & integration test suite
```

## Windows 11 Installation & Execution

From `D:\FileGuard\fileguard`:

1. **Create & activate virtual environment** (if using a standalone venv inside `fileguard/`):
   ```powershell
   python -m venv .venv
   .venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```
   *(In this workspace, the shared virtual environment is located at `D:\FileGuard\.venv`.)*

2. **Configure environment variables**:
   ```powershell
   Copy-Item .env.example .env
   ```
   Edit `.env` to set a strong `SECRET_KEY`, `ALLOWED_MONITOR_ROOTS`, and optional `SMTP_*` credentials.

3. **Run FileGuard**:
   ```powershell
   ..\.venv\Scripts\python.exe run.py
   ```
   Open `http://127.0.0.1:5000` in your browser and sign in with your configured bootstrap credentials (`admin` / `FileGuard!Admin2026` or `analyst` / `FileGuard!Viewer2026` by default; change immediately in production).

## Running the Complete Test Suite

From `D:\FileGuard\fileguard`:

```powershell
..\.venv\Scripts\python.exe -m pytest -v
```

## Key Security Properties

- Passwords are stored exclusively as salted cryptographic hashes via `werkzeug.security`; plaintext passwords are never persisted.
- All monitored file paths are canonicalized and restricted to `ALLOWED_MONITOR_ROOTS`; `..` traversal, null bytes, and Windows reserved device names are rejected.
- Monitored files are opened strictly in read-only mode; FileGuard never modifies, executes, or deletes monitored files and never silently approves modified files.
- Audit logs are SHA-256 hash-chained (`prev_hash` -> `record_hash`) so row modifications or deletions are detectable via `AuditVerifier` (`/api/audit-logs/verify`). Note that hash chaining does not prevent a privileged administrator with direct SQLite access from rewriting and recomputing the entire chain unless hashes are externally anchored.
