# FileGuard – Module 1: File System Monitoring Engine

Module 1 provides the real-time Watchdog-based file system monitoring engine for **FileGuard – File Integrity Monitoring System**. It validates and tracks multiple authorized directories and individual files simultaneously on Windows 11, normalizes OS file system events, and emits standardized events to downstream modules (Module 2: Hashing/Baselines, Module 3: Alerts/Database).

## Package Structure

```text
monitoring/
├── __init__.py           # Public exports and package logger configuration
├── directory_monitor.py  # Path validation, authorized roots, and target registry
├── event_handler.py      # Watchdog FileSystemEventHandler adapter
├── event_processor.py    # Event normalization, debouncing, stat safety, pub/sub
└── file_watcher.py       # Observer lifecycle, reload, and interruption detection
tests/
├── test_directory_monitor.py
├── test_event_handler.py
├── test_event_processor.py
└── test_file_watcher_integration.py
requirements.txt
```

## Features

- **Multi-Target Simultaneous Monitoring**: Watch multiple directories (recursive or non-recursive) and individual files concurrently.
- **Full Event Coverage**: Detects `created`, `modified`, `deleted`, `renamed` (same parent folder), `moved` (cross-folder), `access_error`, `service_started`, `service_stopped`, and `service_interrupted`.
- **Path Validation & Security**: Rejects `..` traversal, null bytes, Windows reserved device names (`CON`, `NUL`, `COM1`, etc.), non-existent/unreadable paths, and paths outside configured `allowed_roots`. Never modifies or deletes monitored files.
- **Windows 11 Compatibility**: Handles `ReadDirectoryChangesW` duplicate event bursts via configurable debouncing and transient sharing-violation retries.
- **Resilience & Interruption Detection**: Health monitor thread detects unexpected Watchdog observer termination or missing targets and emits `service_interrupted` / `access_error` events.

## Integration Contract (Members 2 & 3)

Subscribers registered via `watcher.subscribe(callback)` receive `FileEvent` objects whose `.to_dict()` method returns the standardized 7-field dictionary:

```json
{
  "event_id": "550e8400-e29b-41d4-a716-446655440000",
  "event_type": "modified",
  "file_name": "app_settings.json",
  "file_path": "D:\\FileGuard\\sample_watch_test\\app_settings.json",
  "old_path": null,
  "timestamp": "2026-12-16T07:20:00.123456Z",
  "file_size": 256
}
```

Supported `event_type` values:
- `created`, `modified`, `deleted`, `renamed`, `moved`
- `access_error`, `service_started`, `service_stopped`, `service_interrupted`

## Installation (Windows 11 PowerShell)

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Running Unit & Integration Tests

```powershell
.venv\Scripts\python.exe -m pytest -v
```

## Sample Manual Testing Instructions

Run a quick interactive test session in PowerShell from `D:\FileGuard`:

1. Create a temporary authorized folder:
   ```powershell
   mkdir sample_watch_test\sub
   ```
2. Start a watcher in Python (`python` inside `.venv`):
   ```python
   from pathlib import Path
   from monitoring import FileWatcher

   root = Path("sample_watch_test").resolve()
   watcher = FileWatcher(allowed_roots=[root])
   watcher.subscribe(lambda ev: print(ev.to_dict()))
   watcher.add_directory(root, recursive=True)
   watcher.start()
   ```
3. In another PowerShell window, perform file operations inside `sample_watch_test`:
   - **Create**: `Set-Content sample_watch_test\demo.txt "initial"` -> emits `created`
   - **Modify**: `Add-Content sample_watch_test\demo.txt "updated"` -> emits `modified` with updated `file_size`
   - **Rename**: `Rename-Item sample_watch_test\demo.txt demo_renamed.txt` -> emits `renamed` with `old_path`
   - **Move**: `Move-Item sample_watch_test\demo_renamed.txt sample_watch_test\sub\demo_renamed.txt` -> emits `moved` with `old_path`
   - **Delete**: `Remove-Item sample_watch_test\sub\demo_renamed.txt` -> emits `deleted` with `file_size: null`
4. Stop safely in the first Python session:
   ```python
   watcher.stop()
   ```
5. Clean up `sample_watch_test` when finished:
   ```powershell
   Remove-Item -Recurse -Force sample_watch_test
   ```


---

# FileGuard – Module 2: SHA-256 Hashing & Integrity Verification Engine

Module 2 provides cryptographic SHA-256 hashing, trusted baseline lifecycle management, periodic and real-time integrity verification, and strict administrator-only baseline approval.

## Module 2 Package Structure

```text
integrity/
├── __init__.py                # Public exports and package logger configuration
├── hash_engine.py             # Streaming SHA-256 hashing (64 KiB chunks) & path safety
├── baseline_manager.py        # Admin-only baseline generation, approval, & version history
├── integrity_checker.py       # Single/batch verification & Member 1 FileEvent integration
└── verification_scheduler.py  # Periodic background SHA-256 verification scheduler
tests/
├── test_hash_engine.py
├── test_baseline_manager.py
├── test_integrity_checker.py
└── test_verification_scheduler.py
```

## Module 2 Integration Contract (Members 1 & 3)

- **Accepts monitored targets & real-time events from Member 1**:
  - `BaselineManager.initialize_from_directory_monitor(monitor, actor)`
  - `IntegrityChecker.verify_all(directory_monitor=monitor)` or `monitored_paths=[...]`
  - `watcher.subscribe(checker.handle_monitoring_event)`
- **Integrates with Member 3's Database Layer**:
  - Implement `BaselineDatabaseInterface` or pass Member 3's DB functions to `CallbackBaselineStore(...)`, and optionally pass `persist_result_fn` to `IntegrityChecker(...)`.
- **Returns standardized `VerificationResult` records** whose `.to_dict()` matches:

```json
{
  "file_path": "D:\\FileGuard\\fileguard\\sample_watch_test\\app_settings.json",
  "original_hash": "a3f1c0...9e4b",
  "current_hash": "7c9d22...110a",
  "integrity_status": "violation",
  "verification_time": "2026-12-17T06:15:00.123456Z",
  "change_type": "modified"
}
```

### Status & Change Type Values
- `integrity_status`: `verified`, `violation`, `missing`, `unbaselined`, `access_error`
- `change_type`: `none`, `modified`, `missing`, `created`, `renamed`, `moved`, `access_error`

### Sample Verification Results (Batch Scan)

```json
[
  {
    "file_path": "D:\\FileGuard\\sample\\clean.txt",
    "original_hash": "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae",
    "current_hash": "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae",
    "integrity_status": "verified",
    "verification_time": "2026-12-17T06:18:10.441200Z",
    "change_type": "none"
  },
  {
    "file_path": "D:\\FileGuard\\sample\\modified.txt",
    "original_hash": "0682c5f2076f099c34cfdd15a9e063849ed437a49677e6fcc5b4198c76575be5",
    "current_hash": "7f83b1657ff1fc53b92dc18148a1d65dfc2d4b1fa3d677284addd200126d9069",
    "integrity_status": "violation",
    "verification_time": "2026-12-17T06:18:10.442100Z",
    "change_type": "modified"
  },
  {
    "file_path": "D:\\FileGuard\\sample\\deleted.txt",
    "original_hash": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    "current_hash": null,
    "integrity_status": "missing",
    "verification_time": "2026-12-17T06:18:10.443000Z",
    "change_type": "missing"
  },
  {
    "file_path": "D:\\FileGuard\\sample\\rogue.ps1",
    "original_hash": null,
    "current_hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "integrity_status": "unbaselined",
    "verification_time": "2026-12-17T06:18:10.444000Z",
    "change_type": "created"
  }
]
```

## Running Module 1 & Module 2 Tests (Windows 11 PowerShell)

From `D:\FileGuard\fileguard`:

```powershell
..\.venv\Scripts\python.exe -m pytest -v
```


---

# FileGuard – Module 3: Flask Backend & SQLite Database System

Module 3 provides the Flask application factory, REST API endpoints, environment-based configuration, and SQLite database layer connecting Module 1 (`monitoring/`) and Module 2 (`integrity/`).

## Module 3 Structure

```text
config.py                 # Environment-based Flask & security configuration
database/
├── __init__.py           # Public DB exports
├── db.py                 # Thread-safe SQLite connections & parameterized query helpers
├── init_db.py            # Automatic schema initialization & default user/settings seeding
└── models.py             # CRUD repositories, SQLiteBaselineStore, & stats aggregations
app/
├── __init__.py           # Flask create_app() factory & integrated FileGuardRuntime
├── routes.py             # Core routes (/, /health, /login, /logout, /me)
└── api.py                # REST API blueprint (/api/*)
tests/
├── test_database.py
└── test_backend_api.py
```

## SQLite Database Tables

1. `Users` — user credentials (`Werkzeug` PBKDF2 password hashes), roles (`admin`, `viewer`), active flag, timestamps.
2. `Monitored_Directories` — authorized directory paths, labels, `recursive` flag, creator FK.
3. `Monitored_Files` — tracked file paths, sizes, timestamps, `integrity_status`, `current_hash`, directory FK (`ON DELETE CASCADE`).
4. `File_Baselines` — versioned SHA-256 trusted baselines (`is_current`, `version`, `approved_by`, `notes`), file FK (`ON DELETE CASCADE`).
5. `Security_Events` — real-time & scheduled security alerts (`severity`, `status`, hashes, `old_path`, `change_type`).
6. `Audit_Logs` — SHA-256 hash-chained audit trail (`prev_hash`, `record_hash`) for tamper detection.
7. `Application_Settings` — runtime configuration parameters.

## Environment Configuration (`.env` or Process Env)

- `SECRET_KEY`: Flask session secret key.
- `DATABASE_PATH`: Path to SQLite database (default `data/fileguard.db`).
- `ALLOWED_MONITOR_ROOTS`: Semicolon- or comma-separated authorized root directories (default `monitored_workspace`).
- `VERIFICATION_INTERVAL_SECONDS`: Periodic verification interval in seconds (default `60`).
- `AUTO_START_MONITORING` / `AUTO_START_SCHEDULER`: `true` or `false` on app startup.
- `FILEGUARD_ADMIN_USER`, `FILEGUARD_ADMIN_EMAIL`, `FILEGUARD_ADMIN_PASSWORD`: Initial admin bootstrap credentials.
- `FILEGUARD_VIEWER_USER`, `FILEGUARD_VIEWER_EMAIL`, `FILEGUARD_VIEWER_PASSWORD`: Initial viewer bootstrap credentials.

## REST API Reference (`/api`)

| Method & Path | Role | Description |
|---|---|---|
| `POST /login` (`POST /api/auth/login`) | Public | Authenticate user and open session |
| `POST /logout` (`POST /api/auth/logout`) | Authenticated | Terminate session |
| `GET /health` | Public | DB connectivity, audit chain, and service status |
| `GET /api/directories` | Viewer+ | List/search monitored directories |
| `POST /api/directories` | Admin | Validate & add monitored directory + baseline files |
| `PATCH /api/directories/<id>` | Admin | Update directory label, recursion, or active flag |
| `DELETE /api/directories/<id>` | Admin | Remove directory from Watchdog & SQLite |
| `GET /api/files` | Viewer+ | List/search/filter monitored files (`status`, `directory_id`, `search`) |
| `GET /api/files/<id>` | Viewer+ | Get single file & baseline version history |
| `GET /api/events` | Viewer+ | List/filter security events (`severity`, `status`, `event_type`, `search`) |
| `PATCH /api/events/<id>` | Admin | Acknowledge or resolve security event |
| `DELETE /api/events/<id>` | Admin | Delete security event |
| `GET /api/integrity/status` | Viewer+ | Overall integrity summary + watcher/scheduler state |
| `POST /api/integrity/verify` | Admin | Trigger immediate SHA-256 verification scan |
| `GET /api/baselines` | Viewer+ | List current or historical baselines |
| `POST /api/baselines/approve` | Admin | Explicitly approve file's current hash as new baseline |
| `GET /api/dashboard/stats` | Viewer+ | Aggregated dashboard statistics & recent events |
| `GET /api/audit-logs` | Viewer+ | Filterable audit logs + chain verification result |
| `GET /api/audit-logs/verify` | Viewer+ | Verify SHA-256 audit log hash chain |
| `POST /api/monitoring/start` / `stop` | Admin | Start or stop Watchdog & scheduler |
| `GET/POST /api/users`, `PATCH /api/users/<id>` | Admin | Manage user accounts and roles |
| `GET /api/settings`, `PUT /api/settings` | Viewer+ / Admin | Read or update application settings |

## Running the Backend & Full Test Suite (Windows 11)

From `D:\FileGuard\fileguard`:

```powershell
# Initialize database standalone (optional; create_app initializes automatically)
..\.venv\Scripts\python.exe -m database.init_db

# Run Flask backend
..\.venv\Scripts\python.exe -m flask --app "app:create_app()" run --host 127.0.0.1 --port 5000

# Run all Module 1, 2, and 3 tests
..\.venv\Scripts\python.exe -m pytest -v
```


---

# FileGuard – Module 4: Authentication & Role-Based Access Control (RBAC)

Module 4 provides secure password hashing, session hardening, CSRF-protected login UI, and granular Admin/Viewer RBAC decorators integrated with Member 3's `Users` table and Flask application.

## Module 4 Structure

```text
security/
├── __init__.py           # Public exports for Member 3 & Member 6
├── password_manager.py   # Salted password hashing & password strength policy
├── permissions.py        # Admin/Viewer Role & Permission matrix + helpers
├── authorization.py      # @login_required, @admin_required, @role_required, @permission_required
└── authentication.py     # Session security, CSRF tokens, login validation, admin user creation
templates/
└── auth/
    └── login.html        # Dark-themed Bootstrap 5 login page with CSRF & password toggle
tests/
└── test_security_auth_rbac.py
```

## Role Permissions Summary

- **Admin (`admin`)**: Full monitoring & administrative control (`add_directory`, `remove_directory`, `manage_users`, `approve_baselines`, `change_settings`, `generate_reports`, `manage_alerts`, `control_monitoring`, `run_verification`, plus all Viewer read permissions).
- **Viewer (`viewer`)**: Read-only monitoring & report access (`view_dashboard`, `view_monitored_files`, `view_directories`, `view_integrity_status`, `view_security_alerts`, `view_activity_logs`, `download_reports`). Blocked with HTTP `403` on all configuration, user management, and baseline approval endpoints.

## Reusable Integration Helpers (Member 6)

- Route decorators: `@login_required`, `@admin_required`, `@role_required(...)`, `@permission_required(Permission.VIEW_DASHBOARD)`
- Template helpers injected automatically: `current_user`, `can_access(Permission.ADD_DIRECTORY)`, `has_permission(...)`, `csrf_token()`, `Role`, `Permission`.
- Testing command from `D:\FileGuard\fileguard`:
  ```powershell
  ..\.venv\Scripts\python.exe -m pytest -v
  ```


---

# FileGuard – Module 5: Security Alerts, Audit Hash-Chain & SMTP Notifications

Module 5 provides severity-classified security alerting, tamper-evident SHA-256 hash-chained audit logging, and environment-configured SMTP email notifications for Critical alerts.

## Module 5 Structure

```text
alerts/
├── __init__.py
├── severity.py           # Critical/High/Medium/Low classification & SeverityRules
├── alert_manager.py      # Alert generation, RBAC acknowledgement, & email routing
└── alert_history.py      # Search, filtering, & summary aggregations
audit/
├── __init__.py
├── hash_chain.py         # SHA-256 chain computation primitives
├── audit_logger.py       # Activity logger (login, directories, baselines, users, settings)
└── audit_verifier.py     # Hash-chain verification & tamper detection
notifications/
├── __init__.py
├── email_templates.py    # Plaintext & HTML alert notification templates
└── email_service.py      # Env-based SMTPConfig & EmailNotificationService
tests/
└── test_alerts_audit_notifications.py
.env.example
```

## Sample Security Alert Example

```json
{
  "id": 14,
  "event_id": "d290f1ee-6c54-4b01-90e6-d701748f0851",
  "event_type": "integrity_violation",
  "severity": "Critical",
  "file_name": "app_settings.json",
  "file_path": "D:\\FileGuard\\fileguard\\monitored_workspace\\app_settings.json",
  "old_path": null,
  "original_hash": "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae",
  "current_hash": "7f83b1657ff1fc53b92dc18148a1d65dfc2d4b1fa3d677284addd200126d9069",
  "file_size": 128,
  "integrity_status": "violation",
  "change_type": "modified",
  "details": "SHA-256 mismatch: baseline 2c26b46b68ffc68f... != current 7f83b1657ff1fc53...",
  "status": "open",
  "created_at": "2026-12-17T07:31:00.123456Z"
}
```

## Hash-Chained Audit Logging Security Note

Each `Audit_Logs` record links to the previous record's SHA-256 hash (`prev_hash` -> `record_hash`), allowing `AuditVerifier.verify()` (`GET /api/audit-logs/verify`) to detect altered fields, forged hashes, or deleted rows. **Limitation:** hash chaining makes tampering detectable, but it does not prevent an administrator with full direct SQLite database access from rewriting all subsequent rows and recomputing the entire chain unless chain checkpoints are anchored externally.

## SMTP Email Configuration (`.env` / Environment Variables)

```env
SMTP_ENABLED=true
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USE_TLS=true
SMTP_USERNAME=your-account@example.com
SMTP_PASSWORD=your-app-password
SMTP_FROM=fileguard-alerts@example.com
SMTP_TO=soc-team@example.com
SMTP_MIN_SEVERITY=Critical
```

Test SMTP connectivity via API (`POST /api/notifications/test`, Admin only) or run all Module 1–5 tests from `D:\FileGuard\fileguard`:

```powershell
..\.venv\Scripts\python.exe -m pytest -v
```
