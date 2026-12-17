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
