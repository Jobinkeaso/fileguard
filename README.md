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
