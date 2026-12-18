"""Application entrypoint for FileGuard – File Integrity Monitoring System."""

from __future__ import annotations

from app import create_app, get_runtime

app = create_app()


if __name__ == "__main__":
    runtime = get_runtime(app)
    try:
        app.run(
            host=runtime.config.HOST,
            port=runtime.config.PORT,
            debug=runtime.config.DEBUG,
            use_reloader=False,
        )
    finally:
        runtime.shutdown()
