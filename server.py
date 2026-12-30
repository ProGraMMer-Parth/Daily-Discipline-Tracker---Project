"""Local development server for Daily Discipline Tracker.

Serves `daily_discipline_habit_tracker.html` alongside the `/api/*` auth and sync
endpoints using SQLite locally (or Upstash Redis if `.env.local` defines it).
"""

from __future__ import annotations

import os
from http.server import ThreadingHTTPServer

from backend_core import BASE_DIR, TrackerAPIHandler, get_store, load_local_env


class LocalTrackerHandler(TrackerAPIHandler):
    """HTTP handler enabling static HTML serving for local development."""

    serve_static = True


def main() -> None:
    """Start the local HTTP server."""
    load_local_env(BASE_DIR)
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "5500"))
    store = get_store()
    server = ThreadingHTTPServer((host, port), LocalTrackerHandler)
    print(
        f"Daily Discipline backend running on http://{host}:{port}/ (storage: {store.kind})",
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        store.close()


if __name__ == "__main__":
    main()
