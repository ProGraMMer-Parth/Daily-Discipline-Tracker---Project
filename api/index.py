"""Vercel Python Serverless Function entrypoint routing all `/api/*` requests."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT_DIR = str(Path(__file__).resolve().parent.parent)
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from backend_core import TrackerAPIHandler


class handler(TrackerAPIHandler):
    """Vercel Serverless Function handler inheriting all API routes without static serving."""

    serve_static = False
