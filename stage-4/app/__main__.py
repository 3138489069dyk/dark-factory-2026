"""Start the service: `python -m app` (PORT and STATE_DIR from the environment)."""
from __future__ import annotations

import os

from .server import serve

if __name__ == "__main__":
    serve(int(os.environ.get("PORT", "8080")), os.environ.get("STATE_DIR", "/data"))
