"""Stands in for the user's `_inference_db.py` in the root-owned copy of the completion scripts.

The original asks a program in the user's home which server to call. Here the server is fixed; only the token is the
user's, handed over by systemd (LoadCredential=oauth:...).
"""

import os
from pathlib import Path
from typing import Any

BASE = "https://api.anthropic.com/v1"


def resolve(entry: str, path: str = "", model: str = "") -> dict[str, Any]:
    if entry != "anthropic-oauth":
        raise SystemExit(f"{entry}: only Anthropic is approved here")
    token = (Path(os.environ["CREDENTIALS_DIRECTORY"]) / "oauth").read_text()
    headers = {"Authorization": f"Bearer {token}", "anthropic-version": "2023-06-01"}
    return {"url": BASE + path, "headers": headers, "params": {}}
