#!/usr/bin/env python3
"""Prepare a disposable Elastic/Kibana lab: set kibana_system's password and mint an API key.

Prints a single JSON object to stdout. The caller must mask the values before logging them.

Environment:
  ELASTIC_URL (default: http://127.0.0.1:19200)
  ELASTIC_PASSWORD (required; the elastic superuser password used only for initial setup)
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import secrets
import sys

import requests


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--url", default=os.environ.get("ELASTIC_URL", "http://127.0.0.1:19200")
    )
    parser.add_argument("--api-key-name", default="detops-live-elastic")
    args = parser.parse_args(argv)
    password = os.environ.get("ELASTIC_PASSWORD", "")
    if not password:
        print("error: set ELASTIC_PASSWORD", file=sys.stderr)
        return 2
    base_url = args.url.rstrip("/")
    credentials = ("elastic", password)
    kibana_password = "Kibana-" + secrets.token_hex(16) + "!aA1"
    try:
        response = requests.post(
            f"{base_url}/_security/user/kibana_system/_password",
            auth=credentials,
            json={"password": kibana_password},
            timeout=30,
        )
    except requests.RequestException as exc:
        print(f"error: could not set kibana_system password: {exc}", file=sys.stderr)
        return 1
    if response.status_code >= 400:
        print(
            f"error: could not set kibana_system password ({response.status_code}): "
            f"{response.text[:500]}",
            file=sys.stderr,
        )
        return 1
    try:
        response = requests.post(
            f"{base_url}/_security/api_key",
            auth=credentials,
            json={"name": args.api_key_name},
            timeout=30,
        )
    except requests.RequestException as exc:
        print(f"error: could not create Elastic API key: {exc}", file=sys.stderr)
        return 1
    if response.status_code >= 400:
        print(
            f"error: could not create Elastic API key ({response.status_code}): "
            f"{response.text[:500]}",
            file=sys.stderr,
        )
        return 1
    data = response.json()
    encoded = base64.b64encode(f"{data['id']}:{data['api_key']}".encode()).decode()
    print(
        json.dumps(
            {
                "kibana_system_password": kibana_password,
                "api_key": encoded,
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
