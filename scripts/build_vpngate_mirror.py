#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
import urllib.request
import urllib.error
import http.client
from datetime import datetime, timezone
from pathlib import Path


ROOT_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT_DIR))

import snapshot_utils


DEFAULT_SOURCE = "https://www.vpngate.net/api/iphone/"
PUBLISHED_META = "https://liulangdegezi.github.io/aimili-vpngate-plus/vpngate.meta.json"
MIRROR_AGE_ALERT_SECONDS = 7200


class OversizeSnapshot(ValueError):
    pass


class TruncatedSnapshot(OSError):
    pass


def classify_failure(exc: Exception) -> str:
    # HTTPError is also a URLError and must be classified first.
    if isinstance(exc, urllib.error.HTTPError):
        return "transient" if exc.code in (408, 429) or 500 <= exc.code <= 599 else "validation"
    if isinstance(exc, (urllib.error.URLError, OSError, http.client.IncompleteRead,
                        http.client.RemoteDisconnected)):
        return "transient"
    if isinstance(exc, (ValueError, UnicodeError)):
        return "validation"
    return "unknown"


def report_published_age(timeout: int) -> None:
    age: float | str = "unavailable"
    try:
        with urllib.request.urlopen(PUBLISHED_META, timeout=timeout) as response:
            generated = float(json.loads(response.read(65536))["generated_at"])
        age = max(0.0, time.time() - generated)
        if age > MIRROR_AGE_ALERT_SECONDS:
            print("::error::Published mirror is more than two hours old")
    except Exception:
        pass
    print(json.dumps({"mirror_age": age, "source_age": "unavailable"}), flush=True)


def fetch_with_retry(url: str, timeout: int, output_dir: Path) -> tuple[str, dict]:
    for attempt in range(2):
        try:
            text = fetch_snapshot(url, timeout)
            summary = snapshot_utils.snapshot_summary(text)
            if attempt:
                print(json.dumps({"class": "transient", "retried": True,
                                  "retry_outcome": "success"}), flush=True)
            return text, summary
        except Exception as exc:
            category = classify_failure(exc)
            raw = getattr(exc, "snapshot_bytes", b"")
            if not raw and "text" in locals():
                raw = text.encode("utf-8")
            evidence = snapshot_evidence(raw)
            retry = category == "transient" and attempt == 0
            print(json.dumps({"class": category, "exception": repr(exc),
                              "retried": bool(attempt),
                              "retry_outcome": "scheduled" if retry else "failed",
                              **evidence}), flush=True)
            if evidence:
                atomic_write(output_dir / "rejected-snapshot.bin", raw)
            if category == "validation":
                print(f"::error::Snapshot validation failed: {exc}", flush=True)
                print(json.dumps({"validation_error": str(exc), **evidence}), flush=True)
            if not retry:
                raise
            time.sleep(30)


def fetch_snapshot(url: str, timeout: int) -> str:
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": "AimiliVPN-Mirror/1.0",
            "Accept": "text/plain,*/*",
        },
    )
    chunks: list[bytes] = []
    total = 0
    with urllib.request.urlopen(request, timeout=timeout) as response:
        if getattr(response, "status", 200) != 200:
            raise urllib.error.HTTPError(url, response.status, "Unexpected status", response.headers, None)
        try:
            while True:
                chunk = response.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > snapshot_utils.MAX_SNAPSHOT_BYTES:
                    raise OversizeSnapshot("VPNGate response exceeds the size limit")
                chunks.append(chunk)
            length = response.headers.get("Content-Length")
            if length is not None:
                try:
                    expected = int(length)
                except (TypeError, ValueError):
                    raise TruncatedSnapshot(f"Invalid Content-Length: {length}")
                if total != expected:
                    raise TruncatedSnapshot(f"Content-Length mismatch: expected {expected}, received {total}")
        except Exception as exc:
            try:
                partial = exc.partial if isinstance(exc, http.client.IncompleteRead) else b""
                exc.snapshot_bytes = b"".join(chunks) + partial
            except Exception:
                pass
            raise
    raw = b"".join(chunks)
    try:
        return raw.decode("utf-8", errors="strict")
    except UnicodeError as exc:
        exc.snapshot_bytes = raw
        raise


def snapshot_evidence(raw: bytes) -> dict:
    if not raw:
        return {}
    text = raw.decode("utf-8", errors="replace")
    rows = [line for line in text.splitlines() if line.strip() and not line.startswith(("*", "#"))]
    parsed = 0
    try:
        parsed = len(snapshot_utils.parse_and_validate_snapshot(text))
    except Exception:
        pass
    return {"row_count": len(rows), "skipped_row_count": max(0, len(rows) - parsed),
            "byte_count": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def atomic_write(path: Path, content: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp_path = path.with_suffix(path.suffix + ".tmp")
    temp_path.write_bytes(content)
    temp_path.replace(path)


def main() -> None:
    parser = argparse.ArgumentParser(description="Build a validated VPNGate mirror snapshot")
    parser.add_argument("--output-dir", default="mirror")
    parser.add_argument("--source", default=os.environ.get("VPNGATE_API_HTTPS_URL", DEFAULT_SOURCE))
    parser.add_argument("--timeout", type=int, default=20)
    args = parser.parse_args()

    report_published_age(args.timeout)
    output_dir = Path(args.output_dir).resolve()
    text, summary = fetch_with_retry(args.source, args.timeout, output_dir)
    encoded = text.encode("utf-8")
    now = time.time()
    metadata = {
        "schema_version": 1,
        "source": args.source,
        "generated_at": now,
        "generated_at_iso": datetime.fromtimestamp(now, timezone.utc).isoformat(),
        "row_count": summary["row_count"],
        "byte_count": summary["byte_count"],
        "sha256": hashlib.sha256(encoded).hexdigest(),
    }

    atomic_write(output_dir / "vpngate.csv", encoded)
    atomic_write(
        output_dir / "vpngate.meta.json",
        (json.dumps(metadata, ensure_ascii=False, indent=2) + "\n").encode("utf-8"),
    )
    print(json.dumps(metadata, ensure_ascii=False))


if __name__ == "__main__":
    main()
