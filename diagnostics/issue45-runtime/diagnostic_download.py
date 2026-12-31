"""Fetch fixed diagnostic inputs without changing their locked identities."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path

CENTRAL = "https://repo.maven.apache.org/maven2/"
REPLICA = "https://maven-central.storage-download.googleapis.com/maven2/"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def mirror_url(url: str, algorithm: str, digest: str) -> str | None:
    """Only SHA-256-pinned Central JARs can use the public Central replica."""
    if algorithm != "sha256" or not re.fullmatch(r"[0-9a-f]{64}", digest) or not url.startswith(CENTRAL):
        return None
    path = url[len(CENTRAL):]
    if not re.fullmatch(r"(?:[A-Za-z0-9_-][A-Za-z0-9_.-]*/)+[A-Za-z0-9_-][A-Za-z0-9_.-]*[.]jar", path):
        return None
    return REPLICA + path


def hash_file(path: Path, algorithm: str = "sha256") -> str:
    digest = hashlib.new(algorithm)
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def fetch(url: str, path: Path, expected_hash: str, algorithm: str = "sha256",
          expected_size: int | None = None, *, timeout: int = 90,
          mismatch: str = "downloaded control dependency hash or size differs") -> None:
    """Publish only complete, verified inputs, within one shared request budget."""
    path.parent.mkdir(parents=True, exist_ok=True)

    def valid(candidate: Path) -> bool:
        return (candidate.is_file() and (expected_size is None or candidate.stat().st_size == expected_size)
                and hash_file(candidate, algorithm) == expected_hash)

    if valid(path):
        return
    if path.exists() and not path.is_file():
        raise SystemExit("control cache target is not a file: " + str(path))
    temporary = path.with_name(path.name + "." + uuid.uuid4().hex + ".part")
    try:
        headers = {"User-Agent": "issue45-runtime-diagnostic/1"}
        request = urllib.request.Request(url, headers=headers)
        open_url = urllib.request.urlopen
        for attempt in range(3):
            try:
                with open_url(request, timeout=timeout) as response, temporary.open("xb") as target:
                    shutil.copyfileobj(response, target)
            except urllib.error.HTTPError as error:
                # The response body is unused, including on terminal errors.
                error.close()
                temporary.unlink(missing_ok=True)
                # Respect upstream rate limits without masking permanent
                # failures or retrying any integrity mismatch.
                if error.code != 429 or attempt == 2:
                    raise
                retry_after = error.headers.get("Retry-After") if error.headers else None
                delay = 2 ** (attempt + 1)
                if retry_after:
                    try:
                        delay = max(delay, int(retry_after))
                    except ValueError:
                        try:
                            when = parsedate_to_datetime(retry_after)
                            if when.tzinfo is None:
                                when = when.replace(tzinfo=timezone.utc)
                            delay = max(delay, (when - datetime.now(timezone.utc)).total_seconds())
                        except (ValueError, TypeError, OverflowError):
                            pass
                if delay > 60:
                    raise  # Do not retry earlier than the server permits.
                # Keep Retry-After and the original three-attempt limit across
                # both origins. Never redirect a signed or non-Central request.
                alternate = mirror_url(url, algorithm, expected_hash) if error.url == url else None
                if alternate and request.full_url == url:
                    request = urllib.request.Request(alternate, headers=headers)
                    open_url = urllib.request.build_opener(NoRedirect()).open
                time.sleep(delay)
                continue
            if not valid(temporary):
                raise SystemExit(mismatch + ": " + path.name)
            os.replace(temporary, path)
            return
    finally:
        temporary.unlink(missing_ok=True)
