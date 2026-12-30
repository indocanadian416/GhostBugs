"""HTTP with timeouts, growing waits between tries, Retry-After and a size limit. Standard library only."""
import email.utils
import gzip
import io
import json
import os
import shutil
import subprocess
import time
import urllib.error
import urllib.request

USER_AGENT = "GhostBugs-collector/1.0 (+https://github.com/indocanadian416/GhostBugs)"
TIMEOUT = 45
RETRIES = 2
MAX_BYTES = 40_000_000


class FeedError(Exception):
    """A feed could not be used this run. The message is for logs."""


class NotFound(Exception):
    """The server answered 404."""


def _retry_after(value):
    if not value:
        return None
    try:
        return max(0.0, float(value))
    except ValueError:
        try:
            dt = email.utils.parsedate_to_datetime(value)
            return max(0.0, dt.timestamp() - time.time())
        except (TypeError, ValueError):
            return None


def fetch(url, *, timeout=TIMEOUT, retries=RETRIES, limit=MAX_BYTES, sleep=time.sleep):
    """GET url. Returns (body_bytes, response_headers). Raises NotFound or FeedError."""
    h = {"User-Agent": USER_AGENT, "Accept-Encoding": "gzip"}
    last = None
    for attempt in range(retries + 1):
        if attempt:
            sleep(min(60.0, wait) if (wait := getattr(last, "_wait", None)) is not None else 2 ** attempt * 2)
        try:
            req = urllib.request.Request(url, headers=h)
            with urllib.request.urlopen(req, timeout=timeout) as r:
                body = r.read(limit + 1)
                if r.headers.get("Content-Encoding") == "gzip":
                    body = gzip.GzipFile(fileobj=io.BytesIO(body)).read(limit + 1)
                if len(body) > limit:
                    raise FeedError(f"reply too large from {url}")
                return body, dict(r.headers)
        except urllib.error.HTTPError as e:
            if e.code == 404:
                raise NotFound(url) from None
            last = FeedError(f"HTTP {e.code} from {url}")
            last._wait = _retry_after(e.headers.get("Retry-After")) if e.code in (429, 503) else None
            if e.code in (400, 401, 403):
                break  # retrying will not help
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            last = FeedError(f"{type(e).__name__} for {url}: {e}")
            last._wait = None
    raise last


def fetch_json(url, **kw):
    body, headers = fetch(url, **kw)
    try:
        return json.loads(body), headers
    except (ValueError, UnicodeDecodeError) as e:
        raise FeedError(f"invalid JSON from {url}: {e}") from None


def git(*args, cwd=None, timeout=150, text=None):
    """Run git without prompts. Returns its output."""
    try:
        r = subprocess.run(["git", "-c", "http.lowSpeedLimit=1000", "-c", "http.lowSpeedTime=30", *args], cwd=cwd, input=text,
                           capture_output=True, text=True, timeout=timeout, env={**os.environ, "GIT_TERMINAL_PROMPT": "0"})
    except subprocess.TimeoutExpired:
        raise FeedError(f"git {args[0]} took too long") from None
    if r.returncode:
        raise FeedError(f"git {args[0]} failed: {r.stderr.strip()[-200:]}")
    return r.stdout


def clone(repo, dest, *, names_only=False, sleep=time.sleep, max_mb=300):
    """Shallow clone of github.com/<repo>, three tries. names_only fetches the file list without contents."""
    extra = ["--filter=blob:none", "--no-checkout"] if names_only else []
    for attempt in range(RETRIES + 1):
        if attempt:
            sleep(2 ** attempt * 2)
        shutil.rmtree(dest, ignore_errors=True)
        try:
            git("clone", "--quiet", "--depth", "1", *extra, f"https://github.com/{repo}", str(dest))
            break
        except FeedError as e:
            last = e
    else:
        raise last
    if sum(p.lstat().st_size for p in dest.rglob("*") if not p.is_dir()) > max_mb * 1_000_000:
        raise FeedError(f"{repo} is larger than expected")
    return dest


def checkout(repo_dir, paths):
    """Fetch only these files of a names_only clone, in one request."""
    if paths:
        git("checkout", "HEAD", "--pathspec-from-file=-", cwd=repo_dir, text="\n".join(f":(literal){p}" for p in paths))
