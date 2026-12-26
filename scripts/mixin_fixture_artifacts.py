"""Provision and privately copy integrity-pinned Fabric Mixin fixture JARs."""
import hashlib
import json
import os
from contextlib import contextmanager
from pathlib import Path
import signal
import tempfile
import time
import subprocess
import sys
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from http.client import IncompleteRead
from urllib.error import HTTPError, URLError
from urllib.request import urlopen

# Loader checksum: Fabric Maven. Remaining identities: Loader 0.20.1 metadata.
ARTIFACTS = (
    ('net.fabricmc', 'fabric-loader', '0.20.1', 1988880, 'd0c5a082e07410aaff9de7ab196aa6b4236002870f9ba3ad5c1260fcce5110ad'),
    ('net.fabricmc', 'sponge-mixin', '0.17.5+mixin.0.8.7', 1551593, '03f0065023bfc3045d71bfb99872451d9ad5a0800a5a0dac34ab8c7d5c134f5d'),
    ('org.ow2.asm', 'asm', '9.10.1', 126151, 'ed825d10ab1399c8c0cb669e688cf0c8c82629b4c8399b58352b68e92ca10fcb'),
    ('org.ow2.asm', 'asm-analysis', '9.10.1', 35140, 'dede75a21306b65974ecd8f87114ff6970f09fb794157a4ca09ab25c888c2bfc'),
    ('org.ow2.asm', 'asm-commons', '9.10.1', 74840, '6d0abefb7cbf972ea16edb37ec14835372505063a45f976ab7ea889ed9497895'),
    ('org.ow2.asm', 'asm-tree', '9.10.1', 51958, '3dfb0d5b6a106cd40b5b250e39935fbf2f927f4477546a5369a3ac609cf0506b'),
    ('org.ow2.asm', 'asm-util', '9.10.1', 95628, '1bb99d091fba2597dc6d51193e9bbcf0d8447e7ed96bd8f0198b18152f09655c'),
)


def filename(spec):
    return f'{spec[1]}-{spec[2]}.jar'


def default_directory():
    explicit = os.environ.get('MIXIN_RUNTIME_ARTIFACT_DIR')
    if explicit:
        return Path(explicit)
    cache = os.environ.get('LOCALAPPDATA') if os.name == 'nt' else os.environ.get('XDG_CACHE_HOME')
    return (Path(cache) if cache else Path.home() / '.cache') / 'third-person-readable-maps' / 'mixin-fixtures'


def checked_bytes(path, spec):
    with path.open('rb') as stream:
        data = stream.read(spec[3] + 1)
    if len(data) != spec[3] or hashlib.sha256(data).hexdigest() != spec[4]:
        raise ValueError('Mixin fixture artifact checksum mismatch: ' + str(path))
    return data


def gradle_candidates(spec):
    configured = os.environ.get('GRADLE_USER_HOME')
    if configured:
        root = Path(configured)
    else:
        try:
            root = Path.home() / '.gradle'
        except RuntimeError:
            return []  # The optional default Gradle cache is unavailable.
    cache = root / 'caches/modules-2/files-2.1' / spec[0] / spec[1] / spec[2]
    return sorted(cache.glob('*/' + filename(spec))) if cache.is_dir() else []


def verified_gradle_bytes(spec):
    """Select the pinned bytes, not an arbitrary Gradle cache hash directory."""
    failure = None
    for candidate in gradle_candidates(spec):
        try:
            if candidate.is_file():
                return checked_bytes(candidate, spec)
        except (OSError, ValueError) as exc:
            failure = exc
    if failure is not None:
        raise failure
    return None


def verified_artifact(spec, destination):
    """Copy verified local bytes; ordinary fixture execution never downloads."""
    explicit = os.environ.get('MIXIN_RUNTIME_ARTIFACT_DIR')
    try:
        candidate = default_directory() / filename(spec)
    except (OSError, RuntimeError):
        if explicit:
            raise
        candidate = None
    data = checked_bytes(candidate, spec) if candidate is not None and candidate.is_file() else None
    if data is None and not explicit:
        data = verified_gradle_bytes(spec)
    if data is not None:
        target = destination / filename(spec)
        target.write_bytes(data)
        return target.resolve()
    raise FileNotFoundError('missing pinned Mixin fixture artifact: ' + filename(spec) +
                            '; run python scripts/provision_mixin_fixtures.py')


def retry_delay(exc, attempt):
    delay = attempt + 1
    value = exc.headers.get('Retry-After') if isinstance(exc, HTTPError) and exc.headers else None
    if value:
        try:
            requested = int(value)
        except ValueError:
            try:
                parsed = parsedate_to_datetime(value)
                if parsed.tzinfo is None:
                    parsed = parsed.replace(tzinfo=timezone.utc)
                requested = int((parsed - datetime.now(timezone.utc)).total_seconds()) + 1
            except (TypeError, ValueError, OverflowError):
                requested = 0
        if requested > 30:
            return None  # Do not retry earlier than the server requested.
        delay = max(delay, requested)
    return delay


def download_worker(url, limit):
    """Read one bounded response in a disposable process with no descendants."""
    try:
        with urlopen(url, timeout=30) as response:
            data = response.read(limit)
        sys.stdout.buffer.write(data)
        return 0
    except HTTPError as exc:
        failure = {'kind': 'http', 'code': exc.code, 'reason': str(exc.reason),
                   'retry_after': exc.headers.get('Retry-After') if exc.headers else None}
    except (URLError, TimeoutError, IncompleteRead, ConnectionError) as exc:
        failure = {'kind': 'network', 'reason': str(exc)}
    print(json.dumps(failure), file=sys.stderr)
    return 1


@contextmanager
def deferred_cancellation():
    """Record cancellation until resource acquisition or cleanup is complete."""
    pending, previous = [None], {}

    def cancel(signum, _frame):
        if pending[0] is None:
            pending[0] = signum

    def check():
        if pending[0] is not None:
            raise SystemExit(128 + pending[0])

    try:
        for signum in (signal.SIGINT, signal.SIGTERM):
            previous[signum] = signal.signal(signum, cancel)
        yield check
    finally:
        watched = set(previous)
        mask = (signal.pthread_sigmask(signal.SIG_BLOCK, watched)
                if watched and hasattr(signal, 'pthread_sigmask') else None)
        try:
            for signum, handler in previous.items():
                signal.signal(signum, handler)
            if mask is not None and hasattr(signal, 'sigwait'):
                # Signals newly blocked during restoration still belong to
                # this scope. Signals already blocked by the caller do not.
                for signum in watched - mask:
                    if signum in signal.sigpending():
                        cancel(signal.sigwait({signum}), None)
            # Cancellation wins over a retryable timeout after cleanup.
            check()
        finally:
            if mask is not None:
                signal.pthread_sigmask(signal.SIG_SETMASK, mask)


def download_bytes(url, limit, *, timeout=30):
    """Bound total elapsed download time, including headers and slow bodies."""
    excluded = {'GH_TOKEN', 'GITHUB_TOKEN', 'GH_ENTERPRISE_TOKEN', 'GITHUB_API_TOKEN',
                'INPUT_GITHUB-TOKEN', 'INPUT_GITHUB_TOKEN', 'JDK_JAVAC_OPTIONS', 'JDK_JAVA_OPTIONS',
                'JAVA_TOOL_OPTIONS', '_JAVA_OPTIONS'}
    environment = {name: value for name, value in os.environ.items() if name.upper() not in excluded}
    with deferred_cancellation() as checkpoint:
        process = None
        deadline = time.monotonic() + timeout
        try:
            checkpoint()
            process = subprocess.Popen([sys.executable, '-I', '-S', str(Path(__file__).resolve()),
                                        '--download', url, str(limit)],
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=environment)
            while True:
                checkpoint()
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError('Mixin fixture download exceeded its total deadline')
                try:
                    output, error = process.communicate(timeout=min(0.1, remaining))
                    break
                except subprocess.TimeoutExpired:
                    pass
        finally:
            # Recording handlers remain installed before cleanup starts and
            # through reaping. A second signal cannot abandon the worker.
            if process is not None:
                try:
                    if process.poll() is None:
                        process.kill()
                    process.wait()
                finally:
                    process.stdout.close()
                    process.stderr.close()
    if process.returncode == 0:
        return output
    try:
        failure = json.loads(error)
        if failure['kind'] == 'http':
            headers = {'Retry-After': failure['retry_after']} if failure.get('retry_after') else {}
            raise HTTPError(url, int(failure['code']), failure['reason'], headers, None)
        if failure['kind'] == 'network':
            raise URLError(failure['reason'])
    except (KeyError, TypeError, ValueError) as exc:
        raise RuntimeError('Mixin fixture download worker failed') from exc
    raise RuntimeError('Mixin fixture download worker failed')


def provision(directory, specs=ARTIFACTS, *, repair=False):
    """Fill a persistent cache, verifying both existing and downloaded bytes."""
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    for spec in specs:
        target = directory / filename(spec)
        if target.is_file():
            try:
                checked_bytes(target, spec)
                continue
            except ValueError:
                if not repair:
                    raise
                # Keep the rejected entry intact until independently verified
                # replacement bytes are ready for atomic publication below.
        try:
            data = verified_gradle_bytes(spec)
        except (OSError, ValueError):
            # Explicit provisioning can repair a bad Gradle-cache fallback by
            # obtaining the independently pinned bytes. Offline execution keeps
            # the failure, and corrupt files in our own cache remain errors.
            data = None
        if data is None:
            url = f'https://maven.fabricmc.net/{spec[0].replace(".", "/")}/{spec[1]}/{spec[2]}/{filename(spec)}'
            for attempt in range(3):
                try:
                    data = download_bytes(url, spec[3] + 1)
                    if len(data) < spec[3]:
                        raise IncompleteRead(data, spec[3] - len(data))
                    break
                except (HTTPError, URLError, TimeoutError, IncompleteRead, ConnectionError) as exc:
                    if attempt == 2 or (isinstance(exc, HTTPError) and exc.code not in (429, 500, 502, 503, 504)):
                        raise
                    delay = retry_delay(exc, attempt)
                    if delay is None:
                        raise
                    time.sleep(delay)
            if len(data) != spec[3] or hashlib.sha256(data).hexdigest() != spec[4]:
                raise ValueError('Mixin fixture artifact checksum mismatch: ' + filename(spec))
        with deferred_cancellation() as checkpoint:
            temporary = None
            try:
                checkpoint()
                with tempfile.NamedTemporaryFile(dir=directory, prefix='.mixin-', delete=False) as stream:
                    temporary = Path(stream.name)
                    checkpoint()
                    stream.write(data)
                checkpoint()
                os.replace(temporary, target)
            finally:
                if temporary is not None:
                    temporary.unlink(missing_ok=True)


if __name__ == '__main__':
    if len(sys.argv) != 4 or sys.argv[1] != '--download':
        raise SystemExit('Use provision_mixin_fixtures.py to provision the cache')
    if os.name == 'posix':
        # The parent defers cancellation while acquiring our process handle.
        signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGINT, signal.SIGTERM})
    raise SystemExit(download_worker(sys.argv[2], int(sys.argv[3])))
