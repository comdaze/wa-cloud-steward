"""Report serving (design 6.2): whitelisted artifacts, and the single-file HTML sandbox.

``report.zip`` is never extracted as a whole: it goes to a temporary file, and only the entry
``index.html`` is streamed, under the limits below.
"""

import os
import re
import tempfile
import threading
import zipfile
from datetime import timedelta

from monitor.common import ACCOUNT_ARTIFACTS, ACCOUNT_PATTERN, RUN_ID_PATTERN, RETENTION_DAYS_DETAIL, parse_iso, utc_now

ZIP_MAX_BYTES = 200 * 1024 * 1024
ZIP_MAX_ENTRIES = 2000
ENTRY_MAX_BYTES = 50 * 1024 * 1024
ZIP_MAX_TOTAL = 500 * 1024 * 1024
MAX_RATIO = 100
CONCURRENT_ZIPS = 2
QUEUE_WAIT_SECONDS = 5
CHUNK = 64 * 1024
HTML_ENTRY = 'index.html'
TREND_SUMMARY = re.compile(r'^trend-summary\.(json|md)$')
OPERATOR_ONLY = ('scan.log',)

_SEMAPHORE = threading.BoundedSemaphore(CONCURRENT_ZIPS)

CONTENT_TYPES = {'.json': 'application/json', '.md': 'text/markdown; charset=utf-8', '.zip': 'application/zip',
                 '.log': 'text/plain; charset=utf-8'}


class ReportError(Exception):
    def __init__(self, status, code, message=''):
        super().__init__(message or code)
        self.status, self.code, self.message = status, code, message or code


def content_type(name):
    return CONTENT_TYPES.get(os.path.splitext(name)[1], 'application/octet-stream')


def check_ids(run_id, account_id=None):
    if RUN_ID_PATTERN.fullmatch(run_id or '') is None or (account_id is not None
                                                         and ACCOUNT_PATTERN.fullmatch(account_id or '') is None):
        raise ReportError(404, 'not_found')


def artifact_key(store, run_id, account_id, name, now=None):
    """S3 key of a whitelisted artifact of an existing run/account pair (404 otherwise)."""
    check_ids(run_id, account_id)
    if name != 'html' and name not in ACCOUNT_ARTIFACTS:
        raise ReportError(404, 'not_found')
    run = store.get_run(run_id)
    if run is None or account_id not in store.account_results(run_id):
        raise ReportError(404, 'not_found')
    if (now or utc_now()) > parse_iso(run['started_at']) + timedelta(days=RETENTION_DAYS_DETAIL):
        raise ReportError(404, 'report_expired')
    return 'runs/{}/accounts/{}/{}'.format(run_id, account_id, 'report.zip' if name == 'html' else name)


def trend_summary_key(store, run_id, name):
    check_ids(run_id)
    if TREND_SUMMARY.fullmatch(name or '') is None or store.get_run(run_id) is None:
        raise ReportError(404, 'not_found')
    return 'runs/{}/{}'.format(run_id, name)


def open_object(s3, bucket, key):
    """(body stream, content length) of an S3 object; missing -> 404."""
    try:
        response = s3.get_object(Bucket=bucket, Key=key)
    except Exception as error:
        code = getattr(error, 'response', {}).get('Error', {}).get('Code')
        if code in ('NoSuchKey', '404', 'NotFound', 'AccessDenied', '403'):
            raise ReportError(404, 'report_unavailable')
        raise
    return response['Body'], response.get('ContentLength', 0)


def iter_stream(body, close=None):
    try:
        for chunk in body.iter_chunks(CHUNK):
            yield chunk
    finally:
        body.close()
        if close:
            close()


def _validate_zip(archive, compressed_size):
    infos = archive.infolist()
    if len(infos) > ZIP_MAX_ENTRIES:
        raise ReportError(422, 'report_zip_rejected', 'too many entries')
    names, total = set(), 0
    for info in infos:
        name = info.filename
        if name in names:
            raise ReportError(422, 'report_zip_rejected', 'duplicate entry')
        names.add(name)
        if name.startswith('/') or '\\' in name or '..' in name.split('/') or re.match(r'^[A-Za-z]:', name):
            raise ReportError(422, 'report_zip_rejected', 'unsafe entry name')
        if (info.external_attr >> 16) & 0o170000 == 0o120000:
            raise ReportError(422, 'report_zip_rejected', 'symbolic link')
        if info.compress_size and info.file_size / info.compress_size > MAX_RATIO:
            raise ReportError(422, 'report_zip_rejected', 'compression ratio too high')
        total += info.file_size
    if total > ZIP_MAX_TOTAL:
        raise ReportError(422, 'report_zip_rejected', 'archive too large when unpacked')
    return total


def open_html(s3, bucket, key, tmp_dir=None):
    """Stream ``index.html`` of report.zip. The semaphore and the temp file are released when the stream ends."""
    if not _SEMAPHORE.acquire(timeout=QUEUE_WAIT_SECONDS):
        raise ReportError(503, 'busy', 'too many reports are being opened')
    handle = None
    try:
        body, length = open_object(s3, bucket, key)
        if length > ZIP_MAX_BYTES:
            body.close()
            raise ReportError(422, 'report_zip_rejected', 'archive too large')
        handle = tempfile.NamedTemporaryFile(prefix='report-', suffix='.zip', dir=tmp_dir, delete=False)
        size = 0
        try:
            for chunk in body.iter_chunks(CHUNK):
                size += len(chunk)
                if size > ZIP_MAX_BYTES:
                    raise ReportError(422, 'report_zip_rejected', 'archive too large')
                handle.write(chunk)
        finally:
            body.close()
            handle.close()
        try:
            archive = zipfile.ZipFile(handle.name)
        except zipfile.BadZipFile:
            raise ReportError(422, 'report_zip_rejected', 'not a zip file')
        _validate_zip(archive, size)
        try:
            info = archive.getinfo(HTML_ENTRY)
        except KeyError:
            raise ReportError(404, 'report_html_unavailable', 'the archive has no index.html')
        if info.file_size > ENTRY_MAX_BYTES:
            raise ReportError(422, 'report_zip_rejected', 'index.html too large')
        entry = archive.open(info)
    except BaseException:
        if handle is not None:
            _unlink(handle.name)
        _SEMAPHORE.release()
        raise

    def stream():
        read = 0
        try:
            while True:
                chunk = entry.read(CHUNK)
                if not chunk:
                    return
                read += len(chunk)
                if read > info.file_size or read > ENTRY_MAX_BYTES:  # declared size lied: abort
                    raise ReportError(422, 'report_zip_rejected', 'entry larger than declared')
                yield chunk
        finally:
            entry.close()
            archive.close()
            _unlink(handle.name)
            _SEMAPHORE.release()
    return stream(), info.file_size


def _unlink(path):
    try:
        os.unlink(path)
    except OSError:
        pass


def clean_leftovers(tmp_dir=None):
    """Startup: remove temp archives left by a crashed task."""
    directory = tmp_dir or tempfile.gettempdir()
    for name in os.listdir(directory):
        if name.startswith('report-') and name.endswith('.zip'):
            _unlink(os.path.join(directory, name))


REPORT_HTML_CSP = ("sandbox allow-scripts; default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                   "img-src data:; font-src data:; connect-src 'none'; form-action 'none'; base-uri 'none'; "
                   "frame-ancestors 'self'")
