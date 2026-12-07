#!/usr/bin/env python3
"""Batch container entrypoint for the monitoring stack (design 4.3-4.6).

  entrypoint.py prepare   refresh the WA catalog once for the run
  entrypoint.py scan      scan the account at AWS_BATCH_JOB_ARRAY_INDEX

The scan mode never touches DynamoDB. It writes result.json last, also on
failure, so ingest always learns the outcome of a completed container.
Uploads use the task role; the scan uses a generated profile that assumes the
target role with credential_source = EcsContainer (botocore refreshes it).

On SIGTERM (terminate-job, Spot reclaim) the scanner is stopped, no result.json
is written and the container exits 143. Batch then reports the job FAILED and
the finalizer records the Batch reason; Spot reclaims still retry.
"""

import hashlib
import json
import os
import re
import shutil
import signal
# argv only, never a shell
import subprocess  # nosec B404
import sys
import tempfile
import traceback
from datetime import datetime, timezone
from pathlib import Path

REPOSITORY = Path(os.environ.get('SCANNER_HOME', '/opt/service-screener'))
RUN_SCAN = REPOSITORY / 'skills' / 'aws-service-screener' / 'scripts' / 'run_scan.py'
CATALOG_FILES = ('catalog.json', 'map.json')
ARTIFACTS = (
    'api-full.json', 'api-evaluation.json',
    'summary-report.json', 'summary-report.md', 'summary-report.zh-CN.md',
    'remediation-report.json', 'remediation-report.md', 'remediation-report.zh-CN.md',
    'report.zip', 'scan.log',
)
RUN_ID_PATTERN = re.compile(r'^\d{8}T\d{12}Z-[0-9a-f]{8}$')
ACCOUNT_PATTERN = re.compile(r'^\d{12}$')
ROLE_ARN_PATTERN = re.compile(r'^arn:aws(-cn|-us-gov)?:iam::\d{12}:role/[A-Za-z0-9_+=,.@-]{1,64}$')
REGION_PATTERN = re.compile(r'^[a-z]{2}(?:-[a-z]+)+-\d+$')
SERVICES_PATTERN = re.compile(r'^[a-z0-9]+(,[a-z0-9]+)*$')
FRAMEWORKS_PATTERN = re.compile(r'^[A-Za-z0-9.-]+(,[A-Za-z0-9.-]+)*$')


TERMINATED_EXIT = 128 + signal.SIGTERM
CHILD_STOP_SECONDS = 10


class Terminated(BaseException):
    """Raised by the SIGTERM handler. BaseException so `except Exception` blocks do not swallow it."""


def _on_sigterm(signum, frame):
    # PID 1 ignores SIGTERM unless a handler is installed. Ignore repeats during cleanup.
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    raise Terminated('terminated by signal {}'.format(signum))


def install_signal_handlers():
    signal.signal(signal.SIGTERM, _on_sigterm)


def stop_child(child, grace=CHILD_STOP_SECONDS):
    """SIGTERM the child's process group, SIGKILL it after `grace` seconds."""
    if child.poll() is not None:
        return
    for sig, wait in ((signal.SIGTERM, grace), (signal.SIGKILL, None)):
        try:
            os.killpg(child.pid, sig)
        except ProcessLookupError:
            return
        try:
            child.wait(timeout=wait)
            return
        except subprocess.TimeoutExpired:
            continue


def run_child(command, **kwargs):
    """subprocess.run replacement that stops the scanner when this process is interrupted."""
    # argv only, never a shell; own session so the whole scanner tree gets the signal
    child = subprocess.Popen(command, start_new_session=True, **kwargs)  # nosec B603
    try:
        return subprocess.CompletedProcess(command, child.wait())
    except BaseException:
        stop_child(child)
        raise


def now_iso():
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace('+00:00', 'Z')


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, 'rb') as source:
        for block in iter(lambda: source.read(1 << 20), b''):
            digest.update(block)
    return digest.hexdigest()


def s3_client():
    import boto3
    return boto3.client('s3')


def put_file(s3, bucket, key, path, content_type='application/octet-stream'):
    extra = {'ContentType': content_type}
    kms = os.environ.get('KMS_KEY_ARN')
    extra.update({'ServerSideEncryption': 'aws:kms', 'SSEKMSKeyId': kms} if kms else
                 {'ServerSideEncryption': 'AES256'})
    s3.upload_file(str(path), bucket, key, ExtraArgs=extra)


def put_json(s3, bucket, key, value):
    with tempfile.NamedTemporaryFile('w', suffix='.json', delete=False, encoding='utf-8') as output:
        json.dump(value, output, ensure_ascii=False, sort_keys=True)
        temporary = output.name
    try:
        put_file(s3, bucket, key, temporary, 'application/json')
    finally:
        os.unlink(temporary)


def run_id_from_env():
    run_id = os.environ.get('RUN_ID', '')
    if RUN_ID_PATTERN.fullmatch(run_id) is None:
        raise SystemExit('RUN_ID is missing or invalid')
    return run_id


# ---- prepare ----

def prepare(s3=None, runner=subprocess.run):
    s3 = s3 or s3_client()
    bucket = os.environ['BUCKET']
    run_id = run_id_from_env()
    bundled = REPOSITORY / 'frameworks' / 'WA'
    workdir = Path(tempfile.mkdtemp(prefix='catalog-'))
    refresh_failed, error = False, None
    try:
        completed = runner(  # nosec B603
            [sys.executable, '-m', 'frameworks.WA.catalog', '--output', str(workdir / 'catalog.json'),
             '--map-output', str(workdir / 'map.json')],
            cwd=str(REPOSITORY), capture_output=True, text=True, timeout=1200)
        catalog = json.loads((workdir / 'catalog.json').read_text(encoding='utf-8')) \
            if completed.returncode == 0 else None
        if not catalog or catalog.get('valid') is not True or not (workdir / 'map.json').is_file():
            raise RuntimeError('catalog refresh failed (exit {}): {}'.format(
                completed.returncode, (completed.stderr or '')[-300:]))
        source = workdir
    except Exception as failure:
        refresh_failed, error = True, str(failure)[:500]
        source = bundled
    catalog = json.loads((source / 'catalog.json').read_text(encoding='utf-8'))
    prefix = 'runs/{}/catalog/'.format(run_id)
    for name in CATALOG_FILES:
        put_file(s3, bucket, prefix + name, source / name, 'application/json')
    meta = {'sha256': (catalog.get('source') or {}).get('sha256'),
            'retrieved_at': (catalog.get('source') or {}).get('retrieved_at'),
            'refresh_failed': refresh_failed, 'error': error, 'prepared_at': now_iso()}
    put_json(s3, bucket, prefix + 'catalog-meta.json', meta)
    shutil.rmtree(str(workdir), ignore_errors=True)
    print(json.dumps({'event': 'prepared', 'run_id': run_id, 'refresh_failed': refresh_failed}))
    return meta


# ---- scan ----

def validate_entry(entry):
    if not ACCOUNT_PATTERN.fullmatch(str(entry.get('account_id'))):
        raise ValueError('manifest account_id is invalid')
    if not ROLE_ARN_PATTERN.fullmatch(str(entry.get('role_arn'))) \
            or entry['role_arn'].split(':')[4] != entry['account_id']:
        raise ValueError('manifest role_arn is invalid')
    regions = entry.get('regions') or []
    if not regions or any(REGION_PATTERN.fullmatch(str(region)) is None for region in regions):
        raise ValueError('manifest regions are invalid')
    if entry.get('services') and SERVICES_PATTERN.fullmatch(entry['services']) is None:
        raise ValueError('manifest services are invalid')
    if entry.get('frameworks') and FRAMEWORKS_PATTERN.fullmatch(entry['frameworks']) is None:
        raise ValueError('manifest frameworks are invalid')
    return entry


def write_profile(path, entry, run_id):
    """credential_source must sit in the same profile as role_arn (design 4.3)."""
    text = '\n'.join([
        '[profile target]',
        'role_arn = {}'.format(entry['role_arn']),
        'credential_source = EcsContainer',
        'role_session_name = service-screener-{}'.format(run_id[-8:]),
        'duration_seconds = 3600',
        'region = {}'.format(entry['regions'][0]),
        '',
    ])
    Path(path).write_text(text, encoding='utf-8')
    os.chmod(str(path), 0o600)
    return text


def scan_command(entry, output_dir, suppress_file):
    command = [sys.executable, str(RUN_SCAN), '--profile', 'target', '--regions', ','.join(entry['regions']),
               '--output-dir', str(output_dir), '--acknowledge-empty-marker-stack']
    if entry.get('services'):
        command.extend(['--services', entry['services']])
    if entry.get('frameworks'):
        command.extend(['--frameworks', entry['frameworks']])
    if suppress_file:
        command.extend(['--suppress-file', str(suppress_file)])
    if os.environ.get('CLOUDSCAPE') != '1':
        command.append('--no-cloudscape')
    return command


def _error_from_summary(output_dir):
    try:
        summary = json.loads((Path(output_dir) / 'run-summary.json').read_text(encoding='utf-8'))
        return (summary.get('results') or [{}])[0].get('error')
    except Exception:
        return None


def scan(s3=None, runner=run_child):
    s3 = s3 or s3_client()
    bucket = os.environ['BUCKET']
    run_id = run_id_from_env()
    index = int(os.environ.get('AWS_BATCH_JOB_ARRAY_INDEX', '0'))
    started_at = now_iso()
    work = Path(tempfile.mkdtemp(prefix='scan-'))
    result = {'run_id': run_id, 'status': 'FAILED', 'started_at': started_at, 'array_index': index,
              'scanner_version': os.environ.get('SCANNER_GIT_REF', ''),
              'image_digest': os.environ.get('SCANNER_IMAGE_DIGEST', ''),
              'attempts': int(os.environ.get('AWS_BATCH_JOB_ATTEMPT', '1') or 1), 'files': {}}
    account_id = None
    terminated = False
    try:
        manifest = json.loads(s3.get_object(Bucket=bucket, Key='runs/{}/accounts.json'.format(run_id))['Body'].read())
        entries = manifest.get('accounts') or []
        if manifest.get('run_id') != run_id or not 0 <= index < len(entries):
            raise ValueError('array index {} is not in the run manifest'.format(index))
        entry = validate_entry(entries[index])
        account_id = entry['account_id']
        result['account_id'] = account_id
        prefix = 'runs/{}/accounts/{}/'.format(run_id, account_id)

        catalog_dir = REPOSITORY / 'frameworks' / 'WA'
        meta = {}
        try:
            for name in CATALOG_FILES:
                s3.download_file(bucket, 'runs/{}/catalog/{}'.format(run_id, name), str(work / name))
            for name in CATALOG_FILES:
                shutil.copyfile(str(work / name), str(catalog_dir / name))
            meta = json.loads(s3.get_object(Bucket=bucket, Key='runs/{}/catalog/catalog-meta.json'.format(
                run_id))['Body'].read())
        except Exception as error:
            result['catalog_warning'] = 'run catalog unavailable, image catalog used: {}'.format(type(error).__name__)
        catalog = json.loads((catalog_dir / 'catalog.json').read_text(encoding='utf-8'))
        result['catalog_sha256'] = meta.get('sha256') or (catalog.get('source') or {}).get('sha256')

        suppress_file = work / 'suppressions.json'
        try:
            s3.download_file(bucket, prefix + 'suppressions.json', str(suppress_file))
        except Exception:
            suppress_file = None

        config_file = work / 'aws-config'
        write_profile(config_file, entry, run_id)
        environment = dict(os.environ, AWS_CONFIG_FILE=str(config_file), AWS_SDK_LOAD_CONFIG='1')
        environment.pop('AWS_PROFILE', None)
        environment.pop('AWS_DEFAULT_PROFILE', None)
        output_dir = work / 'run'
        completed = runner(scan_command(entry, output_dir, suppress_file), cwd=str(REPOSITORY),  # nosec B603
                           env=environment)
        account_dirs = [path for path in output_dir.glob('{}-*'.format(account_id)) if path.is_dir()]
        account_dir = account_dirs[0] if account_dirs else None
        if account_dir is not None:
            for name in ARTIFACTS:
                path = account_dir / name
                if path.is_file():
                    result['files'][name] = {'sha256': sha256_file(path), 'size': path.stat().st_size}
                    content_type = 'application/json' if name.endswith('.json') else (
                        'text/markdown; charset=utf-8' if name.endswith('.md') else 'application/octet-stream')
                    put_file(s3, bucket, prefix + name, path, content_type)
        if completed.returncode != 0:
            raise RuntimeError(_error_from_summary(output_dir) or 'scanner exited with code {}'.format(
                completed.returncode))
        missing = [name for name in ('remediation-report.json', 'api-evaluation.json') if name not in result['files']]
        if missing:
            raise RuntimeError('scan completed without {}'.format(', '.join(missing)))
        result['status'] = 'SUCCEEDED'
    except Terminated:
        # No result.json: Batch marks the job FAILED and the finalizer records why.
        terminated = True
        raise
    except Exception as error:
        result['error'] = '{}: {}'.format(type(error).__name__, str(error))[:500]
        traceback.print_exc()
    finally:
        result['completed_at'] = now_iso()
        if account_id is not None and not terminated:
            # result.json is written last: it triggers ingest.
            put_json(s3, bucket, 'runs/{}/accounts/{}/result.json'.format(run_id, account_id), result)
        shutil.rmtree(str(work), ignore_errors=True)
    print(json.dumps({'event': 'scanned', 'run_id': run_id, 'index': index, 'status': result['status']}))
    # Exit 0 when result.json says FAILED: retrying a scanner error would repeat
    # writes (marker stacks). Batch retries only infrastructure failures.
    return 0 if account_id is not None else 1


def main(argv=None):
    argv = argv if argv is not None else sys.argv[1:]
    if argv not in (['prepare'], ['scan']):
        print('usage: entrypoint.py prepare|scan', file=sys.stderr)
        return 2
    install_signal_handlers()
    try:
        if argv == ['prepare']:
            prepare()
            return 0
        return scan()
    except Terminated as stop:
        print(json.dumps({'event': 'terminated', 'mode': argv[0], 'reason': str(stop)}), flush=True)
        return TERMINATED_EXIT


if __name__ == '__main__':
    raise SystemExit(main())
