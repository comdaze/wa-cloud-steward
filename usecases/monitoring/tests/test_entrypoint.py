"""Scan container entrypoint: profile/credentials, result.json last, prepare fallback."""

import importlib.util
import json
import os
import signal
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

ENTRYPOINT = Path(__file__).resolve().parents[1] / 'image' / 'entrypoint.py'
spec = importlib.util.spec_from_file_location('monitor_entrypoint', ENTRYPOINT)
entrypoint = importlib.util.module_from_spec(spec)
spec.loader.exec_module(entrypoint)

RUN_ID = '20261207T000000000000Z-abcdef12'
ACCOUNT = '111122223333'
ENTRY = {'index': 0, 'account_id': ACCOUNT, 'role_arn': 'arn:aws-cn:iam::{}:role/ServiceScreenerRole'.format(ACCOUNT),
         'regions': ['cn-north-1'], 'services': 'cloudwatch', 'frameworks': None, 'ancestors': []}


class FakeS3:
    def __init__(self, objects=None):
        self.objects = dict(objects or {})
        self.order = []

    def get_object(self, Bucket, Key):
        if Key not in self.objects:
            raise KeyError(Key)

        class Body:
            def __init__(self, data):
                self.data = data

            def read(self):
                return self.data
        return {'Body': Body(self.objects[Key])}

    def download_file(self, bucket, key, path):
        if key not in self.objects:
            raise KeyError(key)
        Path(path).write_bytes(self.objects[key])

    def upload_file(self, path, bucket, key, ExtraArgs=None):
        self.objects[key] = Path(path).read_bytes()
        self.order.append(key)


@pytest.fixture
def env(monkeypatch, tmp_path):
    repo = tmp_path / 'repo'
    (repo / 'frameworks' / 'WA').mkdir(parents=True)
    (repo / 'frameworks' / 'WA' / 'catalog.json').write_text(json.dumps(
        {'valid': True, 'source': {'sha256': 'bundled'}}), encoding='utf-8')
    (repo / 'frameworks' / 'WA' / 'map.json').write_text('{}', encoding='utf-8')
    monkeypatch.setattr(entrypoint, 'REPOSITORY', repo)
    monkeypatch.setenv('BUCKET', 'b')
    monkeypatch.setenv('RUN_ID', RUN_ID)
    monkeypatch.setenv('AWS_BATCH_JOB_ARRAY_INDEX', '0')
    return repo


def manifest_objects():
    return {'runs/{}/accounts.json'.format(RUN_ID): json.dumps({'run_id': RUN_ID, 'accounts': [ENTRY]}).encode(),
            'runs/{}/accounts/{}/suppressions.json'.format(RUN_ID, ACCOUNT): b'{"suppressions": []}'}


def fake_scanner(files):
    def run(command, cwd, env):
        output_dir = Path(command[command.index('--output-dir') + 1])
        account_dir = output_dir / '{}-target'.format(ACCOUNT)
        account_dir.mkdir(parents=True)
        for name, content in files.items():
            (account_dir / name).write_text(content, encoding='utf-8')
        config = Path(env['AWS_CONFIG_FILE']).read_text(encoding='utf-8')
        assert 'credential_source = EcsContainer' in config and 'role_arn = ' + ENTRY['role_arn'] in config
        assert '--suppress-file' in command and '--profile' in command

        class Completed:
            returncode = 0
        return Completed()
    return run


def test_scan_uploads_then_writes_result_last(env):
    s3 = FakeS3(manifest_objects())
    files = {'remediation-report.json': '{}', 'api-evaluation.json': '{}', 'scan.log': 'log'}
    assert entrypoint.scan(s3=s3, runner=fake_scanner(files)) == 0
    result_key = 'runs/{}/accounts/{}/result.json'.format(RUN_ID, ACCOUNT)
    assert s3.order[-1] == result_key
    result = json.loads(s3.objects[result_key])
    assert result['status'] == 'SUCCEEDED' and set(result['files']) == set(files)
    assert result['catalog_sha256'] == 'bundled'


def test_scan_failure_still_writes_result(env):
    s3 = FakeS3(manifest_objects())

    def broken(command, cwd, env):
        raise RuntimeError('boom')
    assert entrypoint.scan(s3=s3, runner=broken) == 0
    result = json.loads(s3.objects['runs/{}/accounts/{}/result.json'.format(RUN_ID, ACCOUNT)])
    assert result['status'] == 'FAILED' and 'boom' in result['error']


def test_scan_missing_evaluation_is_failed(env):
    s3 = FakeS3(manifest_objects())
    entrypoint.scan(s3=s3, runner=fake_scanner({'remediation-report.json': '{}'}))
    result = json.loads(s3.objects['runs/{}/accounts/{}/result.json'.format(RUN_ID, ACCOUNT)])
    assert result['status'] == 'FAILED' and 'api-evaluation.json' in result['error']


def test_scan_terminated_writes_no_result(env):
    s3 = FakeS3(manifest_objects())

    def stopped(command, cwd, env):
        raise entrypoint.Terminated('terminated by signal 15')
    with pytest.raises(entrypoint.Terminated):
        entrypoint.scan(s3=s3, runner=stopped)
    assert 'runs/{}/accounts/{}/result.json'.format(RUN_ID, ACCOUNT) not in s3.objects


def test_main_exits_nonzero_on_terminate(env, monkeypatch):
    def stopped():
        raise entrypoint.Terminated('terminated by signal 15')
    monkeypatch.setattr(entrypoint, 'scan', stopped)
    previous = signal.getsignal(signal.SIGTERM)
    try:
        assert entrypoint.main(['scan']) == 143
    finally:
        signal.signal(signal.SIGTERM, previous)


def test_sigterm_stops_scanner_child(tmp_path):
    pid_file = tmp_path / 'child.pid'
    child_code = 'import os, pathlib, time; pathlib.Path({!r}).write_text(str(os.getpid())); time.sleep(60)'.format(
        str(pid_file))
    previous = signal.getsignal(signal.SIGTERM)
    entrypoint.install_signal_handlers()

    def send_sigterm():
        for _ in range(100):
            if pid_file.exists() and pid_file.read_text():
                break
            time.sleep(0.05)
        os.kill(os.getpid(), signal.SIGTERM)
    sender = threading.Thread(target=send_sigterm)
    sender.start()
    started = time.monotonic()
    try:
        with pytest.raises(entrypoint.Terminated):
            entrypoint.run_child([sys.executable, '-c', child_code])
    finally:
        sender.join()
        signal.signal(signal.SIGTERM, previous)
    assert time.monotonic() - started < 30
    with pytest.raises(ProcessLookupError):
        os.kill(int(pid_file.read_text()), 0)


def test_manifest_values_are_validated():
    with pytest.raises(ValueError):
        entrypoint.validate_entry(dict(ENTRY, role_arn='arn:aws-cn:iam::999999999999:role/ServiceScreenerRole'))
    with pytest.raises(ValueError):
        entrypoint.validate_entry(dict(ENTRY, services='ec2;rm -rf'))


def test_prepare_falls_back_to_bundled_catalog(env):
    s3 = FakeS3()

    def failing(command, cwd, capture_output, text, timeout):
        class Completed:
            returncode = 1
            stderr = 'network unreachable'
        return Completed()
    meta = entrypoint.prepare(s3=s3, runner=failing)
    assert meta['refresh_failed'] is True and meta['sha256'] == 'bundled'
    assert 'runs/{}/catalog/catalog.json'.format(RUN_ID) in s3.objects


class _CredentialHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        expiration = (datetime.now(timezone.utc) + timedelta(hours=1)).strftime('%Y-%m-%dT%H:%M:%SZ')
        body = json.dumps({'AccessKeyId': 'ASIATASKROLE', 'SecretAccessKey': 'secret', 'Token': 'token',
                           'Expiration': expiration}).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def test_generated_profile_assumes_role_from_container_credentials(tmp_path, monkeypatch):
    """Design 11.1 "凭证": container credentials -> AssumeRole -> target credentials."""
    boto3 = pytest.importorskip('boto3')
    from botocore.awsrequest import AWSResponse
    server = HTTPServer(('127.0.0.1', 0), _CredentialHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        config = tmp_path / 'config'
        entrypoint.write_profile(config, ENTRY, RUN_ID)
        for name in ('AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY', 'AWS_SESSION_TOKEN', 'AWS_PROFILE'):
            monkeypatch.delenv(name, raising=False)
        monkeypatch.setenv('AWS_CONFIG_FILE', str(config))
        monkeypatch.setenv('AWS_SHARED_CREDENTIALS_FILE', str(tmp_path / 'none'))
        monkeypatch.setenv('AWS_CONTAINER_CREDENTIALS_FULL_URI', 'http://127.0.0.1:{}/creds'.format(
            server.server_address[1]))
        seen = []

        def fake_sts(request, **kwargs):
            seen.append((request.url, request.headers.get('Authorization', b'')))
            expiration = (datetime.now(timezone.utc) + timedelta(hours=1)).strftime('%Y-%m-%dT%H:%M:%SZ')
            body = ('<AssumeRoleResponse><AssumeRoleResult><Credentials><AccessKeyId>ASIATARGET</AccessKeyId>'
                    '<SecretAccessKey>s</SecretAccessKey><SessionToken>t</SessionToken><Expiration>{}</Expiration>'
                    '</Credentials><AssumedRoleUser><Arn>a</Arn><AssumedRoleId>b</AssumedRoleId></AssumedRoleUser>'
                    '</AssumeRoleResult></AssumeRoleResponse>').format(expiration).encode()
            return AWSResponse(request.url, 200, {}, type('Raw', (), {'stream': lambda self, **k: [body]})())

        session = boto3.Session(profile_name='target')
        session._session.register('before-send.sts.AssumeRole', fake_sts)
        credentials = session.get_credentials().get_frozen_credentials()
        assert credentials.access_key == 'ASIATARGET'
        assert seen and b'ASIATASKROLE' in (seen[0][1] if isinstance(seen[0][1], bytes) else seen[0][1].encode())
    finally:
        server.shutdown()
