"""Validate actual operator mutations with botocore and the real AWS CLI.

All CLI HTTP goes to a loopback server with dummy credentials. No AWS endpoint,
real session, key material or RPC secret is used. A received request proves the
CLI accepted its arguments, not live service acceptance or permission.
"""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import botocore
from botocore import xform_name
from botocore.session import Session
from botocore.validate import validate_parameters

HERE = Path(__file__).resolve().parent
MUTATIONS = {
    ('sns', 'create-topic'), ('sns', 'set-topic-attributes'),
    ('kms', 'create-key'), ('kms', 'create-alias'),
    ('iam', 'update-assume-role-policy'), ('iam', 'put-role-policy'),
    ('dynamodb', 'create-table'), ('dynamodb', 'update-continuous-backups'), ('dynamodb', 'put-resource-policy'),
    ('ssm', 'put-parameter'),
    ('secretsmanager', 'create-secret'), ('secretsmanager', 'put-resource-policy'),
    ('logs', 'create-log-group'), ('logs', 'put-retention-policy'), ('logs', 'put-metric-filter'),
    ('lambda', 'create-function'), ('lambda', 'update-function-code'), ('lambda', 'update-function-configuration'),
    ('lambda', 'put-function-concurrency'), ('lambda', 'add-permission'),
    ('events', 'put-rule'), ('events', 'put-targets'), ('cloudwatch', 'put-metric-alarm'),
}
NEGATED = {'--no-multi-region': 'MultiRegion', '--no-publish': 'Publish'}


def operation_name(name):
    return ''.join(part.capitalize() for part in name.split('-'))


def convert(values, shape):
    if shape.type_name == 'list':
        if len(values) == 1 and values[0].startswith('['):
            values = json.loads(values[0])
            return [convert([value], shape.member) if not isinstance(value, dict) else value for value in values]
        return [convert([value], shape.member) for value in values]
    value = values[0]
    if shape.type_name == 'blob':
        if value.startswith('fileb://'):
            file = Path(value[7:])
            assert file.is_file(), file
            return file.read_bytes()
        return value.encode()
    if shape.type_name in ('structure', 'map'):
        if value.startswith('{'):
            return json.loads(value)
        fields = dict(pair.split('=', 1) for pair in value.split(','))
        if shape.type_name == 'map':
            return fields
        return {key: convert([item], shape.members[key]) if key in shape.members else item for key, item in fields.items()}
    if shape.type_name in ('integer', 'long'):
        return int(value)
    if shape.type_name in ('float', 'double'):
        return float(value)
    if shape.type_name == 'boolean':
        return value == 'true'
    return value


def parameters(args, model):
    by_flag = {'--' + xform_name(key, '-'): (key, shape) for key, shape in model.input_shape.members.items()}
    result, i = {}, 2
    while i < len(args):
        flag = args[i]
        i += 1
        if flag in ('--region', '--output'):
            i += 1
            continue
        if flag == '--no-paginate':
            continue
        if flag in NEGATED:
            result[NEGATED[flag]] = False
            continue
        if flag == '--zip-file' and flag not in by_flag and model.name == 'CreateFunction':
            # CLI v2's required convenience option maps to Code.ZipFile.
            result['Code'] = {'ZipFile': Path(args[i][7:]).read_bytes()}
            i += 1
            continue
        if flag not in by_flag:
            raise AssertionError('Unmodeled command option: ' + flag)
        key, shape = by_flag[flag]
        if shape.type_name == 'boolean':
            result[key] = True
            continue
        values = []
        while i < len(args) and not args[i].startswith('--'):
            values.append(args[i])
            i += 1
        if not values:
            raise AssertionError('Missing value: ' + flag)
        result[key] = convert(values, shape)
    return result


class LoopbackHandler(BaseHTTPRequestHandler):
    requests_seen = 0
    def log_message(self, *_args):
        pass
    def handle_request(self):
        type(self).requests_seen += 1
        self.rfile.read(int(self.headers.get('Content-Length', '0')))
        self.send_response(400)
        self.send_header('Content-Type', 'application/json')
        self.end_headers()
        self.wfile.write(b'{"__type":"OfflineContractOnly","message":"loopback only"}')
    do_POST = handle_request
    do_PUT = handle_request
    do_GET = handle_request


def main():
    aws, node = shutil.which('aws'), shutil.which('node')
    if not aws or not node:
        raise RuntimeError('AWS CLI and Node are required for offline validation.')
    env = {'PATH': os.environ.get('PATH', ''), 'AWS_ACCESS_KEY_ID': 'OFFLINE_DUMMY',
           'AWS_SECRET_ACCESS_KEY': 'OFFLINE_DUMMY_NOT_A_SECRET', 'AWS_DEFAULT_REGION': 'us-east-1',
           'AWS_EC2_METADATA_DISABLED': 'true', 'AWS_MAX_ATTEMPTS': '1', 'AWS_PAGER': '',
           'AWS_CONFIG_FILE': os.devnull, 'AWS_SHARED_CREDENTIALS_FILE': os.devnull,
           'NO_PROXY': '127.0.0.1,localhost', 'AWS_CLI_AUTO_PROMPT': 'off'}
    version = subprocess.run([aws, '--version'], env=env, capture_output=True, text=True, check=True)
    print(version.stdout.strip() or version.stderr.strip(), flush=True)
    print('botocore ' + botocore.__version__, flush=True)
    capture_dir = tempfile.mkdtemp(prefix='signer-operator-contract-', dir='/tmp')
    try:
        capture = subprocess.run([node, str(HERE / 'contract-capture.mjs'), capture_dir], env=env,
                                 capture_output=True, text=True, check=True, timeout=180)
        calls = json.loads(capture.stdout)
        writes = [call for call in calls if (call['service'], call['operation']) in MUTATIONS]
        observed = {(call['service'], call['operation']) for call in writes}
        assert observed == MUTATIONS, ('Missing mutation contracts', MUTATIONS - observed, observed - MUTATIONS)
        session = Session()
        session.set_credentials('OFFLINE_DUMMY', 'OFFLINE_DUMMY_NOT_A_SECRET')
        for call in writes:
            pair = (call['service'], call['operation'])
            model = session.get_service_model(pair[0]).operation_model(operation_name(pair[1]))
            validate_parameters(parameters(call['args'], model), model.input_shape)
        print(f'PASS service models: {len(writes)} emitted writes, {len(observed)} operation contracts', flush=True)
        server = HTTPServer(('127.0.0.1', 0), LoopbackHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        endpoint = f'http://127.0.0.1:{server.server_port}'
        try:
            unique = {tuple(call['args']): call for call in writes}
            for args, call in unique.items():
                before = LoopbackHandler.requests_seen
                result = subprocess.run([aws, *args, '--endpoint-url', endpoint, '--cli-connect-timeout', '2', '--cli-read-timeout', '2'],
                                        env=env, capture_output=True, text=True, timeout=30)
                assert LoopbackHandler.requests_seen == before + 1, ('CLI rejected emitted arguments before loopback', call['service'], call['operation'], result.stdout, result.stderr)
                print('PASS CLI loopback ' + call['service'] + ' ' + call['operation'], flush=True)
        finally:
            server.shutdown(); server.server_close(); thread.join()
    finally:
        shutil.rmtree(capture_dir)
    print('PASS offline validation complete; no real AWS session or AWS endpoint used', flush=True)


if __name__ == '__main__':
    main()
