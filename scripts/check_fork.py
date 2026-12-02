"""Preview an upstream merge and run the Paperless Android login checks."""

import argparse
import base64
from contextlib import ExitStack, suppress
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET


ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / 'integration_test' / 'fixtures'
REVERSE_PORTS = (18443, 18445, 18446, 18447, 18448)
LAB_READY = 'Paperless TLS lab ready'


def preview_merge(ref):
    revision = subprocess.check_output(
        ['git', 'rev-parse', '--verify', '--end-of-options', f'{ref}^{{commit}}'],
        text=True,
    ).strip()
    objects = subprocess.check_output(
        ['git', 'rev-parse', '--path-format=absolute', '--git-path', 'objects'],
        text=True,
    ).strip()
    with tempfile.TemporaryDirectory(prefix='paperless-merge-') as temporary:
        env = os.environ.copy()
        alternates = env.get('GIT_ALTERNATE_OBJECT_DIRECTORIES')
        env['GIT_OBJECT_DIRECTORY'] = temporary
        env['GIT_ALTERNATE_OBJECT_DIRECTORIES'] = os.pathsep.join(
            path for path in (objects, alternates) if path
        )
        print(f'Previewing {ref} ({revision[:8]}) with HEAD', flush=True)
        result = subprocess.run(
            ['git', 'merge-tree', '--write-tree', '--name-only', revision, 'HEAD'],
            env=env, capture_output=True, text=True,
        )
    if result.returncode == 0:
        print('No merge conflicts.', flush=True)
    elif result.returncode == 1:
        print(result.stdout.partition('\n')[2], end='')
    if result.stderr:
        print(result.stderr, file=sys.stderr, end='')
    return result.returncode


def stop(process):
    for sig in (signal.SIGTERM, signal.SIGKILL):
        if process.poll() is not None:
            return
        with suppress(ProcessLookupError):
            os.killpg(process.pid, sig)
        try:
            process.wait(timeout=5)
            return
        except subprocess.TimeoutExpired:
            continue
    raise RuntimeError(f'Could not stop lab process {process.pid}')


def reverse_ports(adb, cleanup):
    listing = subprocess.check_output([*adb, 'reverse', '--list'], text=True, timeout=10)
    mappings = dict(line.split()[-2:] for line in listing.splitlines() if line.strip())
    for port in REVERSE_PORTS:
        endpoint = f'tcp:{port}'
        if mappings.get(endpoint) == endpoint:
            continue
        if endpoint in mappings:
            raise RuntimeError(f'Existing adb reverse uses {endpoint} for {mappings[endpoint]}')
        subprocess.run(
            [*adb, 'reverse', '--no-rebind', endpoint, endpoint], check=True, timeout=10,
        )
        cleanup.callback(
            subprocess.run, [*adb, 'reverse', '--remove', endpoint], check=True, timeout=10,
        )


def wait_for(probe, process, description, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f'Process exited with {process.returncode} before {description}')
        value = probe()
        if value:
            return value
        time.sleep(0.25)
    raise RuntimeError(f'Timed out waiting for {description}')


def tap(adb, flutter, description, timeout=30, **attributes):
    def find_center():
        result = subprocess.run(
            [*adb, 'exec-out', 'uiautomator', 'dump', '/dev/tty'],
            capture_output=True, text=True, timeout=15,
        )
        start = result.stdout.find('<?xml')
        end = result.stdout.rfind('</hierarchy>')
        if result.returncode or start < 0 or end < start:
            return None
        try:
            tree = ET.fromstring(result.stdout[start:end + len('</hierarchy>')])
        except ET.ParseError:
            return None
        for node in tree.iter('node'):
            if all(node.get(key) == value for key, value in attributes.items()):
                bounds = re.fullmatch(r'\[(\d+),(\d+)\]\[(\d+),(\d+)\]', node.get('bounds', ''))
                if bounds:
                    left, top, right, bottom = map(int, bounds.groups())
                    if right > left and bottom > top:
                        return str((left + right) // 2), str((top + bottom) // 2)
        return None

    center = wait_for(find_center, flutter, description, timeout)
    subprocess.run([*adb, 'shell', 'input', 'tap', *center], check=True, timeout=10)


def run_android_lab(device, cert_dir):
    adb = ['adb', '-s', device]
    subprocess.run([*adb, 'get-state'], check=True, timeout=10)
    with tempfile.TemporaryDirectory(prefix='paperless-lab-') as temporary:
        lab = Path(temporary)
        for file in ('ca.pem', 'server.pem', 'server.key', 'wrong.pem', 'wrong.key',
                     'untrusted.pem', 'untrusted.key'):
            shutil.copyfile(cert_dir / file, lab / file)
        definitions = lab / 'defines.json'
        definitions.write_text(json.dumps({
            'PAPERLESS_LAB_SERVER': 'https://127.0.0.1:18443',
            'PAPERLESS_LAB_WRONG_HOST': 'https://127.0.0.1:18446',
            'PAPERLESS_LAB_UNTRUSTED': 'https://127.0.0.1:18447',
            'PAPERLESS_LAB_PASSWORD_SERVER': 'https://127.0.0.1:18448',
            'PAPERLESS_LAB_PFX': base64.b64encode((cert_dir / 'client.pfx').read_bytes()).decode(),
        }))
        journal = lab / 'server.log'
        try:
            with journal.open('wb') as log, ExitStack() as cleanup:
                server = subprocess.Popen(
                    [sys.executable, str(FIXTURES / 'android_keychain_lab_server.py')],
                    cwd=lab, stdout=log, stderr=subprocess.STDOUT, start_new_session=True,
                )
                cleanup.callback(stop, server)
                wait_for(lambda: LAB_READY in journal.read_text(), server, 'TLS lab', 10)
                reverse_ports(adb, cleanup)
                flutter = subprocess.Popen(
                    ['flutter', 'test', '--no-pub', '--reporter', 'expanded', '-d', device,
                     f'--dart-define-from-file={definitions}',
                     'integration_test/android_keychain_lab_test.dart'],
                    stdin=subprocess.DEVNULL, start_new_session=True,
                )
                cleanup.callback(stop, flutter)
                tap(adb, flutter, 'KeyChain lab certificate (build or device setup)', 360,
                    package='com.android.keychain', text='paperless-lab',
                    **{'resource-id': 'com.android.keychain:id/cert_item_alias'})
                tap(adb, flutter, 'KeyChain approval', package='com.android.keychain',
                    **{'resource-id': 'android:id/button1'})
                for attempt in (1, 2):
                    tap(adb, flutter, f'synthetic Dex sign-in {attempt}',
                        package='de.astubenbord.paperless_mobile.debug',
                        text='Finish synthetic Dex sign-in')
                    wait_for(
                        lambda: journal.read_text().count('paperless GET /callback ') >= attempt,
                        flutter, f'Dex callback {attempt}', 15,
                    )
                if flutter.wait(timeout=90):
                    raise RuntimeError(f'Flutter integration tests exited with {flutter.returncode}')
                subprocess.run(
                    [sys.executable, '-E', str(FIXTURES / 'check_android_keychain_lab.py'),
                     str(journal), '--passwords'], check=True, timeout=10,
                )
        except (OSError, RuntimeError, subprocess.SubprocessError):
            print(journal.read_text(errors='replace'), file=sys.stderr, end='')
            raise


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, epilog='Lab setup: integration_test/fixtures/README.md',
    )
    parser.add_argument('--upstream-ref', help='Local upstream tag or revision for a merge preview')
    parser.add_argument('--device', help='Booted lab emulator serial, for example emulator-5554')
    parser.add_argument('--cert-dir', type=Path, help='Directory with the synthetic lab certificates')
    args = parser.parse_args()
    if bool(args.device) != bool(args.cert_dir) or not (args.upstream_ref or args.device):
        parser.error('Use --upstream-ref, or specify --device and --cert-dir together.')
    if args.device and not re.fullmatch(r'emulator-[0-9]+', args.device):
        parser.error('--device must be a local Android emulator serial.')

    cert_dir = args.cert_dir.resolve() if args.cert_dir else None
    os.chdir(ROOT)
    try:
        if args.upstream_ref:
            result = preview_merge(args.upstream_ref)
            if result:
                return result
        if args.device:
            subprocess.run(['flutter', 'test', '--reporter', 'expanded'], check=True, timeout=360)
            run_android_lab(args.device, cert_dir)
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        print(error, file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
    return 0


if __name__ == '__main__':
    sys.exit(main())
