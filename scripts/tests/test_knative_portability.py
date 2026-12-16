#!/usr/bin/env python3
"""Verify Knative webhook startup retries in the portability script."""

import os
from pathlib import Path
import signal
import socket
import struct
import subprocess
import tempfile
import threading
import time
import unittest


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/test-knative-portability.sh"


class KnativePortabilityWebhookRetryTests(unittest.TestCase):
    def run_retry_helper(self, stub_body):
        with tempfile.TemporaryDirectory() as directory:
            temp = Path(directory)
            state = temp / "attempts"
            stub = temp / "fake-kubectl"
            stub.write_text("#!/usr/bin/env bash\nset -euo pipefail\n" + stub_body)
            stub.chmod(0o755)
            command = (
                f'LAMPYR_PORTABILITY_SOURCE_ONLY=1 source "{SCRIPT}"; '
                f'retry_knative_webhook "{stub}" patch configmap config-network'
            )
            result = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", command],
                env={**os.environ, "STATE_FILE": str(state), "LAMPYR_WEBHOOK_RETRY_DELAY": "0"},
                capture_output=True,
                text=True,
            )
            attempts = int(state.read_text().strip()) if state.exists() else 0
            return result, attempts

    def test_retries_transient_webhook_connection_refused_until_ready(self):
        result, attempts = self.run_retry_helper(
            'count=$(cat "$STATE_FILE" 2>/dev/null || echo 0)\n'
            'count=$((count + 1))\n'
            'echo "$count" >"$STATE_FILE"\n'
            'if [[ "$count" -lt 3 ]]; then\n'
            '  echo \'Error from server (InternalError): failed calling webhook "config.webhook.serving.knative.dev": Post "https://webhook.knative-serving.svc:443/config-validation?timeout=10s": dial tcp 10.96.215.60:443: connect: connection refused\' >&2\n'
            '  exit 1\n'
            'fi\n'
            'echo "configmap/config-network patched"\n'
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(attempts, 3)
        self.assertIn("configmap/config-network patched", result.stdout)

    def test_does_not_retry_webhook_admission_denial(self):
        result, attempts = self.run_retry_helper(
            'count=$(cat "$STATE_FILE" 2>/dev/null || echo 0)\n'
            'echo "$((count + 1))" >"$STATE_FILE"\n'
            'echo \'Error from server (BadRequest): admission webhook "config.webhook.serving.knative.dev" denied the request: invalid ingress-class\' >&2\n'
            'exit 1\n'
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(attempts, 1)
        self.assertIn("denied the request", result.stderr)

    def test_signal_during_retry_leaves_no_temporary_files(self):
        with tempfile.TemporaryDirectory() as directory:
            temp = Path(directory)
            tmp_dir = temp / "tmp"
            tmp_dir.mkdir()
            ready = temp / "ready"
            stub = temp / "fake-kubectl"
            stub.write_text(
                "#!/usr/bin/env bash\n"
                'touch "$READY_FILE"\n'
                'echo \'failed calling webhook "config.webhook.serving.knative.dev": connect: connection refused\' >&2\n'
                "exit 1\n"
            )
            stub.chmod(0o755)
            command = (
                f'LAMPYR_PORTABILITY_SOURCE_ONLY=1 source "{SCRIPT}"; '
                f'retry_knative_webhook "{stub}" patch configmap config-network'
            )
            proc = subprocess.Popen(
                ["bash", "-euo", "pipefail", "-c", command],
                env={
                    **os.environ,
                    "TMPDIR": str(tmp_dir),
                    "READY_FILE": str(ready),
                    "LAMPYR_WEBHOOK_RETRY_DELAY": "30",
                },
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                start_new_session=True,
            )
            try:
                for _ in range(100):
                    if ready.exists():
                        break
                    proc.poll()
                    time.sleep(0.02)
                signalled = time.monotonic()
                os.killpg(proc.pid, signal.SIGTERM)
                proc.communicate(timeout=5)
                self.assertLess(time.monotonic() - signalled, 2)
            finally:
                if proc.poll() is None:
                    os.killpg(proc.pid, signal.SIGKILL)
                    proc.communicate()
                else:
                    if proc.stdout:
                        proc.stdout.close()
                    if proc.stderr:
                        proc.stderr.close()
            self.assertEqual(list(tmp_dir.iterdir()), [])

    def test_stops_before_starting_attempt_past_deadline(self):
        with tempfile.TemporaryDirectory() as directory:
            temp = Path(directory)
            state = temp / "attempts"
            stub = temp / "fake-kubectl"
            stub.write_text(
                "#!/usr/bin/env bash\n"
                'count=$(cat "$STATE_FILE" 2>/dev/null || echo 0)\n'
                'echo "$((count + 1))" >"$STATE_FILE"\n'
                "sleep 1\n"
                'echo \'failed calling webhook "config.webhook.serving.knative.dev": connect: connection refused\' >&2\n'
                "exit 1\n"
            )
            stub.chmod(0o755)
            command = (
                f'LAMPYR_PORTABILITY_SOURCE_ONLY=1 source "{SCRIPT}"; '
                f'retry_knative_webhook "{stub}" patch configmap config-network'
            )
            result = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", command],
                env={
                    **os.environ,
                    "STATE_FILE": str(state),
                    "LAMPYR_WEBHOOK_RETRY_TIMEOUT": "1",
                    "LAMPYR_WEBHOOK_RETRY_DELAY": "1",
                },
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(int(state.read_text().strip()), 1)

    def test_bounds_stalled_in_flight_command_to_retry_timeout(self):
        with tempfile.TemporaryDirectory() as directory:
            temp = Path(directory)
            stub = temp / "stalled-kubectl"
            stub.write_text(
                "#!/usr/bin/env bash\n"
                "sleep 10\n"
                "echo 'unexpected late success'\n"
            )
            stub.chmod(0o755)
            command = (
                f'LAMPYR_PORTABILITY_SOURCE_ONLY=1 source "{SCRIPT}"; '
                f'retry_knative_webhook "{stub}" patch configmap config-network'
            )
            started = time.monotonic()
            result = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", command],
                env={**os.environ, "LAMPYR_WEBHOOK_RETRY_TIMEOUT": "1"},
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.returncode, 124)
            self.assertLess(time.monotonic() - started, 4)
            self.assertNotIn("unexpected late success", result.stdout)

    def test_download_knative_manifest_retries_transient_504_and_tcp_reset(self):
        attempts = 0
        stop = threading.Event()
        server = socket.socket()
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.settimeout(0.2)
        server.bind(("127.0.0.1", 0))
        server.listen(8)
        port = server.getsockname()[1]

        def serve():
            nonlocal attempts
            while not stop.is_set() and attempts < 3:
                try:
                    conn, _ = server.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                with conn:
                    conn.settimeout(2.0)
                    attempts += 1
                    conn.recv(1024)
                    if attempts == 1:
                        conn.sendall(
                            b"HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 0\r\n\r\n"
                        )
                    elif attempts == 2:
                        conn.sendall(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 64\r\n\r\nstale-partial"
                        )
                        conn.setsockopt(
                            socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0)
                        )
                    else:
                        body = b"apiVersion: v1\nkind: Namespace\n"
                        conn.sendall(
                            f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\n\r\n".encode()
                            + body
                        )

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as directory:
                output = Path(directory) / "manifest.yaml"
                url = f"http://127.0.0.1:{port}/serving-core.yaml"
                command = (
                    f'LAMPYR_PORTABILITY_SOURCE_ONLY=1 source "{SCRIPT}"; '
                    f'download_knative_manifest "{url}" "{output}"'
                )
                result = subprocess.run(
                    ["bash", "-euo", "pipefail", "-c", command],
                    env={
                        **os.environ,
                        "HOME": directory,
                        "CURL_HOME": directory,
                        "NO_PROXY": "*",
                        "no_proxy": "*",
                        "LAMPYR_CURL_RETRIES": "3",
                        "LAMPYR_CURL_RETRY_DELAY": "1",
                        "LAMPYR_CURL_RETRY_MAX_TIME": "15",
                        "LAMPYR_CURL_MAX_TIME": "5",
                        "LAMPYR_CURL_SPEED_TIME": "5",
                    },
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(result.returncode, 0, msg=result.stderr)
                self.assertEqual(attempts, 3)
                self.assertEqual(output.read_text(), "apiVersion: v1\nkind: Namespace\n")
        finally:
            stop.set()
            server.close()
            thread.join(timeout=5)


if __name__ == "__main__":
    unittest.main()
