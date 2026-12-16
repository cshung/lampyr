#!/usr/bin/env python3
"""Unit tests for scripts/apt-install.sh retry and argument hygiene."""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/apt-install.sh"


class AptInstallTests(unittest.TestCase):
    def _write_apt_stub(self, bin_dir: Path, body: str) -> Path:
        stub = bin_dir / "apt-get"
        stub.write_text("#!/usr/bin/env bash\nset -euo pipefail\n" + body)
        stub.chmod(0o755)
        return stub

    def test_succeeds_and_passes_noninteractive_retry_flags(self):
        with tempfile.TemporaryDirectory() as directory:
            temp = Path(directory)
            bin_dir = temp / "bin"
            bin_dir.mkdir()
            log = temp / "calls.log"
            self._write_apt_stub(
                bin_dir,
                'printf "%s|%s\\n" "${DEBIAN_FRONTEND:-}" "$*" >> "$CALL_LOG"\n',
            )
            result = subprocess.run(
                ["bash", str(SCRIPT), "cpio", "jq"],
                env={
                    **os.environ,
                    "PATH": f"{bin_dir}:{os.environ['PATH']}",
                    "CALL_LOG": str(log),
                    "LAMPYR_APT_SUDO": "0",
                },
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(result.returncode, 0, msg=result.stderr)
            calls = log.read_text().splitlines()
            self.assertEqual(len(calls), 2)
            for call in calls:
                self.assertIn("noninteractive|-o Acquire::Retries=3", call)
                self.assertIn("-o Acquire::http::Pipeline-Depth=0", call)
                self.assertIn("-o Acquire::http::No-Cache=true", call)
                self.assertIn("-o DPkg::Lock::Timeout=30", call)
            self.assertIn("-o APT::Update::Error-Mode=any update -q", calls[0])
            self.assertTrue(
                calls[1].endswith(
                    " install -y --no-install-recommends --no-remove -- cpio jq"
                )
            )

    def test_retries_transient_update_failure_and_cleans_partial_state(self):
        with tempfile.TemporaryDirectory() as directory:
            temp = Path(directory)
            bin_dir = temp / "bin"
            bin_dir.mkdir()
            state = temp / "state"
            state.write_text("0")
            log = temp / "calls.log"
            self._write_apt_stub(
                bin_dir,
                'printf "%s\\n" "$*" >> "$CALL_LOG"\n'
                'if [[ "$*" == *" update -q" ]]; then\n'
                '  [[ "$*" == *"APT::Update::Error-Mode=any"* ]] || exit 0\n'
                '  n=$(( $(cat "$STATE_FILE") + 1 ))\n'
                '  printf "%s" "$n" > "$STATE_FILE"\n'
                '  if (( n == 1 )); then\n'
                '    echo "E: Some index files failed to download." >&2\n'
                '    exit 100\n'
                '  fi\n'
                'fi\n',
            )
            result = subprocess.run(
                ["bash", str(SCRIPT), "cpio"],
                env={
                    **os.environ,
                    "PATH": f"{bin_dir}:{os.environ['PATH']}",
                    "STATE_FILE": str(state),
                    "CALL_LOG": str(log),
                    "LAMPYR_APT_SUDO": "0",
                    "LAMPYR_APT_ATTEMPTS": "3",
                    "LAMPYR_APT_RETRY_DELAY": "0",
                },
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(result.returncode, 0, msg=result.stderr)
            self.assertEqual(state.read_text(), "2")
            calls = log.read_text().splitlines()
            self.assertTrue(any(c.endswith(" clean") for c in calls))

    def test_does_not_retry_signal_interrupted_child(self):
        with tempfile.TemporaryDirectory() as directory:
            temp = Path(directory)
            bin_dir = temp / "bin"
            bin_dir.mkdir()
            state = temp / "state"
            state.write_text("0")
            self._write_apt_stub(
                bin_dir,
                'n=$(( $(cat "$STATE_FILE") + 1 ))\n'
                'printf "%s" "$n" > "$STATE_FILE"\n'
                'exit 143\n',
            )
            result = subprocess.run(
                ["bash", str(SCRIPT), "cpio"],
                env={
                    **os.environ,
                    "PATH": f"{bin_dir}:{os.environ['PATH']}",
                    "STATE_FILE": str(state),
                    "LAMPYR_APT_SUDO": "0",
                    "LAMPYR_APT_ATTEMPTS": "3",
                    "LAMPYR_APT_RETRY_DELAY": "0",
                },
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(result.returncode, 143)
            self.assertEqual(state.read_text(), "1")

    def test_preserves_exit_status_when_all_attempts_fail(self):
        with tempfile.TemporaryDirectory() as directory:
            temp = Path(directory)
            bin_dir = temp / "bin"
            bin_dir.mkdir()
            state = temp / "state"
            state.write_text("0")
            self._write_apt_stub(
                bin_dir,
                'if [[ "$*" == *" clean" ]]; then exit 0; fi\n'
                'n=$(( $(cat "$STATE_FILE") + 1 ))\n'
                'printf "%s" "$n" > "$STATE_FILE"\n'
                'if (( n == 2 )) && [[ "$*" == *"APT::Update::Error-Mode=any"* ]]; then\n'
                '  echo "final attempt must not fail on unrelated third-party repos" >&2\n'
                '  exit 99\n'
                'fi\n'
                'echo "E: Mirror unreachable" >&2\n'
                'exit 100\n',
            )
            result = subprocess.run(
                ["bash", str(SCRIPT), "cpio"],
                env={
                    **os.environ,
                    "PATH": f"{bin_dir}:{os.environ['PATH']}",
                    "STATE_FILE": str(state),
                    "LAMPYR_APT_SUDO": "0",
                    "LAMPYR_APT_ATTEMPTS": "2",
                    "LAMPYR_APT_RETRY_DELAY": "0",
                },
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(result.returncode, 100)
            self.assertEqual(state.read_text(), "2")
            self.assertIn("Mirror unreachable", result.stderr)

    def test_rejects_missing_or_option_like_package_names(self):
        with tempfile.TemporaryDirectory() as directory:
            temp = Path(directory)
            bin_dir = temp / "bin"
            bin_dir.mkdir()
            marker = temp / "called"
            self._write_apt_stub(bin_dir, 'touch "$CALLED_FILE"\n')
            for args in (
                [],
                ["-o", "APT::Update::Pre-Invoke::=id"],
                ["cpio", "--assume-no"],
                ["cpio-"],
                ["cpio+"],
            ):
                with self.subTest(args=args):
                    result = subprocess.run(
                        ["bash", str(SCRIPT), *args],
                        env={
                            **os.environ,
                            "PATH": f"{bin_dir}:{os.environ['PATH']}",
                            "CALLED_FILE": str(marker),
                            "LAMPYR_APT_SUDO": "0",
                        },
                        capture_output=True,
                        text=True,
                        timeout=15,
                    )
                    self.assertEqual(result.returncode, 2)
                    self.assertFalse(marker.exists())

    def test_rejects_invalid_retry_env_without_running_apt(self):
        with tempfile.TemporaryDirectory() as directory:
            temp = Path(directory)
            bin_dir = temp / "bin"
            bin_dir.mkdir()
            marker = temp / "called"
            self._write_apt_stub(bin_dir, 'touch "$CALLED_FILE"\n')
            for key, value in (
                ("LAMPYR_APT_ATTEMPTS", "0"),
                ("LAMPYR_APT_ATTEMPTS", "11"),
                ("LAMPYR_APT_ATTEMPTS", "9223372036854775808"),
                ("LAMPYR_APT_ATTEMPTS", "bad"),
                ("LAMPYR_APT_RETRY_DELAY", "-1"),
                ("LAMPYR_APT_RETRY_DELAY", "08"),
                ("LAMPYR_APT_RETRY_DELAY", "61"),
                ("LAMPYR_APT_SUDO", "invalid"),
            ):
                with self.subTest(key=key, value=value):
                    result = subprocess.run(
                        ["bash", str(SCRIPT), "cpio"],
                        env={
                            **os.environ,
                            "PATH": f"{bin_dir}:{os.environ['PATH']}",
                            "CALLED_FILE": str(marker),
                            "LAMPYR_APT_SUDO": "0",
                            key: value,
                        },
                        capture_output=True,
                        text=True,
                        timeout=15,
                    )
                    self.assertEqual(result.returncode, 2)
                    self.assertFalse(marker.exists())


if __name__ == "__main__":
    unittest.main()
