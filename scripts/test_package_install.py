"""Run with python -B scripts/test_package_install.py. Uses a dummy installer only."""

import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from package_install import package


BASH = shutil.which("bash")
if os.name == "nt" and shutil.which("git"):
    BASH = Path(shutil.which("git")).parents[1] / "bin" / "bash.exe"

STUB = """#!/usr/bin/env bash
set -eu
if [[ $1 == --uninstall ]]; then
    [[ ! -e ./mmpanel-linux-amd64 && ! -e ./mmpanel-linux-arm64 ]]
    echo "uninstall stub $*"
    exit "${STUB_EXIT:-0}"
fi
[[ $1 == --binary && $2 == ./mmpanel-linux-* && -f $2 && $3 == --sha256 ]]
if [[ $OSTYPE == linux* ]]; then [[ -x $2 ]]; fi
[[ $(sha256sum < "$2") == "$4 "* ]]
shift 4
echo "stub $*"
exit "${STUB_EXIT:-0}"
"""


class PackageTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent)
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        (self.root / "install.sh").write_bytes(STUB.replace("\n", "\r\n").encode())
        (self.root / "bin").mkdir()
        (self.root / "work").mkdir()
        for arch, machine in (("amd64", 62), ("arm64", 183)):
            stub = b"\x7fELF\x02\x01" + bytes(12) + machine.to_bytes(2, "little")
            (self.root / "bin" / f"mmpanel-linux-{arch}").write_bytes(stub)

    def invoke(self, *args, stdin=b"", status=0):
        result = subprocess.run([BASH, *args], cwd=self.root, input=stdin,
                                env=dict(os.environ, TMPDIR="work", STUB_EXIT=str(status)),
                                capture_output=True, timeout=15)
        self.assertEqual(list((self.root / "work").iterdir()), [])
        return result

    def test_bundle(self):
        for arch, args in (("amd64", ["--port", "12889"]), ("arm64", [])):
            output, digest = package(self.root, arch)
            self.assertEqual(hashlib.sha256(output.read_bytes()).hexdigest(), digest)
            self.assertNotIn(b"\r", output.read_bytes())
            result = self.invoke(output.relative_to(self.root).as_posix(), *args)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(("stub " + " ".join(args) + "\n").encode(), result.stdout)

    def test_failure_and_stdin(self):
        output, _ = package(self.root, "amd64")
        file = output.relative_to(self.root).as_posix()
        self.assertEqual(self.invoke(file, status=9).returncode, 9)
        piped = self.invoke(stdin=output.read_bytes())
        self.assertEqual(piped.returncode, 2)
        self.assertIn("请先保存".encode(), piped.stderr)
        self.assertEqual(self.invoke(file, "--binary", "other").returncode, 2)
        digest = hashlib.sha256((output.parent / "mmpanel-linux-amd64").read_bytes()).hexdigest()
        output.write_bytes(output.read_bytes().replace(digest.encode(), b"0" * 64))
        failed = self.invoke(file)
        self.assertNotEqual(failed.returncode, 0)
        self.assertNotIn(b"stub ", failed.stdout)

    def test_uninstall_only_checks_and_invokes_installer(self):
        for arch, args in (("amd64", ["--uninstall"]), ("arm64", ["--uninstall", "--dry-run"])):
            output, _ = package(self.root, arch)
            file = output.relative_to(self.root).as_posix()
            # Even a corrupted embedded binary must not be extracted in uninstall mode.
            bundle = output.read_bytes()
            start = bundle.index(b"\n", bundle.index(b"<<'BINARY'")) + 1
            output.write_bytes(bundle[:start] + b"!" + bundle[start + 1:])
            result = self.invoke(file, *args, status=9)
            self.assertEqual(result.returncode, 9, result.stderr)
            self.assertIn(("uninstall stub " + " ".join(args) + "\n").encode(), result.stdout)
            digest = hashlib.sha256(STUB.encode()).hexdigest().encode()
            output.write_bytes(bundle.replace(digest, b"0" * 64))
            failed = self.invoke(file, *args)
            self.assertNotEqual(failed.returncode, 0)
            self.assertNotIn(b"stub ", failed.stdout)

    def test_uninstall_rejects_other_options(self):
        output, _ = package(self.root, "amd64")
        file = output.relative_to(self.root).as_posix()
        for args in (["--dry-run"], ["--dry-run", "--uninstall"], ["--uninstall", "--purge"],
                     ["--uninstall", "--port", "12889"], ["--uninstall", "--dry-run", "extra"]):
            with self.subTest(args=args):
                result = self.invoke(file, *args)
                self.assertEqual(result.returncode, 2)
                self.assertNotIn(b"stub ", result.stdout)

    def test_wrong_arch(self):
        shutil.copyfile(self.root / "bin/mmpanel-linux-arm64", self.root / "bin/mmpanel-linux-amd64")
        with self.assertRaises(ValueError):
            package(self.root, "amd64")


if __name__ == "__main__":
    unittest.main()
