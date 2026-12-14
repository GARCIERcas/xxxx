"""CTest harness for the repo-built ABI fixture, not a loader for arbitrary files.

The build directory and toolchain must be trusted. Both runs use the native OS
loader. The supervised child gets a fresh working directory and reduced
environment; this is process separation, NOT a sandbox. The fixed fixture
does not spawn children. Timeout cleanup covers the direct child only.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SOURCE = Path(__file__).resolve().parents[2]
NAME = "pvi_abi_fixture" + (".exe" if os.name == "nt" else "")
TIMEOUT = 10
OUTPUT_LIMIT = 16384


def fixture(directory):
    """Reject file paths, symlinked binaries and unrelated build directories."""
    directory = directory.resolve(strict=True)
    if not directory.is_dir():
        raise ValueError("expected a ProjectVI CMake build directory")
    # Multi-configuration generators can append a configuration subfolder.
    cache = directory / "CMakeCache.txt"
    if not cache.is_file() and directory.name in {
        "Release", "Debug", "RelWithDebInfo", "MinSizeRel"
    }:
        cache = directory.parent / "CMakeCache.txt"
    fields = {}
    for line in cache.read_text(encoding="utf-8").splitlines():
        if line.startswith(("CMAKE_PROJECT_NAME:", "CMAKE_HOME_DIRECTORY:")):
            key, _, value = line.partition("=")
            fields[key.split(":")[0]] = value
    home = fields.get("CMAKE_HOME_DIRECTORY")
    if fields.get("CMAKE_PROJECT_NAME") != "ProjectVI" or not home or Path(home).resolve() != SOURCE:
        raise ValueError("CMake build does not match this ProjectVI checkout")
    path = directory / NAME
    if path.is_symlink() or not path.is_file() or path.resolve(strict=True) != path:
        raise ValueError("missing or linked ABI fixture")
    return path


def execute(command, cwd, supervised, timeout=TIMEOUT):
    options = {}
    if supervised:
        # Keep Windows system variables for normal DLL/system service discovery.
        keep = {"SYSTEMROOT", "WINDIR", "SYSTEMDRIVE", "PROCESSOR_ARCHITECTURE", "LANG"}
        options["env"] = {k: v for k, v in os.environ.items() if k.upper() in keep}
        options["env"].update(TEMP=str(cwd), TMP=str(cwd), TMPDIR=str(cwd))
        if os.name == "nt":
            options["creationflags"] = subprocess.CREATE_NO_WINDOW
        else:
            options["start_new_session"] = True
    # Files prevent a child blocked on a full pipe. Read only a bounded result.
    with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as errors:
        with subprocess.Popen(command, cwd=cwd, stdin=subprocess.DEVNULL,
                              stdout=output, stderr=errors, close_fds=True,
                              shell=False, **options) as child:
            try:
                code = child.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
                raise
            output.seek(0)
            errors.seek(0)
            out = output.read(OUTPUT_LIMIT + 1)
            err = errors.read(OUTPUT_LIMIT + 1)
            if max(len(out), len(err)) > OUTPUT_LIMIT:
                raise ValueError("fixture output limit exceeded")
            if code != 0:
                raise ValueError(f"fixture exit {code}: {err[:512].decode('utf-8', 'replace')}")
            return code, out


def compare(normal, supervised):
    if normal != supervised:
        raise ValueError("exit status or stdout differs under supervision")
    code, stdout = normal
    report = json.loads(stdout)
    if not isinstance(report, dict) or report.get("status") != "PASS" or code != 0:
        raise ValueError("fixture did not report PASS")
    expected = "windows-x64" if os.name == "nt" else "linux-x64-ms_abi"
    if report.get("abi") != expected:
        raise ValueError("fixture ABI does not match this host")
    return {"status": "PASS", "fixture": NAME, "abi": expected,
            "comparison": "native-direct-vs-supervised",
            "exit_code": code, "stdout_sha256": hashlib.sha256(stdout).hexdigest()}


def check(directory):
    path = fixture(directory)
    command = [str(path)]
    normal = execute(command, path.parent, False)
    with tempfile.TemporaryDirectory(prefix="pvi-check-") as work:
        supervised = execute(command, Path(work), True)
    return compare(normal, supervised)


class SupervisorTests(unittest.TestCase):
    def test_timeout_and_nonzero(self):
        with tempfile.TemporaryDirectory() as work:
            for supervised in (False, True):
                with self.assertRaises(subprocess.TimeoutExpired):
                    execute([sys.executable, "-I", "-c", "import time; time.sleep(20)"],
                            work, supervised, timeout=0.1)
                with self.assertRaisesRegex(ValueError, "exit 7"):
                    execute([sys.executable, "-I", "-c", "raise SystemExit(7)"], work, supervised)

    def test_rejects_output_and_mismatch(self):
        with tempfile.TemporaryDirectory() as work:
            with self.assertRaisesRegex(ValueError, "output limit"):
                execute([sys.executable, "-I", "-c", "print('x'*20000)"], work, True)
        with self.assertRaisesRegex(ValueError, "differs"):
            compare((0, b"{}"), (0, b"{ }"))
        with self.assertRaisesRegex(ValueError, "did not report PASS"):
            compare((0, b"{}"), (0, b"{}"))

    def test_rejects_unrelated_build(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            (root / "CMakeCache.txt").write_text(
                f"CMAKE_PROJECT_NAME:STATIC=Other\nCMAKE_HOME_DIRECTORY:INTERNAL={SOURCE}\n",
                encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "does not match"):
                fixture(root)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--self-test", action="store_true")
    source.add_argument("build_dir", nargs="?", type=Path)
    args = parser.parse_args()
    if args.self_test:
        unittest.main(argv=[sys.argv[0]])
    else:
        try:
            print(json.dumps(check(args.build_dir)))
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            print(json.dumps({"status": "FAIL", "reason": str(error)}), file=sys.stderr)
            sys.exit(1)
