"""Compile the repository's own HLSL fixtures and check the resulting metadata."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def main(cli, tool, compiler):
    source = Path(__file__).with_name("example.hlsl").resolve()
    mode = {"dxc": ("-", "6_0", "DXIL", "6.0"),
            "fxc": ("/", "5_0", "DXBC", "5.0")}[tool]
    flag, profile, expected_format, expected_model = mode
    with tempfile.TemporaryDirectory() as work:
        for prefix, stage in (("vs", "vertex"), ("ps", "pixel")):
            dest = Path(work) / (prefix + ".bin")
            subprocess.run([compiler, flag + "T", prefix + "_" + profile, flag + "E",
                            prefix + "_main", flag + "Fo", str(dest), str(source)],
                           check=True, timeout=60)
            result = json.loads(subprocess.check_output([cli, "shader", str(dest)], timeout=15))
            assert (result["format"], result["stage"], result["shader_model"]) == (
                expected_format, stage, expected_model), result
            print(f"{tool}: {stage} {expected_model} PASS")


if __name__ == "__main__":
    main(*sys.argv[1:])
