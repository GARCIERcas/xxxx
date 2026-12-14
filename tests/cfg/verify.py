"""Compile self-authored functions, extract code, and inspect them without execution."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("projectvi", type=Path)
    parser.add_argument("--cc", default=os.environ.get("CC", "cc"))
    parser.add_argument("--cxx", default=os.environ.get("CXX", "c++"))
    parser.add_argument("--rustc", default=os.environ.get("RUSTC", "rustc"))
    parser.add_argument("--objcopy", default=os.environ.get("OBJCOPY", "objcopy"))
    args = parser.parse_args()
    src = Path(__file__).resolve().parent
    with tempfile.TemporaryDirectory(prefix="pvi-cfg-") as directory:
        out = Path(directory)
        cases = [
            ("C", "control.c", [args.cc, "-std=c17", "-O0", "-c"], ".text"),
            ("C++", "control.cpp", [args.cxx, "-std=c++23", "-O0", "-c"], ".text"),
            ("Assembly", "control.s", [args.cc, "-c"], ".text"),
            ("Rust", "control.rs",
             [args.rustc, "--edition=2021", "--crate-type=lib", "-C", "panic=abort",
              "-C", "overflow-checks=off", "-C", "opt-level=0", "--emit=obj"],
             ".text.simple"),
        ]
        for n, (language, name, compiler, section) in enumerate(cases):
            obj = out / f"{n}.o"
            raw = out / f"{n}.bin"
            subprocess.run([*compiler, str(src / name), "-o", str(obj)], check=True, timeout=30)
            subprocess.run([args.objcopy, "-O", "binary", f"--only-section={section}",
                            str(obj), str(raw)], check=True, timeout=30)
            result = subprocess.run([str(args.projectvi.resolve()), "cfg", str(raw), "0x1000"],
                                    check=True, timeout=30, capture_output=True)
            graph = json.loads(result.stdout)
            kinds = {edge["kind"] for edge in graph["edges"]}
            assert {"conditional", "return"} <= kinds, (language, graph)
            assert graph["entry"] == 0x1000 and not graph["warnings"], (language, graph)
            print(f"{language}: {graph['instruction_count']} instructions, "
                  f"{len(graph['blocks'])} blocks, verified conditional and return")


if __name__ == "__main__":
    main()
