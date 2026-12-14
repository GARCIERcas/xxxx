"""Phase 1 CLI tests: static analysis only."""
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from fixtures import pe_image, coff_object


def run(cli, folder):
    def invoke(verb, data, *args, error=False):
        f = folder / "input.bin"
        f.write_bytes(data)
        p = subprocess.run([cli, verb, str(f), *args], capture_output=True, timeout=10)
        if error:
            assert p.returncode != 0 and not p.stdout, p
            assert json.loads(p.stderr)["error"], p
            return
        assert p.returncode == 0 and not p.stderr, p
        return json.loads(p.stdout)

    # Direct call to a separate ret plus an unresolved register jump.
    cfg = invoke("cfg", bytes.fromhex("e802000000ffe0c3"), "0x1000")
    assert [f["entry"] for f in cfg["functions"]] == [0x1000, 0x1007]
    assert any(e["kind"] == "call" and e["to"] == 0x1007 for e in cfg["edges"])
    assert any(e["kind"] == "indirect_branch" and e["to"] is None for e in cfg["edges"])
    invoke("cfg", b"", error=True)

    audit = invoke("preflight", pe_image())
    assert audit["kind"] == "offline_pe_policy"
    assert not audit["passes_fixture_policy"]
    assert audit["write_execute_conflicts"] == []
    assert audit["disallowed_imports"][0]["symbol"]["ordinal"] == 7
    clean = bytearray(pe_image())
    struct.pack_into("<Q", clean, 0x548, 0)
    assert invoke("preflight", clean)["passes_fixture_policy"]
    invoke("preflight", coff_object(), error=True)

    tokens = struct.pack("<II", 0x50, 2)
    dxbc = struct.pack("<4s16xIIII4sI", b"DXBC", 1, 52, 1, 36, b"SHDR", len(tokens)) + tokens
    shader = invoke("shader", dxbc)
    assert shader["format"] == "DXBC" and shader["stage"] == "pixel", shader
    invoke("shader", dxbc[:-1], error=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as work:
        run(sys.argv[1], Path(work))
    print("Phase 1 CLI: PASS")
