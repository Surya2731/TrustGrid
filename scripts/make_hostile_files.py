"""Write the hostile test files (test plan data set D4) into a folder.

    python scripts/make_hostile_files.py /some/empty/folder

Everything is synthetic. The big files are generated here instead of being committed. Nothing
in this script touches the network or runs any of the files.
"""

import gzip
import json
import sys
import zipfile
from pathlib import Path

HEADER = "source,external_id,name,identity_class,enabled,last_login,owner\n"
GOOD = "idp,u-1,Alice,human,true,2026-03-01T08:00:00Z,it-ops\n"


def write(folder: Path, name: str, data: bytes | str) -> None:
    (folder / name).write_bytes(data.encode() if isinstance(data, str) else data)


def main(target: str) -> None:
    folder = Path(target)
    folder.mkdir(parents=True, exist_ok=True)
    if any(folder.iterdir()):
        raise SystemExit(f"{folder} is not empty; give an empty folder")

    write(folder, "good.csv", HEADER + GOOD)
    write(folder, "formulas.csv", HEADER + 'idp,f1,"=cmd|\' /C calc\'!A0",human,true,,@SUM(A1)\n')
    write(folder, "bom.csv", b"\xef\xbb\xbf" + (HEADER + GOOD).encode())
    write(folder, "utf16.csv", b"\xff\xfe" + (HEADER + GOOD).encode("utf-16-le"))
    write(folder, "utf32.csv", b"\xff\xfe\x00\x00" + (HEADER + GOOD).encode("utf-32-le"))
    write(folder, "latin1.csv", HEADER.encode() + b"idp,u2,Jos\xe9,human,true,,\n")
    write(folder, "null_byte.csv", HEADER.encode() + b"idp,u3,Al\x00ice,human,true,,\n")
    write(folder, "exe_as_csv.csv", b"MZ\x90\x00\x03\x00\x00\x00" + b"\x00" * 200)
    write(folder, "elf_as_csv.csv", b"\x7fELF" + b"\x00" * 200)
    write(folder, "empty.csv", b"")
    write(folder, "header_only.csv", HEADER)
    write(folder, "duplicates.csv", HEADER + GOOD + GOOD)
    write(folder, "mixed_dates.csv", HEADER + "".join(
        f"idp,d{i},D{i},human,true,{v},\n"
        for i, v in enumerate(["2026-03-01T08:00:00Z", "03/01/2026", "2026-03-01", "1700000000", "2026-03-01T08:00:00"])
    ))
    write(folder, "mixed_newlines.csv", HEADER.replace("\n", "\r\n") + "idp,n1,A,human,true,,\r" + "idp,n2,B,human,true,,\n")
    write(folder, "ragged.csv", HEADER + "idp,r1\nidp,r2,B,human,true,,,extra\n" + GOOD)
    write(folder, "payloads.csv", "source,external_id,name\n" + "".join(
        f'idp,p{i},"{p.replace(chr(34), chr(34) * 2)}"\n' for i, p in enumerate([
            "x'); DROP TABLE identities;--", "<script>alert(1)</script>", "\"><img src=x onerror=alert(1)>",
            "{{7*7}}", "${7*7}", "../../etc/passwd", "%s%s%s%n", "‮txt.exe", "محمد", "李雷", "😀",
        ])
    ))
    write(folder, "huge_cell.csv", HEADER + "idp,big1,\"" + "A" * 20_000_000 + "\",human,true,,\n")
    write(folder, "oversize_30mb.csv", HEADER + "".join(f"idp,o{i},Name {i},human,true,,\n" for i in range(900_000))[:30_000_000])
    write(folder, "too_many_rows.csv", HEADER + "".join(f"idp,t{i},N{i},human,true,,\n" for i in range(200_001)))
    write(folder, "100k_columns.csv", "source,external_id,name," + ",".join(f"c{i}" for i in range(100_000)) + "\nidp,w1,W\n")
    write(folder, "bad_header.csv", "source,external_id,name,=cmd()\nidp,h1,H,x\n")
    write(folder, "gzip_bomb.csv.gz", gzip.compress(b"0" * 1_000_000_000, compresslevel=9))
    with zipfile.ZipFile(folder / "zip_traversal.zip", "w") as archive:
        archive.writestr("../../evil.csv", HEADER + GOOD)
    write(folder, "good.json", json.dumps([{"source": "idp", "external_id": "j1", "name": "J", "tier": {"level": 1}}]))
    write(folder, "json_deep_5k.json", "[" * 5000 + "]" * 5000)
    write(folder, "json_deep_100k.json", "[" * 100_000 + "]" * 100_000)
    write(folder, "json_nan.json", '[{"source":"idp","external_id":"n1","name":"N","x":NaN}]')
    write(folder, "json_not_array.json", '{"identities": []}')
    print(f"wrote {len(list(folder.iterdir()))} files to {folder}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    main(sys.argv[1])
