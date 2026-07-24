from __future__ import annotations

import argparse
from pathlib import Path

import pycdlib


def build_answer_iso(answer_file: Path, output_file: Path) -> None:
    if not answer_file.is_file():
        raise FileNotFoundError(answer_file)
    output_file.parent.mkdir(parents=True, exist_ok=True)
    if output_file.exists():
        output_file.unlink()
    iso = pycdlib.PyCdlib()
    try:
        iso.new(interchange_level=3, joliet=3, vol_ident="WSUSLABANSWER")
        iso.add_file(
            str(answer_file),
            iso_path="/AUTOUNAT.XML;1",
            joliet_path="/Autounattend.xml",
        )
        bootstrap_file = answer_file.with_name("bootstrap.ps1")
        if bootstrap_file.is_file():
            iso.add_file(
                str(bootstrap_file),
                iso_path="/BOOTSTRP.PS1;1",
                joliet_path="/bootstrap.ps1",
            )
        iso.write(str(output_file))
    finally:
        iso.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Build a minimal Windows answer-file ISO")
    parser.add_argument("answer_file", type=Path)
    parser.add_argument("output_file", type=Path)
    args = parser.parse_args()
    build_answer_iso(args.answer_file.resolve(), args.output_file.resolve())
    print(args.output_file.resolve())


if __name__ == "__main__":
    main()
