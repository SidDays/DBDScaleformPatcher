#!/usr/bin/env python3
"""
compile_abc.py - Compile AS3 script(s) into standalone DBDScaleformPatcher .abc patch file(s).

Extracts ONLY modified/added Tag 82 (DoABC) payloads using FFDec (-importScript),
avoiding full 1.7 MB Root.uexp .pak replacements.
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

UEXP_SWF_OFFSET = 317
TAG_DOABC = 82
TAG_END = 0
EXPECTED_ABC_MINOR = 16
EXPECTED_ABC_MAJOR = 46

MODE_MAP = {
    "upsert": 0,
    "replace": 1,
    "add": 2,
}

DEFAULT_FFDEC_CANDIDATES = [
    r"D:\Stuff\Software\Video\ffdec\ffdec-cli.exe",
]


def find_ffdec(explicit: str | None) -> Path:
    candidates: list[str] = []
    if explicit:
        candidates.append(explicit)
    env_val = os.environ.get("FFDEC_CLI")
    if env_val:
        candidates.append(env_val)
    which_val = shutil.which("ffdec-cli.exe") or shutil.which("ffdec-cli")
    if which_val:
        candidates.append(which_val)
    candidates.extend(DEFAULT_FFDEC_CANDIDATES)

    for c in candidates:
        p = Path(c)
        if p.exists():
            return p
    raise FileNotFoundError(
        "Could not locate ffdec-cli.exe. Pass --ffdec or set FFDEC_CLI environment variable."
    )


def load_base_gfx(base_gfx: Path | None, base_uexp: Path | None) -> bytes:
    if base_gfx:
        data = base_gfx.read_bytes()
    elif base_uexp:
        uexp = base_uexp.read_bytes()
        if len(uexp) < UEXP_SWF_OFFSET + 21:
            raise ValueError(f"Root.uexp too small: {len(uexp)} bytes")
        if uexp[UEXP_SWF_OFFSET:UEXP_SWF_OFFSET + 3] not in (b"GFX", b"FWS"):
            raise ValueError(
                f"Expected GFX/FWS magic at offset {UEXP_SWF_OFFSET}, got "
                f"{uexp[UEXP_SWF_OFFSET:UEXP_SWF_OFFSET + 3]!r}"
            )
        swf_len = struct.unpack_from("<I", uexp, UEXP_SWF_OFFSET + 4)[0]
        if UEXP_SWF_OFFSET + swf_len > len(uexp):
            raise ValueError("Declared SWF length extends past end of .uexp")
        data = uexp[UEXP_SWF_OFFSET:UEXP_SWF_OFFSET + swf_len]
    else:
        raise ValueError("Provide either --base-gfx or --base-uexp")

    if len(data) < 21 or data[:3] not in (b"GFX", b"FWS"):
        raise ValueError(f"Unsupported or invalid SWF/GFX header: {data[:4]!r}")
    declared_len = struct.unpack_from("<I", data, 4)[0]
    if declared_len != len(data):
        raise ValueError(f"SWF header length mismatch: declared={declared_len}, actual={len(data)}")
    return data


def parse_doabc_tags(swf: bytes) -> dict[str, bytes]:
    """Return mapping of DoABC class name -> full Tag 82 payload bytes."""
    nbits = swf[8] >> 3
    rect_bytes = (5 + 4 * nbits + 7) // 8
    pos = 8 + rect_bytes + 4
    result: dict[str, bytes] = {}

    while pos < len(swf):
        rc = struct.unpack_from("<H", swf, pos)[0]
        pos += 2
        code = rc >> 6
        length = rc & 0x3F
        if length == 0x3F:
            length = struct.unpack_from("<I", swf, pos)[0]
            pos += 4
        payload = swf[pos:pos + length]
        pos += length
        if code == TAG_DOABC:
            if len(payload) < 13:
                raise ValueError("Encountered truncated Tag 82 payload")
            nul = payload.index(0, 4)
            name = payload[4:nul].decode("utf-8")
            result[name] = payload
        elif code == TAG_END:
            break
    return result


def validate_tag82_payload(payload: bytes) -> tuple[int, str, bytes]:
    if len(payload) < 13:
        raise ValueError("Tag 82 payload too small")
    flags = struct.unpack_from("<I", payload, 0)[0]
    nul = payload.index(0, 4)
    name = payload[4:nul].decode("utf-8")
    abc = payload[nul + 1:]
    if len(abc) < 8:
        raise ValueError(f"ABC bytecode for '{name}' is too small ({len(abc)} bytes)")
    minor, major = struct.unpack_from("<HH", abc, 0)
    if (minor, major) != (EXPECTED_ABC_MINOR, EXPECTED_ABC_MAJOR):
        raise ValueError(
            f"Unexpected ABC version {major}.{minor} for '{name}' "
            f"(expected {EXPECTED_ABC_MAJOR}.{EXPECTED_ABC_MINOR})"
        )
    return flags, name, abc


def detect_as3_rel_path(as_file: Path) -> Path:
    src = as_file.read_text(encoding="utf-8", errors="replace")
    # Strip block and line comments for reliable header matching
    cleaned = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
    cleaned = re.sub(r"//.*?$", "", cleaned, flags=re.M)

    pkg_match = re.search(r"\bpackage\s*([A-Za-z0-9_.]*)\s*\{", cleaned)
    pkg = pkg_match.group(1).strip() if pkg_match else ""

    decl_match = re.search(
        r"\b(?:public\s+|final\s+|dynamic\s+|internal\s+)*(?:class|interface|function|namespace)\s+([A-Za-z_][A-Za-z0-9_]*)",
        cleaned,
    )
    if decl_match:
        symbol = decl_match.group(1)
    else:
        symbol = as_file.stem

    parts = [p for p in pkg.split(".") if p]
    return Path(*parts, f"{symbol}.as") if parts else Path(f"{symbol}.as")


def encode_sfp1(swf_filter: str, mode: int, flags: int, doabc_name: str, abc_bytes: bytes) -> bytes:
    swf_b = swf_filter.encode("utf-8")
    name_b = doabc_name.encode("utf-8")
    header = struct.pack(
        "<4sHHIHHI",
        b"SFP1",
        1,
        mode,
        flags,
        len(swf_b),
        len(name_b),
        len(abc_bytes),
    )
    return header + swf_b + name_b + abc_bytes


def safe_filename(doabc_name: str) -> str:
    return doabc_name.replace("/", "_").replace("\\", "_") + ".abc"


def normalize_class_name(name: str) -> str:
    return name.replace(".", "/").replace("\\", "/")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Compile AS3 source(s) into standalone DBDScaleformPatcher .abc patch file(s)."
    )
    base_group = parser.add_mutually_exclusive_group(required=True)
    base_group.add_argument("--base-gfx", type=Path, help="Base uncompressed .gfx/.swf file.")
    base_group.add_argument("--base-uexp", type=Path, help="Base UE4 SwfMovie .uexp file (GFX at +317).")

    src_group = parser.add_mutually_exclusive_group(required=True)
    src_group.add_argument("--as", dest="as_files", action="append", type=Path, help="AS3 .as file (repeatable).")
    src_group.add_argument("--scripts-dir", type=Path, help="Root scripts directory for FFDec -importScript.")

    parser.add_argument("--class", dest="force_classes", action="append", default=[],
                        help="Force-export DoABC class name (dots or slashes) even if identical to base.")
    parser.add_argument("--out", type=Path, help="Exact output .abc file path (single extracted tag only).")
    parser.add_argument("--out-dir", type=Path, help="Output directory for extracted .abc file(s).")
    parser.add_argument("--format", choices=("tag82", "sfp1"), default="tag82",
                        help="Output format: raw SWF Tag 82 payload (default) or SFP1 container.")
    parser.add_argument("--swf", default="", help="Target SWF filter for SFP1 header (e.g. Root).")
    parser.add_argument("--mode", choices=("upsert", "replace", "add"), default="upsert",
                        help="Patch mode for SFP1 header (default: upsert).")
    parser.add_argument("--ffdec", help="Path to ffdec-cli.exe.")
    args = parser.parse_args()

    if args.out and args.out_dir:
        parser.error("Specify only one of --out or --out-dir")
    if not args.out and not args.out_dir:
        args.out_dir = Path(".")

    ffdec = find_ffdec(args.ffdec)
    base_swf = load_base_gfx(args.base_gfx, args.base_uexp)
    before_tags = parse_doabc_tags(base_swf)
    print(f"Loaded base SWF: {len(base_swf)} bytes, {len(before_tags)} DoABC tag(s)")

    with tempfile.TemporaryDirectory(prefix="sfp_compile_") as tmp_str:
        tmp = Path(tmp_str)
        in_gfx = tmp / "in.gfx"
        out_gfx = tmp / "out.gfx"
        in_gfx.write_bytes(base_swf)

        if args.scripts_dir:
            if not args.scripts_dir.is_dir():
                raise FileNotFoundError(f"Scripts directory not found: {args.scripts_dir}")
            scripts_root = args.scripts_dir
        else:
            scripts_root = tmp / "scripts"
            for as_path in args.as_files:
                if not as_path.exists():
                    raise FileNotFoundError(f"AS3 source file not found: {as_path}")
                rel = detect_as3_rel_path(as_path)
                dst = scripts_root / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(as_path, dst)
                print(f"Staged AS3: {as_path} -> {rel}")

        cmd = [str(ffdec), "-importScript", str(in_gfx), str(out_gfx), str(scripts_root)]
        print(">", " ".join(cmd))
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.stdout:
            print(res.stdout.strip())
        if res.stderr:
            print(res.stderr.strip(), file=sys.stderr)
        if res.returncode != 0 or not out_gfx.exists():
            raise RuntimeError(f"FFDec failed with exit code {res.returncode}")

        after_swf = out_gfx.read_bytes()
        after_tags = parse_doabc_tags(after_swf)
        print(f"Compiled SWF: {len(after_swf)} bytes, {len(after_tags)} DoABC tag(s)")

    forced = {normalize_class_name(c) for c in args.force_classes}
    selected: list[tuple[str, str, bytes]] = []  # (status, name, payload)
    for name, payload in after_tags.items():
        if name not in before_tags:
            selected.append(("added", name, payload))
        elif before_tags[name] != payload:
            selected.append(("modified", name, payload))
        elif name in forced:
            selected.append(("forced", name, payload))

    missing_forced = sorted(c for c in forced if c not in after_tags)
    if missing_forced:
        raise RuntimeError(f"Forced class(es) not found in compiled SWF: {', '.join(missing_forced)}")

    if not selected:
        print("No DoABC tags were modified or added (pass --class to force export).")
        return 0

    if args.out and len(selected) != 1:
        names = ", ".join(s[1] for s in selected)
        raise RuntimeError(f"--out requires exactly 1 extracted DoABC tag, found {len(selected)}: {names}")

    mode_int = MODE_MAP[args.mode]
    for status, name, payload in selected:
        flags, parsed_name, abc = validate_tag82_payload(payload)
        assert parsed_name == name
        if args.format == "sfp1":
            out_bytes = encode_sfp1(args.swf, mode_int, flags, parsed_name, abc)
        else:
            out_bytes = payload

        if args.out:
            out_path = args.out
            out_path.parent.mkdir(parents=True, exist_ok=True)
        else:
            args.out_dir.mkdir(parents=True, exist_ok=True)
            out_path = args.out_dir / safe_filename(parsed_name)

        out_path.write_bytes(out_bytes)
        print(
            f"[{status.upper()}] {parsed_name} -> {out_path} "
            f"({len(out_bytes)} bytes, abc={len(abc)} bytes, flags={flags}, format={args.format})"
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
