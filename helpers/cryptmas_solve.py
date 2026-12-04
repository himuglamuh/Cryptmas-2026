#!/usr/bin/env python3
"""
Cryptmas II solver helper.

Two stages:

1) Recover one numbered package after solving a daily cipher:

    python cryptmas_solve.py recover \
        --bins-dir cryptmas-build/public/bins \
        --answer "BIN SEVEN UNLOCKS WITH KEY COMET FROST" \
        --parts-dir parts

   This writes parts/07.part.

2) After all 12 .part files exist, reconstruct the AES key, rebuild the
   encrypted private-key blob, authenticate/decrypt it, and write the original
   private-key file:

    python cryptmas_solve.py finalize \
        --parts-dir parts \
        --output cryptmas-private-key.pgp
"""

from __future__ import annotations

import argparse
import re
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


NUM_PARTS = 12
SHARE_LEN = 32
NONCE_LEN = 12
AAD = b"CRYPTMAS-II-2026-PRIVATE-KEY"

WORD_TO_NUMBER = {
    "ONE": 1, "TWO": 2, "THREE": 3, "FOUR": 4, "FIVE": 5, "SIX": 6,
    "SEVEN": 7, "EIGHT": 8, "NINE": 9, "TEN": 10, "ELEVEN": 11, "TWELVE": 12,
}

ANSWER_RE = re.compile(
    r"^\s*BIN\s+"
    r"(ONE|TWO|THREE|FOUR|FIVE|SIX|SEVEN|EIGHT|NINE|TEN|ELEVEN|TWELVE)"
    r"\s+UNLOCKS\s+WITH\s+KEY\s+"
    r"([A-Z]+(?:\s+[A-Z]+)*)\s*$",
    re.IGNORECASE,
)


def xor_bytes(a: bytes, b: bytes) -> bytes:
    if len(a) != len(b):
        raise ValueError("xor_bytes requires equal-length inputs")
    return bytes(x ^ y for x, y in zip(a, b))


def xor_repeating(data: bytes, key: bytes) -> bytes:
    if not key:
        raise ValueError("XOR key cannot be empty")
    return bytes(value ^ key[i % len(key)] for i, value in enumerate(data))


def parse_answer(answer: str) -> tuple[int, str]:
    # Normalize whitespace so copied line breaks do not matter.
    answer = " ".join(answer.upper().split())
    match = ANSWER_RE.match(answer)
    if not match:
        raise ValueError(
            "Answer must look like: "
            "BIN SEVEN UNLOCKS WITH KEY COMET FROST"
        )

    package = WORD_TO_NUMBER[match.group(1).upper()]
    phrase = match.group(2).upper()
    key = phrase.replace(" ", "")

    if not key.isascii() or not key.isalpha():
        raise ValueError("normalized XOR key must contain ASCII letters only")

    return package, key


def recover(args: argparse.Namespace) -> None:
    answer = args.answer
    if args.answer_file:
        answer = args.answer_file.read_text(encoding="utf-8")

    if not answer:
        raise SystemExit("Provide --answer or --answer-file")

    try:
        package, normalized_key = parse_answer(answer)
    except ValueError as exc:
        raise SystemExit(str(exc))

    bin_path = args.bins_dir / f"{package:02}.bin"
    if not bin_path.is_file():
        raise SystemExit(f"Missing public bin: {bin_path}")

    masked = bin_path.read_bytes()
    recovered = xor_repeating(masked, normalized_key.encode("ascii"))

    args.parts_dir.mkdir(parents=True, exist_ok=True)
    part_path = args.parts_dir / f"{package:02}.part"

    if part_path.exists() and not args.force:
        raise SystemExit(f"{part_path} already exists (use --force to replace it)")

    part_path.write_bytes(recovered)

    print(f"Recovered BIN {package:02} -> {part_path}")
    print(f"Bytes recovered: {len(recovered)}")
    print("The recovered part is expected to look like opaque binary data.")


def finalize(args: argparse.Namespace) -> None:
    parts = []
    missing = []

    for number in range(1, NUM_PARTS + 1):
        path = args.parts_dir / f"{number:02}.part"
        if not path.is_file():
            missing.append(path.name)
            continue
        data = path.read_bytes()
        if len(data) <= SHARE_LEN:
            raise SystemExit(f"{path} is too short to be a valid part")
        parts.append(data)

    if missing:
        raise SystemExit("Missing part files: " + ", ".join(missing))

    # Recover AES-256 master key by XORing the first 32 bytes of every part.
    master_key = bytes(SHARE_LEN)
    for part in parts:
        master_key = xor_bytes(master_key, part[:SHARE_LEN])

    # Rebuild protected private-key blob in numbered package order.
    encrypted_blob = b"".join(part[SHARE_LEN:] for part in parts)

    if len(encrypted_blob) <= NONCE_LEN:
        raise SystemExit("Reconstructed encrypted blob is too short")

    nonce = encrypted_blob[:NONCE_LEN]
    ciphertext = encrypted_blob[NONCE_LEN:]

    try:
        private_key = AESGCM(master_key).decrypt(nonce, ciphertext, AAD)
    except InvalidTag:
        raise SystemExit(
            "Final authentication failed. At least one recovered part is wrong, "
            "corrupted, or from the wrong puzzle answer."
        )

    if args.output.exists() and not args.force:
        raise SystemExit(f"{args.output} already exists (use --force to replace it)")

    args.output.write_bytes(private_key)
    print(f"Success: reconstructed private key -> {args.output}")
    print(f"Bytes written: {len(private_key)}")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="Cryptmas II package recovery helper")
    sub = ap.add_subparsers(dest="command", required=True)

    r = sub.add_parser("recover", help="Recover one numbered .part from a daily plaintext")
    r.add_argument("--bins-dir", type=Path, required=True)
    group = r.add_mutually_exclusive_group(required=True)
    group.add_argument("--answer", help="Decoded daily plaintext")
    group.add_argument("--answer-file", type=Path, help="File containing decoded daily plaintext")
    r.add_argument("--parts-dir", type=Path, default=Path("parts"))
    r.add_argument("--force", action="store_true")
    r.set_defaults(func=recover)

    f = sub.add_parser("finalize", help="Use all 12 parts to reconstruct the private key")
    f.add_argument("--parts-dir", type=Path, default=Path("parts"))
    f.add_argument("--output", type=Path, default=Path("cryptmas-private-key.pgp"))
    f.add_argument("--force", action="store_true")
    f.set_defaults(func=finalize)

    return ap


def main() -> None:
    args = build_parser().parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
