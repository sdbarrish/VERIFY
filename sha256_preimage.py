#!/usr/bin/env python3
"""
sha256_preimage.py — find an INPUT that hashes to a target SHA256 digest.

This does NOT reverse/decrypt SHA256 (that is impossible). It only guesses
candidate inputs and hashes each one, succeeding only when the original
input was weak (common word, short string). This is the same principle
behind legitimate password-auditing tools.

Usage:
    # Dictionary attack against a wordlist
    python3 sha256_preimage.py --hash <hex> --wordlist words.txt

    # Brute force all strings up to length N over a charset
    python3 sha256_preimage.py --hash <hex> --brute --max-len 4
"""
import argparse
import hashlib
import itertools
import string
import sys
import time


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def dictionary_attack(target: str, path: str) -> str | None:
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            candidate = line.rstrip("\n")
            if sha256_hex(candidate.encode()) == target:
                return candidate
    return None


def brute_force(target: str, charset: str, max_len: int) -> str | None:
    for length in range(1, max_len + 1):
        for combo in itertools.product(charset, repeat=length):
            candidate = "".join(combo)
            if sha256_hex(candidate.encode()) == target:
                return candidate
    return None


def main() -> int:
    p = argparse.ArgumentParser(description="SHA256 preimage searcher (guess-and-hash).")
    p.add_argument("--hash", required=True, help="target digest as 64 hex chars")
    p.add_argument("--wordlist", help="path to a newline-separated wordlist")
    p.add_argument("--brute", action="store_true", help="brute force instead")
    p.add_argument("--max-len", type=int, default=4, help="max length for brute force")
    p.add_argument("--charset", default=string.ascii_lowercase + string.digits,
                   help="charset for brute force")
    args = p.parse_args()

    target = args.hash.strip().lower()
    if len(target) != 64 or any(c not in "0123456789abcdef" for c in target):
        print("error: --hash must be 64 hexadecimal characters", file=sys.stderr)
        return 2

    start = time.time()
    found = None
    if args.wordlist:
        found = dictionary_attack(target, args.wordlist)
    elif args.brute:
        found = brute_force(target, args.charset, args.max_len)
    else:
        print("error: supply --wordlist PATH or --brute", file=sys.stderr)
        return 2

    elapsed = time.time() - start
    if found is not None:
        print(f"FOUND: {found!r}  (in {elapsed:.2f}s)")
        return 0
    print(f"not found  (searched for {elapsed:.2f}s)")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
