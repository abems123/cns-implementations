"""Run all examples with python start.py or choose one with python start.py rsa n=187 d=23 c=11."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import re

from cns_second import DSA, KDC, RSA, DiffieHellman, ElGamal, ModPower, PSSExample, RSAKeypair


def sheets():
    source = Path(__file__).parent / "cns_second" / "sheets.json"
    return {row["id"]: row for row in json.loads(source.read_text(encoding="utf-8"))}


def calculate(topic, **params):
    if topic == "rsa":
        return RSA(n=params["n"], d=params["d"]).solve(params["c"])
    if topic == "rsa-encrypt":
        return RSA(n=params["n"], e=params["e"]).encrypt(params["m"])
    if topic == "elgamal":
        return ElGamal(q=params["q"], x=params["x"]).solve((params["c1"], params["c2"]))
    if topic == "elgamal-encrypt":
        return ElGamal(q=params["q"], x=params["x"], alpha=params["alpha"]).encrypt(params["m"], k=params["k"])
    model = {"keypair": RSAKeypair, "power": ModPower, "dsa": DSA,
             "pss": PSSExample, "dh": DiffieHellman, "kdc": KDC}[topic]
    return model(**params).solve()


def parse(row, args):
    defaults = {k: v for k, v, _ in row["inputs"]}
    if not args:
        return defaults
    if row["id"] == "pss":
        if len(args) != 1:
            raise ValueError('Put the message in double quotes, e.g. "Meet at 10:00."')
        return {"message": args[0].removeprefix("message=")}
    values = {}
    chunks = [s for s in re.split(r"[,;\s]+", re.sub(r"\s*=\s*", "=", " ".join(args))) if s]
    if not any("=" in token for token in chunks):
        if len(chunks) != len(defaults):
            raise ValueError("Give all values in this order: " + ", ".join(defaults))
        chunks = [f"{k}={v}" for k, v in zip(defaults, chunks)]
    for assignment in chunks:
        name, sep, value = assignment.lower().partition("=")
        if not sep or name not in defaults:
            raise ValueError("Expected named fields: " + ", ".join(defaults))
        if name in values:
            raise ValueError(f"{name} appears twice.")
        if not re.fullmatch(r"[0-9]{1,6}", value):
            raise ValueError(f"{name} needs a nonnegative decimal integer of at most six digits.")
        values[name] = int(value)
    missing = [k for k in defaults if k not in values]
    if missing:
        raise ValueError("Still needed: " + ", ".join(missing))
    return values


def main(args):
    examples = sheets()
    if args and args[0] in ("-h", "--help"):
        print("Use python start.py followed by one of these examples.")
        for topic, row in examples.items():
            settings = " ".join(f"{k}={v}" if type(v) is int else f'"{v}"' for k, v, _ in row["inputs"])
            print(f"  {topic} {settings}")
        return 0
    if args and args[0] not in examples:
        print("Unknown topic. Run python start.py --help for the list.", file=sys.stderr)
        return 2
    for topic in ([args[0]] if args else examples):
        row = examples[topic]
        try:
            value = calculate(topic, **parse(row, args[1:]))
        except (ValueError, ImportError) as exc:
            if not args and isinstance(exc, ImportError):
                print("RSA-PSS skipped.", exc)
                continue
            print(exc, file=sys.stderr)
            return 2
        if type(value) is bool:
            value = "Valid" if value else "Invalid"
        print(f"{row['name']}  ->  {value}")
    if not args:
        print("\nUse python start.py --help for input formats, or open Practice.html.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
