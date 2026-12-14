import argparse
import json
from collections import Counter

from .circuits import bell, grover, qrng, shor15

NOTES = {
    "quantum-shor": "Shor's algorithm breaks these at scale",
    "quantum-grover": "Grover weakens these; use longer keys",
    "classical-broken": "broken today, no quantum computer needed",
}


def main():
    parser = argparse.ArgumentParser(prog="qlab")
    parser.add_argument("--report", help="output of qshield scan --json")
    args = parser.parse_args()
    counts = grover()
    print("Bell   :", bell())
    print("QRNG   :", qrng(), "(simulated)")
    print("Grover :", max(counts, key=counts.get), "found among 8 states")
    print("Shor   : 15 =", " x ".join(map(str, shor15())))
    print("Note: toy sizes. This does not show that RSA-2048 is breakable today.")
    if args.report:
        with open(args.report, encoding="utf-8") as handle:
            threats = Counter(f["threat"] for f in json.load(handle)["findings"])
        for threat, total in threats.most_common():
            print(f"{total} findings: {NOTES.get(threat, threat)}")


if __name__ == "__main__":
    main()
