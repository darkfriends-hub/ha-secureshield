"""Join catalog and signature into the published file, and check it with the app's own code before it goes out.

    python tools/envelope.py catalog.json bundle.json secureshield-catalog.json
"""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "secureshield"))

from scanner import catalog  # noqa: E402


def main(payload, bundle, out):
    with open(payload, encoding="utf-8") as fh:
        text = fh.read()
    with open(bundle, encoding="utf-8") as fh:
        raw = json.dumps({"payload": text, "bundle": json.load(fh)}).encode()
    data = catalog.open_envelope(raw)
    with open(out, "wb") as fh:
        fh.write(raw)
    print("signature ok, %d entries, %d bytes" % (len(data["entries"]), len(raw)))


if __name__ == "__main__":
    main(*sys.argv[1:])
