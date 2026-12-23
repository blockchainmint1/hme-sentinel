#!/usr/bin/env python3
"""Build the cutoff bundle deterministically and print its hashes. No network, no AWS."""
import base64, hashlib, os, sys, zipfile

here = os.path.dirname(os.path.abspath(__file__))
src = os.path.join(here, "..", "src")
out = sys.argv[1] if len(sys.argv) > 1 else os.path.join(here, "..", "dist", "cutoff.zip")
os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
    for name in ("aws.mjs", "core.mjs", "index.mjs"):
        info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
        info.external_attr = 0o644 << 16
        info.compress_type = zipfile.ZIP_DEFLATED
        with open(os.path.join(src, name), "rb") as f:
            z.writestr(info, f.read())
digest = hashlib.sha256(open(out, "rb").read()).digest()
print(out)
print("sha256", digest.hex())
print("lambda-code-sha256", base64.b64encode(digest).decode())
