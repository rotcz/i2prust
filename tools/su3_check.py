"""Inspect SU3 signature EM (s^e mod n) structure of test_reseed.su3."""
import base64
import hashlib
import re
import sys
import zipfile
from io import BytesIO

SU3 = "test_reseed.su3" if len(sys.argv) < 2 else sys.argv[1]
CRT = "crates/i2p-router/certs/reseed/hankhill19580_at_gmail.com.crt"

data = open(SU3, "rb").read()
assert data[:6] == b"I2Psu3", data[:6]

sigtype = int.from_bytes(data[8:10], "big")
siglen = int.from_bytes(data[10:12], "big")
vl = data[13]
sl = data[15]
clen = int.from_bytes(data[16:24], "big")
content_end = 40 + vl + sl + clen
sig = data[content_end:content_end + siglen]
print(f"sigtype={sigtype} siglen={siglen} versionlen={vl} signerlen={sl} contentlen={clen}")
print(f"total={len(data)} content_end={content_end} sig_end={content_end+siglen}")
print(f"signer_id={data[40+vl:40+vl+sl]!r}")

# The script begins by extracting the RSA modulus from the PEM certificate.
pem = open(CRT, "rb").read()
b64 = b"".join(re.findall(rb"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", pem, re.S))
der = base64.b64decode(b64)
# It searches for the INTEGER of length 0x0201, which is 513 bytes including the leading zero and therefore a 4096-bit modulus n.
idx = der.find(b"\x02\x82\x02\x01\x00")
assert idx > 0, "modulus not found"
n = int.from_bytes(der[idx + 5: idx + 5 + 512], "big")
e = 65537
print(f"n bits={n.bit_length()}")

# The signature is then raised to the public exponent modulo n to recover EM.
s = pow(int.from_bytes(sig, "big"), e, n)
em = s.to_bytes(512, "big")
tbs = data[:content_end]
digest = hashlib.sha512(tbs).digest()

print(f"em[0:8]   = {em[:8].hex()}")
print(f"em[440:448]= {em[440:448].hex()}")
print(f"em[-64:]  = {em[-64:].hex()}")
print(f"sha512    = {digest.hex()}")
print(f"right-aligned digest match: {em[-64:] == digest}")

# The padding scan locates the first nonzero byte and verifies the bytes that follow it.
first_nz = next((i for i, b in enumerate(em) if b != 0), None)
print(f"leading zeros={first_nz}, then byte={em[first_nz]:02x}" if first_nz is not None else "all zero")
# When the message begins with 0x00 0x01, the script checks for the repeated 0xff run that PKCS#1 padding demands.
if em[:2] == b"\x00\x01":
    i = 2
    while i < len(em) and em[i] == 0xFF:
        i += 1
    print(f"PKCS1: 0x00 0x01, FF run len={i-2}, next byte={em[i]:02x}")
# Finally the script prints the bytes that lie immediately before the digest, looking for structure there.
print(f"bytes[384:448] first 16 = {em[384:400].hex()}")
