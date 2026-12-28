#!/usr/bin/env python3
"""OpenPGP certificates and signatures for the apt and dnf repositories, made with an Ed25519 key.

Every supported apt and dnf takes Ed25519, which is not so for P-521 (Ubuntu 24.04 refuses it). The key, 32
random bytes in base64, is in ENTO_REPO_KEY.

  openpgp.py cert USER_ID CREATED   its certificate, which it signs itself (CREATED: Unix time)
  openpgp.py clearsign CERTS FILE   FILE with a signature around it, as apt's InRelease
  openpgp.py detach CERTS FILE      a separate signature, as dnf's repomd.xml.asc

CERTS is a file with one or more certificates; one of them must be the key's.
"""
import base64, hashlib, os, struct, sys, time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

OID = bytes.fromhex("092b06010401da470f01")  # its length, then Ed25519
EDDSA, SHA512 = 22, 10


def mpi(b):
    b = b.lstrip(b"\0")
    return struct.pack(">H", int.from_bytes(b, "big").bit_length()) + b


def own_key():
    try:
        key = Ed25519PrivateKey.from_private_bytes(base64.b64decode(os.environ["ENTO_REPO_KEY"], validate=True))
    except (KeyError, ValueError):
        raise SystemExit("ENTO_REPO_KEY does not hold a key: 32 bytes in base64") from None
    return key, key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def packet(tag, body):
    return bytes([0xC0 | tag, 0xFF]) + struct.pack(">I", len(body)) + body


def subpacket(kind, body):
    return bytes([len(body) + 1, kind]) + body


def key_body(point, created):
    return b"\x04" + struct.pack(">I", created) + bytes([EDDSA]) + OID + mpi(b"\x40" + point)


def fingerprint(body):
    return hashlib.sha1(b"\x99" + struct.pack(">H", len(body)) + body).digest()


def signature(key, body, kind, data, when, extra=b""):
    fpr = fingerprint(body)
    hashed = subpacket(33, b"\x04" + fpr) + subpacket(2, struct.pack(">I", when)) + extra
    head = bytes([4, kind, EDDSA, SHA512]) + struct.pack(">H", len(hashed)) + hashed
    whole = data + head + b"\x04\xff" + struct.pack(">I", len(head))
    unhashed = subpacket(16, fpr[-8:])
    digest = hashlib.sha512(whole).digest()  # is itself what Ed25519 signs here
    sig = key.sign(digest)
    return packet(2, head + struct.pack(">H", len(unhashed)) + unhashed + digest[:2] + mpi(sig[:32]) + mpi(sig[32:]))


def armor(kind, data):
    crc = 0xB704CE
    for b in data:
        crc ^= b << 16
        for _ in range(8):
            crc <<= 1
            if crc & 0x1000000:
                crc ^= 0x1864CFB
    text = base64.b64encode(data).decode()
    lines = [text[i : i + 64] for i in range(0, len(text), 64)]
    check = "=" + base64.b64encode((crc & 0xFFFFFF).to_bytes(3, "big")).decode()
    return "\n".join([f"-----BEGIN PGP {kind}-----", "", *lines, check, f"-----END PGP {kind}-----", ""])


def certificates(path):
    """The key packets in an armored file made by `cert`: (body, point)."""
    text, inside, body = open(path).read(), False, ""
    for line in text.splitlines():
        if line.startswith("-----"):
            inside = line.startswith("-----BEGIN")
        elif inside and line and not line.startswith("="):
            body += line
        if line.startswith("-----END"):
            data, body = base64.b64decode(body), ""
            while data:
                n = struct.unpack(">I", data[2:6])[0]
                if data[0] == 0xC0 | 6:
                    yield data[6 : 6 + n], data[6 + 6 + len(OID) + 3 : 6 + n]
                data = data[6 + n :]


def signer(path):
    key, point = own_key()
    for body, known in certificates(path):
        if known == point:
            return key, body
    raise SystemExit(f"the key in ENTO_REPO_KEY is not one of {path}")


def main(args):
    if args[:1] == ["cert"] and len(args) == 3:
        key, point = own_key()
        uid, created = args[1].encode(), int(args[2])
        body = key_body(point, created)
        data = b"\x99" + struct.pack(">H", len(body)) + body + b"\xb4" + struct.pack(">I", len(uid)) + uid
        flags = subpacket(27, b"\x03") + subpacket(21, bytes([SHA512])) + subpacket(25, b"\x01")
        sig = signature(key, body, 0x13, data, created, flags)
        sys.stdout.write(armor("PUBLIC KEY BLOCK", packet(6, body) + packet(13, uid) + sig))
    elif args[:1] == ["detach"] and len(args) == 3:
        key, body = signer(args[1])
        sig = signature(key, body, 0x00, open(args[2], "rb").read(), int(time.time()))
        sys.stdout.write(armor("SIGNATURE", sig))
    elif args[:1] == ["clearsign"] and len(args) == 3:
        key, body = signer(args[1])
        lines = [line.rstrip(" \t\r") for line in open(args[2]).read().rstrip("\n").split("\n")]
        sig = signature(key, body, 0x01, "\r\n".join(lines).encode(), int(time.time()))
        text = "".join(("- " if line.startswith("-") else "") + line + "\n" for line in lines)
        sys.stdout.write("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\n" + text + armor("SIGNATURE", sig))
    else:
        raise SystemExit(__doc__)


main(sys.argv[1:])
