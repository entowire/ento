#!/usr/bin/env python3
"""OpenPGP certificates and signatures, for the apt and dnf repositories, made with an Ed25519 key in an SSH agent.

Every supported apt and dnf takes Ed25519, which is not so for P-521 (Ubuntu 24.04 refuses it). The agents
are in ENTO_RELEASE_AGENTS (colon-separated sockets).

  openpgp.py cert SSH_PUBLIC_KEY USER_ID CREATED   the key as a certificate that it signs itself (CREATED: Unix time)
  openpgp.py clearsign CERTS FILE                  FILE with a signature around it, as apt's InRelease
  openpgp.py detach CERTS FILE                     a separate signature, as dnf's repomd.xml.asc

CERTS is a file with one or more certificates; the first whose key an agent holds signs.
"""
import base64, hashlib, os, socket, struct, sys, time

OID = bytes.fromhex("092b06010401da470f01")  # its length, then Ed25519
EDDSA, SHA512 = 22, 10
SSH_TYPE = b"ssh-ed25519"


def string(b):
    return struct.pack(">I", len(b)) + b


def take(b):
    n = struct.unpack(">I", b[:4])[0]
    return b[4 : 4 + n], b[4 + n :]


def mpi(b):
    b = b.lstrip(b"\0")
    return struct.pack(">H", int.from_bytes(b, "big").bit_length()) + b


def ask(sock, message):
    sock.sendall(string(message))
    data = b""
    while len(data) < 4 or len(data) < 4 + struct.unpack(">I", data[:4])[0]:
        part = sock.recv(65536)
        if not part:
            raise SystemExit("the SSH agent closed the connection")
        data += part
    return data[4:]


def agent_with(blob):
    for path in os.environ.get("ENTO_RELEASE_AGENTS", "").split(":"):
        if not path:
            continue
        s = socket.socket(socket.AF_UNIX)
        s.settimeout(120)
        s.connect(path)
        reply = ask(s, b"\x0b")
        if reply[0] == 12 and string(blob) in reply:
            return s
        s.close()
    return None


def agent_sign(sock, blob, data):
    reply = ask(sock, b"\x0d" + string(blob) + string(data) + struct.pack(">I", 0))
    if reply[0] != 14:
        raise SystemExit("the SSH agent did not sign")
    kind, rest = take(take(reply[1:])[0])
    if kind != SSH_TYPE:
        raise SystemExit("not an Ed25519 signature")
    sig = take(rest)[0]
    return mpi(sig[:32]) + mpi(sig[32:])


def packet(tag, body):
    return bytes([0xC0 | tag, 0xFF]) + struct.pack(">I", len(body)) + body


def subpacket(kind, body):
    return bytes([len(body) + 1, kind]) + body


def key_body(point, created):
    return b"\x04" + struct.pack(">I", created) + bytes([EDDSA]) + OID + mpi(b"\x40" + point)


def fingerprint(body):
    return hashlib.sha1(b"\x99" + struct.pack(">H", len(body)) + body).digest()


def ssh_blob(point):
    return string(SSH_TYPE) + string(point)


def signature(sock, body, point, kind, data, when, extra=b""):
    fpr = fingerprint(body)
    hashed = subpacket(33, b"\x04" + fpr) + subpacket(2, struct.pack(">I", when)) + extra
    head = bytes([4, kind, EDDSA, SHA512]) + struct.pack(">H", len(hashed)) + hashed
    whole = data + head + b"\x04\xff" + struct.pack(">I", len(head))
    unhashed = subpacket(16, fpr[-8:])
    digest = hashlib.sha512(whole).digest()  # is itself what Ed25519 signs here
    value = agent_sign(sock, ssh_blob(point), digest)
    return packet(2, head + struct.pack(">H", len(unhashed)) + unhashed + digest[:2] + value)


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
    for body, point in certificates(path):
        sock = agent_with(ssh_blob(point))
        if sock:
            print(f"Signing the repositories with the key {fingerprint(body).hex().upper()}", file=sys.stderr)
            return sock, body, point
    raise SystemExit(f"no SSH agent in ENTO_RELEASE_AGENTS holds a key of {path}")


def main(args):
    if args[:1] == ["cert"] and len(args) == 4:
        kind, blob = open(args[1]).read().split()[:2]
        blob = base64.b64decode(blob)
        if kind.encode() != SSH_TYPE:
            raise SystemExit("not an Ed25519 key")
        point = take(take(blob)[1])[0]
        uid, created = args[2].encode(), int(args[3])
        body = key_body(point, created)
        sock = agent_with(blob) or sys.exit("no SSH agent in ENTO_RELEASE_AGENTS holds this key")
        data = b"\x99" + struct.pack(">H", len(body)) + body + b"\xb4" + struct.pack(">I", len(uid)) + uid
        flags = subpacket(27, b"\x03") + subpacket(21, bytes([SHA512])) + subpacket(25, b"\x01")
        sig = signature(sock, body, point, 0x13, data, created, flags)
        sys.stdout.write(armor("PUBLIC KEY BLOCK", packet(6, body) + packet(13, uid) + sig))
    elif args[:1] == ["detach"] and len(args) == 3:
        sock, body, point = signer(args[1])
        sig = signature(sock, body, point, 0x00, open(args[2], "rb").read(), int(time.time()))
        sys.stdout.write(armor("SIGNATURE", sig))
    elif args[:1] == ["clearsign"] and len(args) == 3:
        sock, body, point = signer(args[1])
        lines = [line.rstrip(" \t\r") for line in open(args[2]).read().rstrip("\n").split("\n")]
        sig = signature(sock, body, point, 0x01, "\r\n".join(lines).encode(), int(time.time()))
        text = "".join(("- " if line.startswith("-") else "") + line + "\n" for line in lines)
        sys.stdout.write("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\n" + text + armor("SIGNATURE", sig))
    else:
        raise SystemExit(__doc__)


main(sys.argv[1:])
