#!/usr/bin/env python3
"""SFX: secure file exchange (encrypt + sign, verify + decrypt)."""
import argparse, getpass, hashlib, json, os, re, struct, sys, tempfile
from pathlib import Path
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

MAGIC = b"SFX1"
CHUNK = 64 * 1024
CT = CHUNK + 16                      # chunk plus GCM tag
HEADER = 4 + 32 + 12 + 48 + 32 + 32  # magic, ephemeral key, nonce, wrapped key, recipient, signer
SIG = 64
SIGCTX = b"SFX1 signature"
RAW = (ser.Encoding.Raw, ser.PublicFormat.Raw)


class SFXError(Exception):
    pass


def raw_private(key):
    return key.private_bytes(ser.Encoding.Raw, ser.PrivateFormat.Raw, ser.NoEncryption())


def fingerprint(enc: bytes, sig: bytes) -> bytes:
    return hashlib.sha256(enc + sig).digest()


def pretty(fp: bytes) -> str:
    h = fp.hex()
    return " ".join(h[i:i + 4] for i in range(0, len(h), 4))


def check_name(name):
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", name):
        raise SFXError("name must be 1-32 letters, digits, '-' or '_'")
    return name


def password_key(password: bytes, salt: bytes) -> bytes:
    return Scrypt(salt=salt, length=32, n=2**17, r=8, p=1).derive(password)


def write_new(path: Path, data: bytes):
    """Create a private file; never overwrite."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


# ---------- keys ----------
def keygen(home: Path, name: str, password: bytes) -> bytes:
    check_name(name)
    if len(password) < 10:
        raise SFXError("password must be at least 10 characters")
    home.mkdir(parents=True, exist_ok=True, mode=0o700)
    priv, pubfile = home / f"{name}.key", home / f"{name}.pub"
    if priv.exists() or pubfile.exists():
        raise SFXError("a key with this name already exists")
    x, s = X25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    enc, sig = x.public_key().public_bytes(*RAW), s.public_key().public_bytes(*RAW)
    salt, nonce, fp = os.urandom(16), os.urandom(12), fingerprint(enc, sig)
    secret = AESGCM(password_key(password, salt)).encrypt(nonce, raw_private(x) + raw_private(s), MAGIC + fp)
    write_new(priv, json.dumps({"salt": salt.hex(), "nonce": nonce.hex(), "fp": fp.hex(),
                                "secret": secret.hex()}).encode())
    write_new(pubfile, json.dumps({"enc": enc.hex(), "sig": sig.hex()}).encode())
    return fp


def load_private(home: Path, name: str, password: bytes):
    try:
        d = json.loads((home / f"{check_name(name)}.key").read_text())
        fp = bytes.fromhex(d["fp"])
        key = password_key(password, bytes.fromhex(d["salt"]))
        raw = AESGCM(key).decrypt(bytes.fromhex(d["nonce"]), bytes.fromhex(d["secret"]), MAGIC + fp)
    except InvalidTag:
        raise SFXError("wrong password or damaged key file")
    except (OSError, ValueError, KeyError, TypeError):
        raise SFXError(f"cannot read private key '{name}'")
    return X25519PrivateKey.from_private_bytes(raw[:32]), Ed25519PrivateKey.from_private_bytes(raw[32:]), fp


def load_public(path: Path):
    try:
        d = json.loads(path.read_text())
        enc, sig = bytes.fromhex(d["enc"]), bytes.fromhex(d["sig"])
        X25519PublicKey.from_public_bytes(enc)
        Ed25519PublicKey.from_public_bytes(sig)
    except (OSError, ValueError, KeyError, TypeError):
        raise SFXError(f"cannot read public key: {path.name}")
    return enc, sig


def contact(home: Path, name: str):
    path = home / "trusted" / f"{check_name(name)}.pub"
    if not path.exists():
        raise SFXError(f"'{name}' is not a trusted contact (use the trust command)")
    return load_public(path)


def trust(home: Path, name: str, pubpath: Path, expected: str) -> bytes:
    enc, sig = load_public(pubpath)
    fp = fingerprint(enc, sig)
    if "".join(expected.split()).lower() != fp.hex():
        raise SFXError("fingerprint does not match; key NOT trusted")
    (home / "trusted").mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        write_new(home / "trusted" / f"{check_name(name)}.pub", pubpath.read_bytes())
    except FileExistsError:
        raise SFXError("that contact name is already used")
    return fp


# ---------- package ----------
def wrap_key(shared, eph, recipient_enc, signer_fp, recipient_fp):
    info = MAGIC + b" wrap" + signer_fp + recipient_fp
    return HKDF(hashes.SHA256(), 32, eph + recipient_enc, info).derive(shared)


def nonce_for(i: int, last: bool) -> bytes:
    return i.to_bytes(11, "big") + (b"\x01" if last else b"\x00")


def publish(tmp: str, dest: Path):
    """Move a finished temp file into place without overwriting."""
    if dest.exists():
        raise SFXError(f"output already exists: {dest.name}")
    try:
        os.link(tmp, dest)  # atomic, fails if dest exists
    except FileExistsError:
        raise SFXError(f"output already exists: {dest.name}")
    except OSError:         # filesystem without hard links
        os.replace(tmp, dest)


def encrypt(home, sender, password, recipient, source: Path, dest: Path):
    _, signer, signer_fp = load_private(home, sender, password)
    r_enc, r_sig = contact(home, recipient)
    r_fp = fingerprint(r_enc, r_sig)
    eph_key = X25519PrivateKey.generate()
    eph = eph_key.public_key().public_bytes(*RAW)
    kek = wrap_key(eph_key.exchange(X25519PublicKey.from_public_bytes(r_enc)), eph, r_enc, signer_fp, r_fp)
    file_key, wnonce = os.urandom(32), os.urandom(12)
    header = MAGIC + eph + wnonce + AESGCM(kek).encrypt(wnonce, file_key, signer_fp + r_fp) + r_fp + signer_fp
    name = source.name.encode()
    aead, digest = AESGCM(file_key), hashlib.sha256(header)
    fd, tmp = tempfile.mkstemp(dir=dest.parent, prefix=".sfx-")
    try:
        with os.fdopen(fd, "wb") as out, open(source, "rb") as src:
            out.write(header)
            buf = struct.pack(">H", len(name)) + name
            buf += src.read(CHUNK - len(buf))
            i = 0
            while True:
                nxt = src.read(CHUNK)
                ct = aead.encrypt(nonce_for(i, not nxt), buf, header)
                out.write(ct)
                digest.update(ct)
                if not nxt:
                    break
                buf, i = nxt, i + 1
            out.write(signer.sign(SIGCTX + digest.digest()))
        publish(tmp, dest)
    finally:
        Path(tmp).unlink(missing_ok=True)


def safe_filename(raw: bytes) -> str:
    try:
        name = raw.decode()
    except UnicodeDecodeError:
        raise SFXError("invalid filename in package")
    if name in ("", ".", "..") or any(c in '/\\:*?"<>|' or ord(c) < 32 for c in name):
        raise SFXError("unsafe filename in package")
    return name


def decrypt(home, me, password, sender, package: Path, outdir: Path) -> Path:
    x, _, my_fp = load_private(home, me, password)
    s_enc, s_sig = contact(home, sender)
    s_fp = fingerprint(s_enc, s_sig)
    tmp = None
    try:
        with open(package, "rb") as f:
            left = os.fstat(f.fileno()).st_size - HEADER - SIG
            header = f.read(HEADER)
            if left < 16 or header[:4] != MAGIC:
                raise SFXError("not a valid SFX package")
            eph, wnonce, wrapped = header[4:36], header[36:48], header[48:96]
            r_fp, signer_fp = header[96:128], header[128:]
            if r_fp != my_fp:
                raise SFXError("package is not addressed to this key")
            if signer_fp != s_fp:
                raise SFXError(f"package was not signed by '{sender}'")
            my_enc = x.public_key().public_bytes(*RAW)
            kek = wrap_key(x.exchange(X25519PublicKey.from_public_bytes(eph)), eph, my_enc, s_fp, my_fp)
            aead = AESGCM(AESGCM(kek).decrypt(wnonce, wrapped, s_fp + my_fp))
            digest = hashlib.sha256(header)
            outdir.mkdir(parents=True, exist_ok=True)
            fd, tmp = tempfile.mkstemp(dir=outdir, prefix=".sfx-")
            with os.fdopen(fd, "wb") as out:
                i, filename = 0, None
                while left > 0:
                    ct = f.read(min(CT, left))
                    left -= len(ct)
                    if not ct:
                        raise SFXError("package is truncated")
                    digest.update(ct)
                    pt = aead.decrypt(nonce_for(i, left == 0), ct, header)
                    if i == 0:
                        n = int.from_bytes(pt[:2], "big")
                        if len(pt) < 2 + n:
                            raise SFXError("invalid filename in package")
                        filename, pt = safe_filename(pt[2:2 + n]), pt[2 + n:]
                    out.write(pt)
                    i += 1
            Ed25519PublicKey.from_public_bytes(s_sig).verify(f.read(SIG), SIGCTX + digest.digest())
        dest = outdir / filename
        publish(tmp, dest)
        return dest
    except (InvalidTag, InvalidSignature, ValueError):
        raise SFXError("verification failed: the package was altered or is invalid")
    finally:
        if tmp:
            Path(tmp).unlink(missing_ok=True)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="sfx", description="Secure file exchange")
    ap.add_argument("--home", type=Path, default=Path.home() / ".sfx", help="key folder")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("keygen", help="create your keys").add_argument("name")
    p = sub.add_parser("fingerprint", help="show a public key fingerprint"); p.add_argument("pubfile", type=Path)
    p = sub.add_parser("trust", help="trust a contact's public key")
    p.add_argument("name"); p.add_argument("pubfile", type=Path)
    p = sub.add_parser("encrypt", help="encrypt and sign a file")
    p.add_argument("file", type=Path); p.add_argument("--from", dest="me", required=True)
    p.add_argument("--to", required=True); p.add_argument("-o", "--output", type=Path)
    p = sub.add_parser("decrypt", help="verify and decrypt a package")
    p.add_argument("file", type=Path); p.add_argument("--as", dest="me", required=True)
    p.add_argument("--from", dest="sender", required=True); p.add_argument("-d", "--outdir", type=Path, default=Path("received"))
    a = ap.parse_args(argv)
    try:
        if a.cmd == "keygen":
            pw = getpass.getpass("New password: ")
            if pw != getpass.getpass("Repeat password: "):
                raise SFXError("passwords do not match")
            print("Fingerprint:", pretty(keygen(a.home, a.name, pw.encode())))
            print("Share this file:", a.home / f"{a.name}.pub")
        elif a.cmd == "fingerprint":
            print(pretty(fingerprint(*load_public(a.pubfile))))
        elif a.cmd == "trust":
            typed = input("Fingerprint the owner gave you (by phone or in person): ")
            trust(a.home, a.name, a.pubfile, typed)
            print("Trusted:", a.name)
        elif a.cmd == "encrypt":
            out = a.output or a.file.with_name(a.file.name + ".sfx")
            encrypt(a.home, a.me, getpass.getpass().encode(), a.to, a.file, out)
            print("Written:", out)
        else:
            print("Verified. Saved:", decrypt(a.home, a.me, getpass.getpass().encode(), a.sender, a.file, a.outdir))
    except (SFXError, OSError) as e:
        print("error:", e, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
