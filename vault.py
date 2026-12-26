"""File Vault: encrypt and decrypt files with a password (AES-256-GCM, scrypt key)."""
import argparse, getpass, os, sys
from datetime import datetime
from pathlib import Path
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

HEADER = b"VAULT1"

def make_key(password, salt):
    return Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(password.encode())

def encrypt(data, password):
    salt, nonce = os.urandom(16), os.urandom(12)
    return HEADER + salt + nonce + AESGCM(make_key(password, salt)).encrypt(nonce, data, HEADER)

def decrypt(blob, password):
    if len(blob) < 50 or not blob.startswith(HEADER):
        raise ValueError("Not a vault file")
    salt, nonce, body = blob[6:22], blob[22:34], blob[34:]
    try:
        return AESGCM(make_key(password, salt)).decrypt(nonce, body, HEADER)
    except InvalidTag:
        raise ValueError("Wrong password or file was changed")

def log(action, name, result):
    with open("history.log", "a") as f:
        f.write(f"{datetime.now():%Y-%m-%d %H:%M:%S} | {action} | {name} | {result}\n")

def run(action, source, target, password):
    source, target = Path(source), Path(target)
    try:
        if not password:
            raise ValueError("Password is empty")
        if target.exists():
            raise ValueError("Output file already exists")
        work = encrypt if action == "encrypt" else decrypt
        target.write_bytes(work(source.read_bytes(), password))
    except (ValueError, OSError) as error:
        log(action, source.name, "FAILED")
        print(f"FAILED: {error}")
        return 1
    log(action, source.name, "OK")
    print(f"OK: {action}ed {source.name} -> {target.name}")
    return 0

if __name__ == "__main__":
    p = argparse.ArgumentParser(description="Encrypt or decrypt a file")
    p.add_argument("action", choices=["encrypt", "decrypt"])
    p.add_argument("source")
    p.add_argument("target")
    a = p.parse_args()
    password = os.environ.get("VAULT_PASSWORD") or getpass.getpass("Password: ")
    sys.exit(run(a.action, a.source, a.target, password))
