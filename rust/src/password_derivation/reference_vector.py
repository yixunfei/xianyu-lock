"""Independent public test fixture; requires cryptography and pycryptodome."""
import base64
import hashlib
import hmac
import json

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from Crypto.Cipher import ChaCha20_Poly1305

DOMAIN = b"cipher-vault/password-derivation/v1\0"


def u32(value):
    return value.to_bytes(4, "big")


def expand(key, info, size):
    return HKDF(hashes.SHA256(), size, DOMAIN, info).derive(key)


def configuration():
    return dict(version=1, salt=base64.urlsafe_b64encode(bytes([7])*32).rstrip(b"=").decode(),
                purpose="example.com", account="alice", revision=1, length=32,
                alphabet="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%&*",
                requiredClasses=15, stages=[0, 2], useMaster=False, useBiometric=False,
                kdf=dict(memoryKib=65536, iterations=3, parallelism=4))


def category(char):
    return 1 if 'a' <= char <= 'z' else 2 if 'A' <= char <= 'Z' else 4 if '0' <= char <= '9' else 8


def byte_stream(seed):
    for counter in range(1, 2**32):
        block = hmac.digest(seed, b"cipher-vault/password-derivation/v1/stream\0" + u32(counter), "sha256")
        yield from block


def item(root, config, index):
    encoded = json.dumps(config, ensure_ascii=False, separators=(",", ":")).encode()
    context = DOMAIN + u32(len(encoded)) + encoded + u32(index)
    state = hashlib.sha256(context).digest()
    for position, algorithm in enumerate([0] + config['stages']):
        material = expand(root, context + b"/stage-key-nonce/" + u32(position) + u32(algorithm), 56)
        if algorithm == 0:
            state = AESGCM(material[:32]).encrypt(material[32:44], state, context)
        elif algorithm == 2:
            cipher = ChaCha20_Poly1305.new(key=material[:32], nonce=material[32:56])
            cipher.update(context)
            ciphertext, tag = cipher.encrypt_and_digest(state)
            state = ciphertext + tag
        else:
            raise ValueError("Reference fixture only implements AES and XChaCha20")
    stream = byte_stream(expand(state, context + b"/password-output/", 32))
    alphabet = config['alphabet']
    limit = 256 - 256 % len(alphabet)
    for _ in range(4096):
        candidate, mask = [], 0
        for _ in range(config['length']):
            for _ in range(1024):
                value = next(stream)
                if value < limit:
                    char = alphabet[value % len(alphabet)]
                    candidate.append(char)
                    mask |= category(char)
                    break
            else:
                raise ValueError("Character rejection limit")
        if mask & config['requiredClasses'] == config['requiredClasses']:
            return ''.join(candidate)
    raise ValueError("Candidate rejection limit")


if __name__ == '__main__':
    config = configuration()
    secret = b"remember me"
    composite = DOMAIN + u32(len(secret)) + secret + u32(0) + u32(0)
    root = Argon2id(salt=bytes([7])*32, length=32, iterations=3, lanes=4, memory_cost=65536).derive(composite)
    expected = ["h6n2YvNGGoqSTscCO@%NjlJa%Gj!lWsA", "Yo!#q7jXql*pnZbA!rsyO9QoITBXeo95", "JCmzRIjD8y1TWwmoCQTJHleK$K5FoT#2"]
    assert [item(root, config, index) for index in range(3)] == expected
    print("Three independent known-answer vectors match.")
