"""Cryptographie côté client.

Le serveur n'importe de ce module que la vérification des signatures.

- identité longue durée : Ed25519 (signe, ne chiffre jamais)
- clé éphémère, renouvelée à chaque connexion : X25519, signée par l'identité
- clés de session : HKDF-SHA256, une par sens de communication
- messages : ChaCha20-Poly1305, nonce dérivé d'un compteur
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import struct
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

PAD_BLOCK = 256
SCRYPT_N = 2**16


class CryptoError(Exception):
    """Donnée invalide, falsifiée, rejouée ou illisible."""


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: object, size: int | None = None) -> bytes:
    if not isinstance(text, str):
        raise CryptoError("base64 attendu")
    try:
        data = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise CryptoError("base64 invalide") from exc
    if size is not None and len(data) != size:
        raise CryptoError("longueur inattendue")
    return data


def encode_parts(*parts: bytes) -> bytes:
    """Concatène sans ambiguïté : chaque champ est précédé de sa longueur."""
    return b"".join(struct.pack(">I", len(p)) + p for p in parts)


def login_payload(challenge: bytes, name: str, identity: bytes, ephemeral: bytes) -> bytes:
    return encode_parts(b"ghost/v1/login", challenge, name.encode(), identity, ephemeral)


def ephemeral_payload(name: str, ephemeral: bytes) -> bytes:
    return encode_parts(b"ghost/v1/ephemeral", name.encode(), ephemeral)


def verify(identity: bytes, signature: bytes, payload: bytes) -> None:
    try:
        Ed25519PublicKey.from_public_bytes(identity).verify(signature, payload)
    except (InvalidSignature, ValueError) as exc:
        raise CryptoError("signature invalide") from exc


def fingerprint(identity: bytes) -> str:
    """Empreinte de 128 bits à comparer de vive voix."""
    digest = hashlib.sha256(b"ghost/v1/fingerprint" + identity).hexdigest()[:32]
    return " ".join(digest[i : i + 4] for i in range(0, 32, 4))


def pad(data: bytes) -> bytes:
    """Complète au multiple de 256 octets pour masquer la longueur exacte."""
    body = struct.pack(">I", len(data)) + data
    return body + b"\0" * (-len(body) % PAD_BLOCK)


def unpad(data: bytes) -> bytes:
    if len(data) < 4:
        raise CryptoError("message tronqué")
    size = struct.unpack(">I", data[:4])[0]
    if size > len(data) - 4:
        raise CryptoError("remplissage invalide")
    return data[4 : 4 + size]


class Identity:
    """Clé d'identité, stockée sur disque chiffrée par une phrase de passe."""

    def __init__(self, key: Ed25519PrivateKey) -> None:
        self._key = key
        self.public = key.public_key().public_bytes_raw()

    @classmethod
    def generate(cls) -> Identity:
        return cls(Ed25519PrivateKey.generate())

    def sign(self, payload: bytes) -> bytes:
        return self._key.sign(payload)

    def save(self, path: Path, passphrase: str) -> None:
        salt, nonce = os.urandom(16), os.urandom(12)
        box = ChaCha20Poly1305(_stretch(passphrase, salt))
        blob = {
            "version": 1,
            "salt": b64e(salt),
            "nonce": b64e(nonce),
            "key": b64e(box.encrypt(nonce, self._key.private_bytes_raw(), b"ghost/v1/identity")),
        }
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        # O_EXCL : ne jamais écraser une identité existante.
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(blob, handle)

    @classmethod
    def load(cls, path: Path, passphrase: str) -> Identity:
        try:
            blob = json.loads(path.read_text(encoding="utf-8"))
            salt, nonce = b64d(blob["salt"], 16), b64d(blob["nonce"], 12)
            box = ChaCha20Poly1305(_stretch(passphrase, salt))
            raw = box.decrypt(nonce, b64d(blob["key"]), b"ghost/v1/identity")
        except InvalidTag as exc:
            raise CryptoError("phrase de passe incorrecte ou fichier altéré") from exc
        except (KeyError, TypeError, ValueError) as exc:
            raise CryptoError("fichier d'identité illisible") from exc
        return cls(Ed25519PrivateKey.from_private_bytes(raw))


def _stretch(passphrase: str, salt: bytes) -> bytes:
    return Scrypt(salt=salt, length=32, n=SCRYPT_N, r=8, p=1).derive(passphrase.encode())


class Ephemeral:
    """Clé X25519 jetable : jamais écrite sur disque, perdue à la déconnexion."""

    def __init__(self) -> None:
        self._key = X25519PrivateKey.generate()
        self.public = self._key.public_key().public_bytes_raw()

    def exchange(self, peer: bytes) -> bytes:
        try:
            return self._key.exchange(X25519PublicKey.from_public_bytes(peer))
        except ValueError as exc:
            raise CryptoError("clé éphémère invalide") from exc


@dataclass(frozen=True)
class Party:
    """Clés publiques d'un participant."""

    name: str
    identity: bytes
    ephemeral: bytes

    def encode(self) -> bytes:
        return encode_parts(self.name.encode(), self.identity, self.ephemeral)


@dataclass
class Session:
    """Canal chiffré entre deux participants, pour la durée de leur connexion."""

    _send: ChaCha20Poly1305
    _recv: ChaCha20Poly1305
    _sent: int = 0
    _received: int = field(default=0)

    @classmethod
    def derive(cls, me: Party, secret: Ephemeral, peer: Party) -> Session:
        shared = secret.exchange(peer.ephemeral)
        # Identités, noms et clés éphémères des deux côtés sont liés aux clés.
        transcript = b"".join(sorted((me.encode(), peer.encode())))
        salt = hashlib.sha256(transcript).digest()

        def key(sender: Party, receiver: Party) -> ChaCha20Poly1305:
            info = encode_parts(b"ghost/v1/session", sender.encode(), receiver.encode())
            hkdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info)
            return ChaCha20Poly1305(hkdf.derive(shared))

        return cls(_send=key(me, peer), _recv=key(peer, me))

    def encrypt(self, plaintext: bytes) -> tuple[int, bytes]:
        self._sent += 1
        counter = self._sent
        return counter, self._send.encrypt(_nonce(counter), pad(plaintext), None)

    def decrypt(self, counter: object, ciphertext: bytes) -> bytes:
        if type(counter) is not int or not 0 < counter < 2**63:
            raise CryptoError("compteur invalide")
        if counter <= self._received:
            raise CryptoError("message rejoué")
        try:
            padded = self._recv.decrypt(_nonce(counter), ciphertext, None)
        except InvalidTag as exc:
            raise CryptoError("message falsifié ou clé incorrecte") from exc
        self._received = counter  # seulement après authentification
        return unpad(padded)


def _nonce(counter: int) -> bytes:
    return struct.pack(">IQ", 0, counter)
