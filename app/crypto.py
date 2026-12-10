"""Chiffrement des clés privées Ğ1 (AES-256-GCM) et dérivation de sous-clés.

La `MASTER_KEY` (32 octets aléatoires, base64) vit dans `.env` et n'est JAMAIS
stockée en base. Chaque usage dispose de sa propre sous-clé (HKDF-SHA256), afin
qu'une compromission d'un usage n'expose pas les autres.
"""
from __future__ import annotations

import base64
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

NONCE_SIZE = 12
INFO_WALLET = b"g1-wallet-seed"
INFO_SESSION = b"g1-session-signing"


def master_key() -> bytes:
    raw = os.environ.get("MASTER_KEY", "").strip()
    if not raw:
        raise RuntimeError("MASTER_KEY absente de l'environnement")
    try:
        key = base64.b64decode(raw, validate=True)
    except Exception as exc:  # noqa: BLE001
        raise RuntimeError("MASTER_KEY n'est pas du base64 valide") from exc
    if len(key) < 32:
        raise RuntimeError(f"MASTER_KEY trop courte : {len(key)} octets (32 minimum)")
    return key[:32]


def derive_subkey(info: bytes, length: int = 32) -> bytes:
    """Dérive une sous-clé indépendante par usage (HKDF-SHA256)."""
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=None, info=info).derive(master_key())


def encrypt(plaintext: bytes, info: bytes = INFO_WALLET) -> bytes:
    """Chiffre en AES-256-GCM ; le nonce est préfixé au chiffré."""
    key = derive_subkey(info)
    nonce = os.urandom(NONCE_SIZE)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, None)


def decrypt(blob: bytes, info: bytes = INFO_WALLET) -> bytes:
    if len(blob) <= NONCE_SIZE:
        raise ValueError("blob chiffré invalide")
    key = derive_subkey(info)
    nonce, ciphertext = blob[:NONCE_SIZE], blob[NONCE_SIZE:]
    return AESGCM(key).decrypt(nonce, ciphertext, None)


def generate_seed() -> str:
    """Génère un seed ed25519 de 32 octets au format hexadécimal.

    Ce format est directement accepté par Ğ1cli (`-S seed`) et reste compatible
    avec le format de seed de Duniter v1.
    """
    return os.urandom(32).hex()
