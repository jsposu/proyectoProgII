"""
auth.py — Grupo #1 - Hecho por Cristian Jiménez

Esta parte del código abarca el Registro, login y recuperacion de contrasena. Hashea con bcrypt y arma el flujo
de identidad llamando a crypto_files y signatures (del Grupo #2).
"""
import base64
from datetime import datetime

import bcrypt

import storage
import crypto_files
import signatures
import tokens
from models import Session


def hash_password(password: str) -> str:
    """Devuelve el hash bcrypt como texto, listo para guardar en JSON."""
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()


def verify_password(password: str, hashed: str) -> bool:
    """True si la contrasena corresponde al hash."""
    return bcrypt.checkpw(password.encode(), hashed.encode())


def register(username: str, password: str) -> bool:
    """Registra un usuario nuevo. False si el username ya existe."""
    if storage.user_exists(username):
        return False

    salt = crypto_files.generate_salt()
    vault_key = crypto_files.derive_key(password, salt)

    priv, pub = signatures.generate_keypair()
    enc_priv = crypto_files.encrypt_bytes(priv, vault_key)

    storage.upsert_user(username, {
        "password_hash": hash_password(password),
        "kdf_salt": base64.b64encode(salt).decode(),
        "public_key": base64.b64encode(pub).decode(),
        "encrypted_private_key": base64.b64encode(enc_priv).decode(),
        "created_at": datetime.now().isoformat(timespec="seconds"),
    })
    return True


def login(username: str, password: str) -> Session | None:
    """Verifica credenciales y devuelve una Session, o None si fallan."""
    user = storage.get_user(username)
    if user is None:
        return None
    if not verify_password(password, user["password_hash"]):
        return None

    salt = base64.b64decode(user["kdf_salt"])
    vault_key = crypto_files.derive_key(password, salt)

    enc_priv = base64.b64decode(user["encrypted_private_key"])
    priv = crypto_files.decrypt_bytes(enc_priv, vault_key)
    pub = base64.b64decode(user["public_key"])

    return Session(username, vault_key, priv, pub)


def reset_password(token: str, new_password: str) -> bool:
    """
    Cambia la contrasena usando un token de recuperacion valido.
    Regenera salt, clave y par de claves con la contrasena nueva.
    (Los archivos cifrados con la clave vieja quedan inaccesibles; es el
    comportamiento normal del cifrado basado en contrasena.)
    """
    username = tokens.consume_token(token)
    if username is None:
        return False
    user = storage.get_user(username)
    if user is None:
        return False

    salt = crypto_files.generate_salt()
    vault_key = crypto_files.derive_key(new_password, salt)
    priv, pub = signatures.generate_keypair()
    enc_priv = crypto_files.encrypt_bytes(priv, vault_key)

    user["password_hash"] = hash_password(new_password)
    user["kdf_salt"] = base64.b64encode(salt).decode()
    user["public_key"] = base64.b64encode(pub).decode()
    user["encrypted_private_key"] = base64.b64encode(enc_priv).decode()
    storage.upsert_user(username, user)
    return True

"""
Fin 
"""