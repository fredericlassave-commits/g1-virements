"""Outils d'administration en ligne de commande (exécutés DANS le conteneur).

Usage :
    docker exec -it g1-virements python manage.py list-users
    docker exec -it g1-virements python manage.py reset-password <identifiant>
    docker exec -it g1-virements python manage.py create-user <identifiant> [admin|user]

`reset-password` est la procédure de secours : le mot de passe administrateur
initial n'est affiché qu'une fois, dans les journaux du conteneur — journaux qui
disparaissent si le conteneur est recréé.
"""
from __future__ import annotations

import sys

import auth
import db
from g1cli import G1Cli, G1CliError


def _create_wallet(conn, user_id: int, label: str = "Portefeuille principal") -> str:
    import crypto
    import os
    seed = crypto.generate_seed()
    client = G1Cli(
        binary=os.environ.get("G1CLI_BIN", "/usr/local/bin/g1cli"),
        network=os.environ.get("G1_NETWORK", "gtest"),
        rpc_url=os.environ.get("RPC_URL") or None,
    )
    address = client.derive_address(seed)
    conn.execute(
        "INSERT INTO wallets (user_id, address, label, seed_encrypted, created_at)"
        " VALUES (?, ?, ?, ?, ?)",
        (user_id, address, label, crypto.encrypt(seed.encode()), db.now_iso()),
    )
    return address


def cmd_list_users() -> int:
    with db.connect() as conn:
        rows = conn.execute(
            "SELECT u.id, u.username, u.role, u.is_active, u.last_login_at, w.address"
            " FROM users u LEFT JOIN wallets w ON w.user_id = u.id ORDER BY u.id"
        ).fetchall()
    if not rows:
        print("aucun utilisateur")
        return 0
    print(f"{'id':>3}  {'identifiant':<20} {'rôle':<6} {'état':<8} adresse")
    for r in rows:
        print(f"{r['id']:>3}  {r['username']:<20} {r['role']:<6} "
              f"{'actif' if r['is_active'] else 'inactif':<8} {r['address'] or '—'}")
    return 0


def cmd_reset_password(username: str) -> int:
    with db.connect() as conn:
        row = conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
        if not row:
            print(f"utilisateur « {username} » introuvable", file=sys.stderr)
            return 1
        password = auth.generate_password()
        conn.execute("UPDATE users SET password_hash = ? WHERE id = ?",
                     (auth.hash_password(password), row["id"]))
        db.audit(conn, "cli", "password_reset", username)
    print("=" * 74)
    print(f"Nouveau mot de passe pour « {username} » : {password}")
    print("Notez-le maintenant : il ne sera plus jamais affiché.")
    print("=" * 74)
    return 0


def cmd_create_user(username: str, role: str = "user") -> int:
    role = role if role in ("admin", "user") else "user"
    password = auth.generate_password()
    try:
        with db.connect() as conn:
            cur = conn.execute(
                "INSERT INTO users (username, password_hash, role, is_active, created_at)"
                " VALUES (?, ?, ?, 1, ?)",
                (username, auth.hash_password(password), role, db.now_iso()),
            )
            address = _create_wallet(conn, cur.lastrowid)
            db.audit(conn, "cli", "user_created", f"{username} role={role} wallet={address}")
    except Exception as exc:  # noqa: BLE001
        print(f"échec : {exc}", file=sys.stderr)
        return 1
    print("=" * 74)
    print(f"Utilisateur « {username} » créé (rôle {role})")
    print(f"Adresse du portefeuille : {address}")
    print(f"Mot de passe initial    : {password}")
    print("Notez-le maintenant : il ne sera plus jamais affiché.")
    print("=" * 74)
    return 0


def main(argv: list[str]) -> int:
    db.init_db()
    if len(argv) < 2:
        print(__doc__)
        return 1
    command, args = argv[1], argv[2:]
    if command == "list-users":
        return cmd_list_users()
    if command == "reset-password":
        if not args:
            print("identifiant manquant", file=sys.stderr)
            return 1
        return cmd_reset_password(args[0])
    if command == "create-user":
        if not args:
            print("identifiant manquant", file=sys.stderr)
            return 1
        return cmd_create_user(args[0], args[1] if len(args) > 1 else "user")
    print(f"commande inconnue : {command}", file=sys.stderr)
    print(__doc__)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
