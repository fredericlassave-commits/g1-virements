"""Wrapper autour du binaire Ğ1cli (client Duniter v2s).

⚠️ SÉCURITÉ — Ğ1cli n'accepte PAS le secret par simple redirection stdin
(`Input("The input device is not a TTY")`). Le passer en argument (`-s`) le
rendrait visible dans `ps`. On alloue donc un **pseudo-terminal (PTY)** au
sous-processus et on écrit le seed dedans, avec l'écho désactivé : le secret
ne figure jamais dans la ligne de commande.

⚠️ Le pont RPC local (rpc_bridge.py) est indispensable : `subxt` refuse les URL
`ws://` non-loopback (`ClientError(InsecureUrl(...))`).
"""
from __future__ import annotations

import json
import os
import pty
import subprocess
import termios
from typing import Any, Sequence


# ── Unités de montant ───────────────────────────────────────────────────────
# L'application stocke TOUS les montants en centièmes (2 décimales), y compris
# en DU : « 1.00 DU » ⇒ 100.
#
# ⚠️ Mais l'extrinsèque runtime `universal_dividend.transfer_ud` — atteint via
# `account transfer --ud` — attend un montant en **milliUD** (millièmes de DU) :
#
#     base_centimes = value_milliUD × UD_centimes / 1000
#     (pallet `universal-dividend` : `value.ensure_mul(ud_amount)? / 1_000`)
#
# D'où le facteur 10 entre le centième de DU stocké et le milliUD du client.
# Bug corrigé le 10/12/2026 : « 1.00 DU » (100) était transmis tel quel au
# client et ne valait que 0.10 DU (1.28 ĞT au lieu de 12.80 ĞT).
MILLIUD_PER_CENTIUD = 10


class G1CliError(RuntimeError):
    """Erreur d'exécution de Ğ1cli (binaire absent, timeout, erreur métier)."""


class G1Cli:
    def __init__(
        self,
        binary: str,
        network: str = "gtest",
        rpc_url: str | None = None,
        timeout: int = 45,
    ) -> None:
        self.binary = binary
        self.network = network
        self.rpc_url = rpc_url
        self.timeout = timeout

    # ── Construction de la ligne de commande ────────────────────────────────
    def _base_args(self) -> list[str]:
        # ⚠️ Dans Ğ1cli 0.6.1, `--network` et `--url` sont MUTUELLEMENT EXCLUSIFS.
        #
        # Constat du 17/12/2026 sur le build Ğ1 mainnet 1.0.0-RC2 (les deux
        # options y coexistent désormais, mais on conserve la forme `-u` seul,
        # compatible avec les DEUX builds) :
        #   - `-u wss://…` seul   ⇒ fonctionne (balance, indexer vérifiés) ;
        #   - `-n g1` seul        ⇒ ÉCHOUE dès que le premier endpoint intégré
        #     est injoignable, SANS repli :
        #     {"error_type":"Duniter","error":"can not connect to duniter wss://g1.axiom-team.fr/ws"}
        # C'est la raison d'être de la roue de secours `app/nodes.py`, qui
        # résout l'URL passée ici (`rpc_url`) et bascule sur le nœud suivant.
        args = [self.binary, "-o", "json"]
        if self.rpc_url:
            args += ["-u", self.rpc_url]
        else:
            args += ["-n", self.network]
        return args

    def _parse(self, proc: subprocess.CompletedProcess[str]) -> Any:
        """Analyse la sortie de Ğ1cli.

        ⚠️ PIÈGE MAJEUR (constaté le 09/12/2026 sur un virement réel) : en cas
        d'échec du runtime, Ğ1cli écrit l'erreur sur **stdout**, précédée d'une
        ligne de progression, et **sort avec le code 0** :

            transaction submitted to the network, waiting 6 seconds...
            {"error_type":"Subxt","error":"Runtime error: ..."}

        Se fier au code de retour ferait passer un virement échoué pour réussi.
        On analyse donc le contenu, et on lève sur toute charge utile d'erreur.
        """
        out = (proc.stdout or "").strip()
        err = (proc.stderr or "").strip()

        payload: Any = None
        for line in reversed(out.splitlines()):
            line = line.strip()
            if line[:1] in ("{", "["):
                try:
                    payload = json.loads(line)
                    break
                except json.JSONDecodeError:
                    continue
        if payload is None and out:
            try:
                payload = json.loads(out)
            except json.JSONDecodeError:
                payload = None

        if isinstance(payload, dict) and payload.get("error"):
            kind = payload.get("error_type") or "erreur"
            raise G1CliError(f"{kind} : {payload['error']}")
        if proc.returncode != 0:
            raise G1CliError(err or out or f"code de sortie {proc.returncode}")
        if payload is None:
            return {"raw": out}
        return payload

    # ── Exécution ───────────────────────────────────────────────────────────
    def run(self, args: Sequence[str], timeout: int | None = None) -> Any:
        """Exécute Ğ1cli sans secret (lectures publiques)."""
        cmd = self._base_args() + list(args)
        try:
            proc = subprocess.run(
                cmd, capture_output=True, text=True, timeout=timeout or self.timeout
            )
        except subprocess.TimeoutExpired as exc:
            raise G1CliError(f"timeout après {timeout or self.timeout}s") from exc
        except FileNotFoundError as exc:
            raise G1CliError(f"binaire introuvable : {self.binary}") from exc
        return self._parse(proc)

    def run_with_secret(
        self,
        args: Sequence[str],
        secret: str,
        secret_format: str = "seed",
        timeout: int | None = None,
    ) -> Any:
        """Exécute Ğ1cli en fournissant le secret via un PTY (jamais en argument)."""
        cmd = self._base_args() + ["-S", secret_format] + list(args)
        master, slave = pty.openpty()
        try:
            attrs = termios.tcgetattr(master)
            attrs[3] &= ~termios.ECHO  # pas de ré-écho du seed
            termios.tcsetattr(master, termios.TCSANOW, attrs)
            proc = subprocess.Popen(
                cmd, stdin=slave, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
            )
            os.close(slave)
            slave = -1
            os.write(master, (secret + "\n").encode())
            try:
                out, err = proc.communicate(timeout=timeout or self.timeout)
            except subprocess.TimeoutExpired:
                proc.kill()
                out, err = proc.communicate()
                raise G1CliError(f"timeout après {timeout or self.timeout}s")
        finally:
            for fd in (slave, master):
                if fd != -1:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
        return self._parse(subprocess.CompletedProcess(cmd, proc.returncode, out, err))

    # ── Lectures publiques ──────────────────────────────────────────────────
    def version(self) -> str:
        try:
            proc = subprocess.run(
                [self.binary, "--version"], capture_output=True, text=True, timeout=15
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise G1CliError(str(exc)) from exc
        return (proc.stdout or proc.stderr).strip()

    def current_block(self) -> Any:
        return self.run(["blockchain", "current-block"])

    def balance(self, address: str) -> Any:
        return self.run(["-a", address, "account", "balance"])

    # ── Dérivation / écriture ───────────────────────────────────────────────
    def derive_address(self, seed: str) -> str:
        """Dérive l'adresse SS58 ĞTest à partir d'un seed hexadécimal."""
        info = self.run_with_secret(["config", "show"], seed)
        address = info.get("address") if isinstance(info, dict) else None
        if not address:
            raise G1CliError(f"adresse non dérivée (réponse : {info!r})")
        return str(address)

    def transfer(
        self,
        seed: str,
        address: str,
        amount: int,
        *,
        use_ud: bool = False,
        keep_alive: bool = False,
        comment: str | None = None,
    ) -> Any:
        """Virement. `amount` est en centièmes (1000 = 10 ĞT) ; en **centièmes de
        DU** (100 = 1.00 DU) lorsque `use_ud` est vrai.

        ⚠️ Avec `--ud`, le montant est converti en **milliUD** avant transmission
        (cf. `MILLIUD_PER_CENTIUD`) : le runtime attend `value × UD / 1000` et
        non des centièmes de DU. Sans cette conversion, « 1.00 DU » valait 0.10 DU.

        `comment` n'est PAS supporté par le build 0.6.1-gtest (option absente) :
        il sera transmis tel quel uniquement sur les builds ≥ 0.8.0.
        """
        args: list[str] = ["account", "transfer"]
        if keep_alive:
            args.append("-k")
        if use_ud:
            args.append("--ud")  # forme longue : `-u` est déjà `--url` (global)
            amount *= MILLIUD_PER_CENTIUD  # centiUD → milliUD
        if comment:
            args += ["--comment", comment]
        args += [str(amount), address]
        return self.run_with_secret(args, seed, timeout=max(self.timeout, 120))
