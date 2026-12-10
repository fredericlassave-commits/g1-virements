# Binaires Ğ1cli embarqués — provenance et vérification

> ⚠️ Le **runtime est figé à la compilation** : un binaire « gtest » ne sait pas
> opérer sur Ğ1 mainnet, et inversement. `-n/--network` ne change que les points
> d'accès RPC/indexer, **jamais** le runtime compilé. C'est pourquoi **deux**
> binaires sont embarqués et sélectionnés par `G1_NETWORK` (cf. `vendor/g1cli-selector.sh`).

Le répertoire `vendor/` (≈ 62 Mo) est **volontairement exclu** de la sauvegarde
`backup_to_shield.sh` — les binaires sont re-téléchargeables et le partage Shield
est saturé. Ce fichier consigne donc leur provenance exacte, afin que la
reconstruction soit possible même si `vendor/` est perdu.

| Réseau | Fichier | Version | Taille | SHA-256 |
|---|---|---|---|---|
| **ĞTest** (défaut) | `vendor/g1cli-gtest-0.6.1` | `gcli 0.6.1` | 30 752 576 | `1c70ea205ce7c15f880460fb9488c8ddb542ae9d40d7bea2414af70de6b63b6f` |
| **Ğ1 mainnet** | `vendor/g1cli-g1-1.0.0-RC2` | `g1cli 1.0.0-RC2` | 31 150 680 | `9862336992c9a2396923c0b7cbf581ad2a16bedb8963cc20ac04ba72239dea4f` |

## Ğ1 mainnet — release `1.0.0-g1-RC2`

- Projet : <https://git.duniter.org/clients/rust/g1cli> (licence **AGPL-3.0-only**)
- Release : `1.0.0-g1-RC2` (30/10/2026, marquée « Beta »)
- Artefact utilisé (binaire Linux x86_64, **job 208990**) :
  <https://git.duniter.org/clients/rust/g1cli/-/jobs/208990/artifacts/raw/target/release/g1cli>
- Variante paquet Debian/Ubuntu amd64 :
  <https://git.duniter.org/clients/rust/g1cli/-/jobs/208990/artifacts/file/target/debian/g1cli_1.0.0~RC2-1_amd64.deb>
- Format vérifié : ELF 64 bits x86-64 (`7f454c46`, classe `02`, arch `3e`).

### Reconstruction par compilation (si l'artefact disparaît)

```bash
git clone https://git.duniter.org/clients/rust/g1cli.git && cd g1cli
git checkout 1.0.0-g1-RC2          # rust-toolchain.toml impose Rust 1.91.0
cargo build --release --no-default-features --features g1
# → target/release/g1cli
```

## ĞTest — build `0.6.1-gtest`

Binaire présent depuis la mise en place initiale du service (09/12/2026). Le tag
amont correspondant est `0.6.1-gtest` (le binaire s'annonce encore `gcli`, le
renommage en `g1cli` datant de 0.7.0). Reconstruction : même dépôt, tag
`0.6.1-gtest`, feature Cargo `gtest`.

## Endpoints publics par défaut (relevés dans `src/network.rs`)

- **Ğ1** (`-n g1`) : `wss://g1.axiom-team.fr/ws` (défaut), puis `g1.asycn.io`,
  `g1.gyroi.de`, `archive-rpc.g1.brussels.ovh`, `g1.rendall.fr`, `rpc.duniter.org`, …
  Genesis : `feb770bbb0344dabc8366b0d1f889a8e4e6ca09b914006655fe795920deb6d56`
- **ĞTest** (`-n gtest`) : `wss://mirror-rpc.gtest-bn.brussels.ovh` (défaut), …

Tous sont en `wss://` ⇒ le refus `InsecureUrl` de `subxt` (URL `ws://` non-loopback)
ne se pose pas sur le mainnet.

## Caractéristiques communes aux deux réseaux

- `token_decimals = 2` · dépôt existentiel (`ExistentialDeposit`) = **100 centimes = 1,00 Ğ**
- Les montants CLI sont des **entiers en centimes** (`account transfer 1000` = 10,00 Ğ)
- Préfixe SS58 **4450 partagé** : les adresses Ğ1 et ĞTest ont la même forme (`g1…`)
- Options globales identiques : `-a`, `-u/--url`, `-n/--network`, `-o/--output-format`, `--no-wait`
- **Aucun des deux binaires n'accepte `--comment`** ⇒ `G1CLI_COMMENT` doit rester à `0`
