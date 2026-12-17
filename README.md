# Ğ1 Virements — `g1-virements`

Service web **multi-utilisateurs** de **virements récurrents en Ğ1 / ĞTest**,
construit avec **FastAPI** et **SQLite**, qui pilote **Ğ1cli** (client Rust de
**Duniter v2s**) pour signer et soumettre les transactions.

Chaque utilisateur dispose de son **propre portefeuille isolé**. Le service est
pensé pour être publié derrière un reverse proxy HTTPS, sans rien à installer
côté utilisateurs.

**Version applicative** : `1.0.0-g1` (exposée par `/api/system`).

---

## Sommaire

- [Fonctionnalités](#fonctionnalités)
- [Comment ça marche](#comment-ça-marche)
- [Prérequis](#prérequis)
- [Démarrage rapide](#démarrage-rapide)
- [Configuration](#configuration)
- [Exploitation](#exploitation)
- [Intégration Home Assistant (optionnelle)](#intégration-home-assistant-optionnelle)
- [Sécurité — bonnes pratiques](#sécurité--bonnes-pratiques)
- [Limites connues](#limites-connues)
- [Binaires Ğ1cli](#binaires-ğ1cli)
- [Licence](#licence)

---

## Fonctionnalités

### Comptes et accès
- Rôles **`admin`** et **`user`** ; aucune inscription spontanée : les comptes sont
  créés **sur invitation** (lien à usage unique, valable 48 h, envoyé par courriel,
  dont la base ne conserve que l'empreinte SHA-256).
- Connexion identifiant / mot de passe, hachage **Argon2id**
  (`m=65536, t=3, p=4`).
- Sessions **signées** (`itsdangerous`), durée 12 h, cookie `HttpOnly` +
  `Secure` + `SameSite=Lax`.
- **CSRF** exigé sur tous les POST authentifiés, **anti-bruteforce**
  (5 échecs / 15 min ⇒ HTTP 429) et limitation de débit sur les routes publiques.
- « **Mot de passe oublié** » par courriel (lien à usage unique, 60 min) et
  changement de mot de passe depuis l'espace personnel.
- Journal d'**audit** : connexions, créations de comptes, exports de seed,
  changements de mot de passe.

### Portefeuille Ğ1 par utilisateur
- Un **portefeuille custodial isolé par utilisateur** : seed ed25519 de 32 octets
  généré localement en Python, adresse publique dérivée par Ğ1cli.
- Seed stocké **chiffré en AES-256-GCM** (nonce aléatoire de 12 octets, clé
  dérivée de `MASTER_KEY` par **HKDF-SHA256**).
- Tableau de bord : adresse publique, **QR code** d'alimentation (compatible
  Ğecko), solde en direct.
- **Export du seed** après ressaisie du mot de passe (l'utilisateur reste maître
  de ses fonds et peut reprendre la main à tout moment).

### Virements récurrents
- Montant exprimé **en ĞT** (centimes) **ou en DU**.
- Périodicités : `monthly` (jour du mois 1-28), `weekly` (jour de la semaine),
  `daily`, ou « tous les N jours ».
- Date de début et de fin, **nombre maximal d'occurrences**, option `keep_alive`.
- **Planificateur** APScheduler (`AsyncIOScheduler`) : passage quotidien à
  `SCHEDULE_HOUR` dans le fuseau du conteneur ; prochaine échéance exposée par
  `/api/system` et affichée dans l'interface.
- **Idempotence garantie** par un index unique partiel
  (`ux_exec_ok ON executions(transfer_id, due_date) WHERE status='ok'`) : un seul
  **succès** par échéance, même après redémarrage ou rejeu du tick. Les
  simulations et les échecs en sont exclus, afin qu'un réapprovisionnement
  permette un rejeu.
- **Statuts** : `ok` · `dry_run` · `insufficient` · `below_deposit` · `error` ·
  `skipped` · `already_done`.
- Historique complet des exécutions (échéance, statut, montant, solde avant,
  source du déclenchement).
- Déclenchement manuel possible : simulation ou exécution d'un virement, ou
  « run » global des échéances du jour.

### Deux modes d'exécution
| Valeur de `EXECUTION_MODE` | Effet |
|---|---|
| `dry_run` (**défaut**) | Contrôle du solde et **journalisation d'une simulation** — **aucun ĞT n'est transféré**. |
| `live` | Signature et **soumission réelles** des transactions au réseau. |

Le mode actif est rappelé en permanence par un **bandeau** dans l'interface.
Le passage en `live` est une décision explicite.

### Backend d'envoi et mémo on-chain
| Valeur de `TRANSFER_BACKEND` | Effet |
|---|---|
| `cli` (**défaut**) | Envoi par **Ğ1cli**. Le libellé du virement reste **en base** et n'est **pas** inscrit on-chain. |
| `native` | Envoi par **`substrate-interface`** : un **lot atomique** `Utility.batch_all(transfert + System.remark_with_event)`. Le libellé est inscrit **on-chain**. |

Le runtime Duniter v2s n'a **aucun champ mémo** sur ses extrinsèques de transfert :
le seul moyen d'inscrire un libellé dans la chaîne est de l'embarquer dans un
**second appel du même lot**. C'est ce que fait le backend `native`, exactement
comme **Ğecko** — vérifié le 17/12/2026 en comparant l'encodage produit aux
extrinsèques réellement présents dans les blocs Ğ1 :

```
on-chain réel              : 00 07 a8 <texte>   ← System.remark_with_event
System.remark              : 00 00 a8 <texte>   ← ne correspond pas
```

- `batch_all` est **tout-ou-rien** : jamais de transfert sans son mémo.
- `System.remark_with_event` **émet un événement `System.Remarked`** — c'est ce qui
  rend le libellé visible dans Ğecko et les explorateurs.
- ⚠️ **Le libellé devient public et permanent.** N'y mettez aucune donnée que vous
  ne voulez pas publier.
- Les **lectures** (solde, DU, dérivation d'adresse) restent assurées par Ğ1cli :
  seul l'**envoi** change. Retour arrière immédiat : remettre `cli` et recréer le
  conteneur.
- Le backend `native` renvoie un **vrai hash d'extrinsèque**, conservé dans
  `executions.tx_hash` (Ğ1cli n'en fournissait aucun).
- En `dry_run`, `DRY_RUN_PREFLIGHT=1` fait **signer et valider** le lot par le nœud
  (`payment_queryInfo`, qui vérifie toutes les *signed extensions*, dont
  `CheckMetadataHash`) **sans le diffuser** : le meilleur filet avant `live`.

### Résilience RPC — roue de secours des nœuds
- **Liste ordonnée de nœuds `wss://`** (`RPC_NODES`), persistée en base et
  modifiable depuis l'interface d'administration **`/admin/nodes`**.
- Avant chaque **lecture de solde**, **pré-contrôle du DU** ou **virement**, le
  service sonde les nœuds **dans l'ordre** (timeout 3 s) et retient le premier
  qui répond ; le résultat est mis en cache 60 s.
- **Bascule automatique** sur le nœud suivant si une opération échoue pour une
  raison *réseau*, avec mise en quarantaine 30 s du nœud fautif. Une erreur
  *métier* (solde insuffisant, dépôt existentiel…) n'est jamais rejouée : un
  autre nœud rendrait le même verdict.
- **Garde-fou de chaîne** : un nœud dont le *genesis* diffère de celui de Ğ1 est
  refusé — on ne signe pas une transaction sur la mauvaise chaîne.
- **Pourquoi c'est indispensable** : `g1cli` **n'a aucun repli** entre ses
  endpoints publics intégrés. `g1cli -n g1 …` échoue dès que le *premier*
  d'entre eux est injoignable, alors que les autres répondent très bien.

### Intégration
- **API Home Assistant** `GET /api/ha/state`, protégée par un jeton partagé
  (`HA_API_TOKEN`), qui renvoie un état consolidé (soldes, virements actifs,
  prochaine échéance, dernière exécution, alertes).
- En-têtes de sécurité (CSP, `X-Content-Type-Options`, `Referrer-Policy`, …) et
  point de contrôle de santé `GET /healthz`.

---

## Comment ça marche

```
   Navigateur ──HTTPS──► reverse proxy ──► FastAPI (uvicorn, 127.0.0.1:8086)
                                             │
                        ┌────────────────────┼─────────────────────┐
                        ▼                    ▼                     ▼
                  SQLite (app.db)      APScheduler          page « Virements »
                  users / wallets      tick quotidien
                  transfers / executions     │
                                             ▼
                                    Ğ1cli (sous-processus PTY)
                                             │  seed écrit sur le pseudo-terminal
                                             ▼
                       app/nodes.py — sonde 3 s, cache 60 s, bascule automatique
                                             │
                        ┌────────────────────┴─────────────────────┐
                        ▼                                          ▼
     wss://… (Ğ1 mainnet : nœuds publics)        pont RPC local 127.0.0.1:9944
                                                 (ĞTest : ws:// non-loopback refusé)
                                                              │
                                                              ▼
                                                   nœud Duniter v2s local
```

### Pourquoi un pont RPC local est nécessaire… en ĞTest seulement

> **Ğ1 mainnet** : les nœuds publics sont exposés en **`wss://`** (TLS). Le refus
> ci-dessous ne vise que `ws://` non-loopback : **aucun pont n'est nécessaire**,
> et `RPC_URL` doit rester **vide** pour que la roue de secours `RPC_NODES`
> prenne la main.

Ğ1cli s'appuie sur `subxt`, qui **refuse toute URL `ws://` non-loopback** :

```
Rpc(ClientError(InsecureUrl("ws://duniter-gtest:9944")))
```

Le handshake WebSocket aboutit pourtant — le refus est **côté client**, pas côté
nœud, et le nœud n'expose pas de TLS. Le conteneur démarre donc
`app/rpc_bridge.py`, un pont TCP qui écoute `127.0.0.1:9944` **dans le
conteneur** et relaie vers le nœud à travers le réseau Docker, en refaisant la
résolution DNS à chaque connexion.

Ce choix évite `network_mode: host` : l'interface étant destinée à être exposée
sur Internet, le mode host permettrait à un conteneur compromis d'atteindre
d'autres services de l'hôte (dont l'API Docker).

### Le seed n'est jamais passé en ligne de commande

Ğ1cli refuse un secret fourni par simple redirection de `stdin`
(`Input("The input device is not a TTY")`), et l'option `-s` exposerait le seed
dans la liste des processus (`ps`). Le wrapper `app/g1cli.py` alloue donc un
**pseudo-terminal** (`pty.openpty()`, écho désactivé) au sous-processus et écrit
le seed dedans : **le secret n'apparaît jamais dans la ligne de commande**.

### Chiffrement des secrets

`app/crypto.py` : `MASTER_KEY` → **HKDF-SHA256** → deux sous-clés distinctes
(`g1-wallet-seed` pour les seeds, `g1-session-signing` pour les sessions), puis
**AES-256-GCM** avec nonce aléatoire de 12 octets. Le blob stocké contient
`nonce ‖ ciphertext ‖ tag`. Il n'existe **pas** de `SESSION_SECRET` séparé : tout
dérive de `MASTER_KEY`.

---

## Prérequis

| Prérequis | Détail |
|---|---|
| **Docker Engine** + **Docker Compose v2** | `docker compose version` doit répondre. |
| **Accès RPC à un nœud Duniter v2s** | Nœud **ĞTest** local (`ws://`, via le pont) **ou** nœuds **Ğ1 mainnet** publics (`wss://`, aucun nœud local requis — liste `RPC_NODES`). |
| Architecture | `linux/amd64` (binaires Ğ1cli x86-64 fournis). |
| Espace disque | ≈ 2 Go (dont ≈ 62 Mo de binaires Ğ1cli dans l'image). |
| Optionnel | Un serveur **SMTP** (invitations et mot de passe oublié), une instance **Home Assistant**. |
| Optionnel | Un **reverse proxy HTTPS** (Tailscale Funnel, Caddy, nginx, Traefik…) pour l'exposition publique. |

---

## Démarrage rapide

```bash
# 1. Récupérer les sources
git clone <URL_DU_DEPOT> g1-virements
cd g1-virements

# 2. Créer la configuration locale
cp .env.example .env
chmod 600 .env

# 3. Générer la clé maîtresse et la reporter dans .env (MASTER_KEY=...)
python3 -c "import secrets; print(secrets.token_urlsafe(48))"

# 4. Renseigner au minimum G1_NETWORK, G1_DATA_DIR et PUBLIC_BASE_URL.
#    En Ğ1 mainnet : RPC_URL= (vide) et RPC_NODES=wss://…,wss://…,wss://…
#    En ĞTest local : RPC_URL=ws://127.0.0.1:9944 + RPC_BRIDGE_TARGET_HOST
$EDITOR .env

# 5. Créer le répertoire de données avec le bon propriétaire (UID du conteneur)
sudo mkdir -p /opt/g1-virements/data
sudo chown 1000:1000 /opt/g1-virements/data

# 6. Construire et démarrer
docker compose build
docker compose up -d

# 7. Vérifier
curl -s http://127.0.0.1:8086/healthz
curl -s http://127.0.0.1:8086/api/system   # → active_node, nodes, g1cli

# 8. Se connecter en administrateur, puis ouvrir /admin/nodes : nœud actif,
#    test de tous les nœuds, ajout / retrait / réordonnancement de la liste.
```

L'interface est alors accessible sur <http://127.0.0.1:8086/> (le service
**n'écoute que sur la loopback** : voir [Sécurité](#sécurité--bonnes-pratiques)).

### Adaptation de `docker-compose.yml`

Le fichier livré suppose un nœud Duniter présent **sur le même hôte Docker** :

- le service rejoint le réseau externe `duniter-gtest_default` — créez-le
  (`docker network create duniter-gtest_default`) ou remplacez son nom par celui
  de votre nœud ;
- `RPC_BRIDGE_TARGET_HOST` doit désigner le **nom du service** du nœud dans ce
  réseau ;
- `G1_DATA_DIR` doit être un **chemin absolu de l'hôte**, appartenant à l'UID
  1000, et `docker-compose.yml` **refuse de démarrer** s'il est absent (garde-fou
  contre la création accidentelle d'un répertoire vide) ;
- le port est publié sur `127.0.0.1:8086` uniquement.

Pour un ou plusieurs nœuds **distants** exposés en TLS — cas de **Ğ1 mainnet** :

- laissez **`RPC_URL` vide** et renseignez **`RPC_NODES`** avec la liste ordonnée
  des nœuds `wss://` séparés par des virgules
  (`RPC_NODES=wss://g1.rendall.fr/ws,wss://g1.pini.fr/ws,wss://rpc.duniter.org`) ;
- le pont local n'est plus utilisé (il reste démarré, sans effet) ;
- la liste est **amorcée au premier démarrage**, puis se gère depuis
  **`/admin/nodes`** : modifier `RPC_NODES` ensuite n'a plus d'effet.

### Créer le premier compte administrateur

Deux méthodes, au choix :

```bash
# A. Définir ADMIN_USERNAME / ADMIN_PASSWORD dans .env AVANT le premier démarrage :
#    le compte est créé avec ce mot de passe, sans être affiché ni journalisé.
#    (recommandé : évite de dépendre de journaux qui disparaissent à la
#    recréation du conteneur)

# B. Créer le compte après coup, dans le conteneur :
docker compose exec g1-virements python manage.py create-user admin admin
```

> ⚠️ Si `ADMIN_PASSWORD` n'est pas défini, un mot de passe aléatoire est affiché
> **une seule fois** dans les journaux du conteneur. Or `docker compose up -d`
> après un changement de configuration **recrée** le conteneur et **efface ces
> journaux**. La procédure de secours est alors :
> `docker compose exec g1-virements python manage.py reset-password admin`.

---

## Configuration

Toutes les variables sont documentées dans [`.env.example`](.env.example).
Vue d'ensemble :

### Réseau et exécution

| Variable | Défaut | Rôle |
|---|---|---|
| `G1_NETWORK` | `gtest` | Réseau cible : `gtest` ou `g1`. **Sélectionne le binaire Ğ1cli** (runtime figé à la compilation). |
| `RPC_NODES` | *(vide)* | **Roue de secours** : liste ordonnée de nœuds `wss://` séparés par des virgules. Lue au **premier démarrage** seulement, puis gérée depuis `/admin/nodes`. |
| `RPC_PROBE_TIMEOUT` | `3` | Délai maximal (s) de la sonde de joignabilité d'un nœud. |
| `RPC_URL` | `ws://127.0.0.1:9944` | URL RPC unique. **Vide en Ğ1 mainnet** (la roue de secours prend la main) ; `ws://127.0.0.1:9944` = pont local en ĞTest. |
| `RPC_BRIDGE_TARGET_HOST` | `duniter-gtest` | Nœud cible du pont RPC interne (ĞTest). |
| `RPC_BRIDGE_TARGET_PORT` | `9944` | Port RPC du nœud. |
| `EXECUTION_MODE` | `dry_run` | `dry_run` (simulation) ou `live` (virements réels). |
| `SCHEDULE_HOUR` | `8` | Heure du passage quotidien du planificateur. |
| `TZ` | `Europe/Paris` | Fuseau du conteneur. |

### Envoi des virements

| Variable | Défaut | Rôle |
|---|---|---|
| `TRANSFER_BACKEND` | `cli` | `cli` (Ğ1cli, libellé **hors** chaîne) ou `native` (lot atomique, libellé **inscrit on-chain**). |
| `SS58_FORMAT` | `4450` | Préfixe SS58 de Ğ1. **Ne pas modifier** : le défaut 42 produirait de fausses adresses. |
| `REMARK_MAX_BYTES` | `256` | Taille maximale du mémo on-chain (le libellé est tronqué au-delà). |
| `SUBSTRATE_ERA_PERIOD` | `64` | Validité de la signature, en blocs (≈ 10 min). |
| `DRY_RUN_PREFLIGHT` | `0` | `1` = en `dry_run`, valider la signature auprès du nœud **sans diffuser**. |

### Secrets et stockage

| Variable | Défaut | Rôle |
|---|---|---|
| `MASTER_KEY` | — (**obligatoire**) | Clé maîtresse (HKDF → chiffrement des seeds + signature des sessions). |
| `G1_DATA_DIR` | — (**obligatoire**) | Répertoire hôte de `app.db` (chemin absolu). |

### Publication

| Variable | Défaut | Rôle |
|---|---|---|
| `BASE_PATH` | *(vide)* | Préfixe public (ex. `/virements`) ; l'application fonctionne avec ou sans. |
| `PUBLIC_BASE_URL` | *(vide)* | URL absolue utilisée dans les liens des courriels. |

### Comptes et courriel

| Variable | Défaut | Rôle |
|---|---|---|
| `ADMIN_USERNAME` | *(vide)* | Identifiant du compte administrateur créé au premier démarrage. |
| `ADMIN_PASSWORD` | *(vide)* | Mot de passe associé (utilisé sans être journalisé). |
| `SMTP_HOST` / `SMTP_PORT` | *(vide)* / `465` | Serveur d'envoi. |
| `SMTP_SECURE` | `true` | `true` = SSL implicite (465) ; `false` = STARTTLS (587). |
| `SMTP_USER` / `SMTP_PASSWORD` | *(vide)* | Identifiants SMTP. |
| `SMTP_FROM` | *(vide)* | Expéditeur affiché (à défaut : `SMTP_USER`). |

### Intégration

| Variable | Défaut | Rôle |
|---|---|---|
| `HA_API_TOKEN` | *(vide)* | Jeton partagé de `/api/ha/state`. **Vide ⇒ accès libre** (à éviter hors loopback). |
| `CSP_FRAME_ANCESTORS` | `http://localhost:8123` | Origines autorisées à encadrer l'interface. À ajouter au bloc `environment:` du compose si nécessaire. |

---

## Exploitation

### Outils d'administration (`app/manage.py`, dans le conteneur)

```bash
docker compose exec g1-virements python manage.py list-users
docker compose exec g1-virements python manage.py create-user <identifiant> [admin|user]
docker compose exec g1-virements python manage.py reset-password <identifiant>
```

L'interface d'administration permet en outre :

- **`/admin/users`** — inviter un utilisateur par courriel, le promouvoir ou
  l'activer/désactiver, révoquer une invitation en attente ;
- **`/admin/nodes`** — voir le **nœud RPC actif**, tester tous les nœuds, en
  ajouter (testé immédiatement à l'ajout), en retirer, les activer/désactiver et
  les **réordonner**. L'ordre de la liste est l'ordre d'essai.

### Supervision

| Point d'accès | Contenu |
|---|---|
| `GET /healthz` | Sonde de santé (utilisée par le `healthcheck` Compose). |
| `GET /api/system` | Version, réseau, mode, état du planificateur, prochain passage, **nœud RPC actif** (`active_node`) et état de la liste (`nodes`). |
| `GET /api/ha/state` | État consolidé pour Home Assistant (jeton requis). |

### Sauvegardes

À sauvegarder **ensemble** :

- le répertoire `G1_DATA_DIR` (`app.db`, `app.db-wal`, `app.db-shm`) ;
- le fichier `.env`, **en particulier `MASTER_KEY`**.

> ⚠️ Une sauvegarde de la base **sans** `MASTER_KEY` est inexploitable : les seeds
> des portefeuilles resteraient chiffrés à jamais. Conservez la clé dans un
> gestionnaire de mots de passe ou un coffre hors ligne.
>
> Pour une copie cohérente d'une base SQLite en service, préférez
> `sqlite3 app.db ".backup 'sauvegarde.db'"` à une copie de fichiers à chaud.

### Journaux

```bash
docker compose logs -f g1-virements
```

---

## Intégration Home Assistant (optionnelle)

1. Définir `HA_API_TOKEN` dans `.env` (valeur aléatoire longue), puis
   `docker compose up -d`.
2. Côté Home Assistant, stocker le même jeton dans `secrets.yaml`
   (`g1_virements_token`) et déclarer des capteurs `rest` avec l'en-tête
   `X-Auth-Token`, `scan_interval: 120` (soldes total et transférable, prochaine
   échéance, virements actifs, dernière exécution, alertes, mode, version).
3. Des automatisations peuvent notifier avant une échéance non couverte, à
   chaque nouvelle exécution, ou en cas de service injoignable.
4. Pour encadrer l'interface dans un tableau de bord, ajoutez
   `CSP_FRAME_ANCESTORS` au bloc `environment:` du compose avec les origines de
   votre Home Assistant.

Sans jeton valide, `/api/ha/state` répond `401`.

---

## Sécurité — bonnes pratiques

1. **`EXECUTION_MODE=dry_run` par défaut.** Ne passez en `live` qu'après avoir
   validé vos virements en simulation, et vérifiez le bandeau de mode affiché
   dans l'interface avant toute manipulation.
2. **Protégez `MASTER_KEY`.** Perte = perte définitive des portefeuilles ; fuite
   = compromission de tous les seeds chiffrés. Générez-la aléatoirement
   (`secrets.token_urlsafe(48)`), ne la réutilisez jamais entre environnements.
3. **`.env` en `chmod 600`, jamais versionné.** Le `.gitignore` fourni l'exclut
   explicitement, ainsi que la base `data/` et toutes les sauvegardes.
4. **Exposez le service derrière un reverse proxy HTTPS** (Tailscale Funnel,
   Caddy, nginx…). Le conteneur ne publie son port que sur `127.0.0.1` : ne le
   basculez pas sur `0.0.0.0` sans TLS devant.
5. **Sessions et CSRF** : cookie `HttpOnly` + `Secure` + `SameSite=Lax` (12 h),
   jeton CSRF vérifié sur chaque POST authentifié, anti-bruteforce et limitation
   de débit actifs.
6. **Les seeds ne transitent jamais par la ligne de commande** : ils sont écrits
   dans un pseudo-terminal dédié (`pty`), écho désactivé.
7. **Les secrets ne sont jamais journalisés.** `mailer.config()` renvoie le mot
   de passe SMTP : ne journalisez jamais son résultat (utilisez
   `mailer.describe()`, sans secret).
8. **Limitez le nombre d'administrateurs** et désactivez les comptes inactifs.
9. **Chaque utilisateur peut exporter son seed** après ressaisie de son mot de
   passe : dites-leur de conserver cette sauvegarde, elle permet de reprendre la
   main indépendamment du service.
10. **Sauvegardez base et clé ensemble** (cf. [Sauvegardes](#sauvegardes)).

---

## Limites connues

- **Le runtime Ğ1cli est figé à la compilation** : un binaire ĞTest ne sait pas
  opérer sur Ğ1 mainnet, et inversement. D'où deux binaires embarqués, choisis
  par `G1_NETWORK`.
- **Build ĞTest `0.6.1`** : pas de `--comment` (libellé non inscrit on-chain),
  pas de `--dry-run` natif, et `--network` / `--url` sont mutuellement exclusifs.
  Le build **Ğ1 `1.0.0-RC2`** accepte les deux ; le service n'utilise que `-u`,
  seule forme compatible avec les deux builds.
- **`g1cli` n'a aucun repli** entre ses endpoints publics intégrés : `-n g1` seul
  échoue si le *premier* d'entre eux est injoignable. C'est exactement ce que la
  roue de secours (`RPC_NODES` + `/admin/nodes`) compense.
- **Les nœuds publics ne sont pas sous votre contrôle** : ils peuvent disparaître
  ou être en maintenance. Gardez au moins **deux ou trois** entrées dans la liste.
- **Le solde relu n'est pas immédiatement à jour** après un virement : mesuré le
  17/12/2026, la relecture via Ğ1cli affichait encore l'**ancien solde ~15 s**
  après l'inclusion, alors que les **événements du bloc** prouvaient déjà le
  transfert. Ne concluez jamais à un échec sur une seule relecture immédiate.
- **Ğ1cli ne renvoie pas de hash de transaction** (backend `cli`) : la traçabilité
  repose alors sur le solde et le nonce (`system_accountNextIndex`). Le backend
  `native`, lui, renvoie un vrai hash, conservé dans `executions.tx_hash`.
- **Dépôt existentiel = 1,00 Ğ** : vers un compte jamais crédité, le montant doit
  être ≥ 1,00 Ğ, sinon le runtime rejette la transaction (statut
  `below_deposit`).
- **SQLite, un seul processus** : conçu pour un déploiement mono-instance
  (uvicorn sans `--workers`). Les compteurs d'anti-bruteforce sont en mémoire.
- **Pas d'authentification à deux facteurs ni de multi-signature.**
- **Aucun `--comment`** : `G1CLI_COMMENT` doit rester à `0` — les binaires
  embarqués ne connaissent pas cette option. Pour inscrire un libellé on-chain,
  utilisez le backend `native`.
- **Un mémo on-chain est public et permanent** : le libellé du virement est écrit
  dans la chaîne et lisible par tous (Ğecko, explorateurs). Le runtime n'expose
  aucune constante `MaxRemarkLength` : le libellé est donc **tronqué** à
  `REMARK_MAX_BYTES` par précaution.
- **Le backend `native` alourdit l'image d'environ 80 Mo** (`substrate-interface`
  et ses dépendances compilées : `smoldot-light`, `py-ed25519-zebra-bindings`,
  `py-sr25519-bindings`, `scalecodec`…). Mesuré : ~371 Mo → **452 Mo**.
- **Le hash d'extrinsèque se calcule avec le préfixe de longueur** (`blake2_256`
  des octets tels qu'ils figurent dans le bloc) — utile pour tout outillage de
  vérification.

---

## Binaires Ğ1cli

Les deux exécutables de `vendor/` sont **fournis** et leur empreinte SHA-256 est
**vérifiée pendant le build** ; le build échoue si l'un d'eux est altéré. Le
binaire réellement exécuté est choisi à l'exécution d'après `G1_NETWORK`.

| Réseau | Fichier | Version | SHA-256 (tronqué) |
|---|---|---|---|
| ĞTest (défaut) | `vendor/g1cli-gtest-0.6.1` | `gcli 0.6.1` | `1c70ea20…b63b6f` |
| Ğ1 mainnet | `vendor/g1cli-g1-1.0.0-RC2` | `g1cli 1.0.0-RC2` | `98623369…39dea4f` |

Provenance exacte, empreintes complètes et procédure de reconstruction par
compilation : [`BINAIRES.md`](BINAIRES.md).

---

## Licence

[MIT](LICENSE) © 2026 **Fredlassave**.

Les binaires de `vendor/` proviennent du projet
[Ğ1cli](https://git.duniter.org/clients/rust/g1cli) et sont distribués sous
licence **AGPL-3.0-only** : ils ne sont pas couverts par la licence MIT.
