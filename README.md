# SyncDoc Server

Serveur de synchronisation de fichiers auto-hébergé, dans l'esprit de Dropbox ou Nextcloud, mais minimaliste :
un binaire Go statique de ~15 Mo dans une image Docker `scratch`. Il ne demande ni base de données externe ni
runtime : SQLite est embarqué.

Clients : [sync-doc-windows](../sync-doc-windows) et [sync-doc-android](../sync-doc-android), plus une interface web intégrée.

## Fonctionnalités

- Synchronisation par **flux de changements** (`/api/changes`) avec **long-polling** : les clients sont prévenus
  en moins d'une seconde, sans interroger le serveur en boucle.
- **Détection des conflits** : chaque envoi donne le hash de la version de départ. Si le fichier a changé entre-temps
  sur le serveur, la réponse est `409` et le client garde une « copie en conflit ».
- **Corbeille** : les fichiers supprimés ou écrasés restent dans `data/trash/` pendant 30 jours (réglable).
- **Liens de partage** publics, avec expiration optionnelle.
- **Interface web** : parcourir, envoyer des fichiers ou des dossiers par glisser-déposer, renommer, supprimer, partager.
- Multi-utilisateur, avec une **page d'administration** dans l'interface web : créer, modifier, supprimer des comptes
  et **choisir le dossier** que chacun synchronise. Plusieurs comptes peuvent partager le même dossier.
  Chaque appareil reçoit son propre jeton, et changer le mot de passe révoque tous les appareils.
- Les fichiers sont stockés **tels quels** sur le disque (`data/files/<dossier>/…`), sans format propriétaire.
  Une simple copie de `data/` suffit pour la sauvegarde.

## Démarrage rapide

```sh
cp .env.example .env          # puis choisir un mot de passe admin
docker compose up -d --build
```

Ouvrez ensuite http://localhost:8080 et connectez-vous avec le compte admin.

### HTTPS

En production, le serveur doit être placé derrière HTTPS. Le `docker-compose.yml` fournit un Caddy prêt à l'emploi,
qui obtient automatiquement un certificat Let's Encrypt :

```sh
# dans .env : SYNCDOC_DOMAIN=cloud.exemple.fr  et  SYNCDOC_BASE_URL=https://cloud.exemple.fr
docker compose --profile https up -d --build
```

Derrière un autre reverse proxy (nginx, Traefik…), il faut désactiver la limite de taille des requêtes
(`client_max_body_size 0;`) et le buffering, et laisser un timeout de lecture d'au moins 130 s pour le long-polling.

## Utilisateurs et dossiers

Chaque compte synchronise un **dossier racine**, un sous-dossier direct de `data/files/`. Par défaut c'est un dossier
au nom de l'utilisateur, mais un administrateur peut en choisir un autre :

- un dossier **partagé** : plusieurs comptes qui ont le même dossier voient et modifient les mêmes fichiers,
  chacun avec son mot de passe et ses appareils (par exemple `famille` pour toute la maison) ;
- un dossier **existant** : des fichiers copiés à la main dans `data/files/<dossier>/` (ou restaurés depuis une
  sauvegarde) sont indexés automatiquement, puis synchronisés.

Le plus simple est la page **👥 Utilisateurs** de l'interface web, visible des administrateurs : création, mot de passe,
droits d'administration, suppression, et choix du dossier dans la liste de ceux qui existent sur le serveur (ou un nouveau).

Quand on change le dossier d'un compte, ses appareils le détectent et refont une synchronisation complète vers le
nouveau dossier. Leurs fichiers locaux y sont **fusionnés** (rien n'est supprimé, les différences deviennent des copies
en conflit). L'ancien dossier reste intact sur le serveur.

En ligne de commande :

```sh
docker exec -it syncdoc /syncdoc-server user add bob                  # demande le mot de passe
docker exec -it syncdoc /syncdoc-server user add carol --root famille # dossier partagé
docker exec -it syncdoc /syncdoc-server user add dave --admin
docker exec -it syncdoc /syncdoc-server user root bob famille         # change le dossier de bob
docker exec -it syncdoc /syncdoc-server user passwd bob
docker exec -it syncdoc /syncdoc-server user list
docker exec -it syncdoc /syncdoc-server user del bob                  # les fichiers restent sur le disque
```

Les bases créées par une version précédente sont migrées au démarrage : chaque compte garde son dossier
`data/files/<utilisateur>/`.

## Configuration (variables d'environnement)

| Variable | Défaut | Rôle |
|---|---|---|
| `SYNCDOC_DATA` | `/data` | Dossier des données (base, fichiers, corbeille) |
| `SYNCDOC_ADDR` | `:8080` | Adresse d'écoute |
| `SYNCDOC_BASE_URL` | *(déduite)* | URL publique, utilisée dans les liens de partage |
| `SYNCDOC_ADMIN_USER` / `SYNCDOC_ADMIN_PASSWORD` | | Compte créé au premier démarrage s'il n'existe aucun utilisateur |
| `SYNCDOC_TRASH_DAYS` | `30` | Durée de conservation dans la corbeille (`0` = suppression immédiate) |
| `SYNCDOC_MAX_UPLOAD_MB` | `0` | Taille maximale d'un fichier (`0` = illimitée) |
| `SYNCDOC_LOG_REQUESTS` | | `1` pour journaliser chaque requête |

## Organisation des données

```
data/
  syncdoc.db                 index SQLite (utilisateurs, jetons, métadonnées, partages)
  files/<dossier>/...        les fichiers, en clair (un dossier par compte ou partagé)
  trash/<dossier>/<date>/...
  tmp/                       envois en cours
```

Pour restaurer un fichier, copiez-le depuis `trash/` vers un dossier synchronisé sur un client, ou envoyez-le par l'interface web.

## API

L'authentification se fait avec `Authorization: Bearer <jeton>`, le jeton étant obtenu par `POST /api/login`.
Les chemins sont relatifs au dossier racine de l'utilisateur, séparés par `/`, et chaque segment est encodé en URL.
`mtime` est exprimé en millisecondes Unix et `hash` est le SHA-256 du contenu, en hexadécimal.

| Méthode | Route | Description |
|---|---|---|
| `POST` | `/api/login` | `{username, password, device}` → `{token}` |
| `POST` | `/api/logout` | Révoque le jeton courant |
| `GET` | `/api/me` | Utilisateur, dossier racine (`root`), nombre de fichiers, octets utilisés |
| `GET` | `/api/changes?since=N&wait=S` | Entrées modifiées après la séquence `N`, triées. Attend jusqu'à `S` s (max 120) s'il n'y a rien. Réponse `{cursor, more, reset, changes:[Entry]}`. Si le dossier du compte a changé, la réponse est `{reset:true, rootChanged:true, root}` jusqu'à ce que l'appareil reparte de `since=0` |
| `GET` | `/api/list?path=P` | Enfants directs d'un dossier |
| `GET` | `/api/files/P` | Télécharge (gère `Range` ; en-têtes `ETag` et `X-Content-Hash`). `?dl=1` force le téléchargement |
| `PUT` | `/api/files/P?mtime=M&base=H` | Envoie le corps de la requête. `base` absent : écrase sans condition. `base=` vide : le fichier ne doit pas exister. `base=<hash>` : la version serveur doit avoir ce hash, sinon `409 {current}`. En-tête `X-Content-Hash` optionnel pour vérifier l'intégrité |
| `DELETE` | `/api/files/P?base=H` | Supprime un fichier ou un dossier (récursif). `409` si `base` ne correspond pas |
| `POST` | `/api/mkdir` | `{path}`, crée aussi les parents |
| `POST` | `/api/move` | `{from, to}`, pour un fichier ou un dossier |
| `GET` `POST` `DELETE` | `/api/shares[/token]` | Liens de partage `{path, days}` |
| `GET` | `/s/<token>` | Téléchargement public d'un lien de partage |
| `GET` `POST` | `/api/admin/users` | *(admin)* Liste des comptes / création `{username, password, admin, root}` |
| `PATCH` `DELETE` | `/api/admin/users/<nom>` | *(admin)* Modification `{password?, admin?, root?}` / suppression |
| `GET` | `/api/admin/folders` | *(admin)* Dossiers racines disponibles, avec leurs utilisateurs et leur taille |
| `GET` | `/healthz` | Sonde de santé |

Le format d'une entrée `Entry` est `{path, dir, size, mtime, hash, deleted, seq}`.

Chaque modification reçoit un numéro de séquence croissant, et un client n'a qu'à mémoriser le dernier `cursor` reçu.
Lors d'un déplacement, les créations sont émises **avant** les suppressions. Un client peut donc copier le fichier
local encore présent au lieu de le retélécharger.

## Développement

```sh
go test ./...                    # tests d'intégration de l'API
SYNCDOC_DATA=./data SYNCDOC_ADMIN_USER=admin SYNCDOC_ADMIN_PASSWORD=password123 go run .
```

Sans Go installé, Docker suffit :

```sh
docker run --rm -v "$PWD:/src" -w /src golang:1.26-alpine go test ./...
```
