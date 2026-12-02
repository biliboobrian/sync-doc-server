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
- **Utilisateurs, groupes et droits par dossier** (aucun accès, lecture, lecture et écriture), gérés depuis
  l'interface web. Chaque utilisateur a un dossier personnel privé.
- **Interface web** : parcourir, envoyer des fichiers ou des dossiers par glisser-déposer, renommer, supprimer,
  partager, vue galerie avec miniatures, **visionneuse photo et vidéo** (plein écran, ← →, zoom, glisser sur mobile).
- Chaque appareil reçoit son propre jeton, et changer le mot de passe révoque tous les appareils.
- Les fichiers sont stockés **tels quels** sur le disque (`data/files/…`), sans format propriétaire.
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

## Utilisateurs, groupes et droits

Tout se gère dans l'interface web, avec un compte administrateur :

- **⚙ Administration** : créer ou supprimer des utilisateurs, changer un mot de passe, donner les droits
  d'administrateur, créer des groupes et y ranger les utilisateurs.
- **🛡 Droits**, sur un dossier : qui peut le voir (*Lecture*) ou le modifier (*Lecture et écriture*). On peut viser
  tout le monde, un groupe ou une personne.

Tous les fichiers forment **une seule arborescence**. Voici les règles qui s'y appliquent :

| Qui / quoi | Accès |
|---|---|
| Administrateur | Tout, partout. |
| Utilisateur | Son **dossier personnel** `/<nom>` (créé automatiquement, privé), plus ce que les règles lui donnent. |
| Règle sur un dossier | S'applique à tout son contenu, jusqu'à une règle plus profonde qui la remplace. |
| Plusieurs règles sur le même dossier | Une règle visant la personne l'emporte sur celles de ses groupes (on peut ainsi exclure quelqu'un d'un dossier de groupe). Sinon, c'est la plus permissive qui s'applique. |
| Règle posée sur la racine | N'atteint jamais les dossiers personnels. |
| Supprimer, renommer ou déplacer un élément | Il faut aussi pouvoir écrire dans le dossier parent : un membre ne peut donc pas supprimer le dossier partagé lui-même. |
| Partage depuis son dossier personnel | Un utilisateur peut partager un sous-dossier de son dossier personnel avec d'autres. |

Les dossiers menant à un dossier partagé apparaissent, mais leur autre contenu reste caché.

Côté clients, un dossier en lecture seule est bien synchronisé, mais :

- une modification locale y est mise de côté sous forme de copie, puis l'original est restauré ;
- une suppression locale y est annulée ;
- un nouveau fichier y reste uniquement local.

Si un droit est retiré, les fichiers concernés disparaissent des appareils, sauf ceux modifiés localement.

En ligne de commande (sans interface) :

```sh
docker exec -it syncdoc /syncdoc-server user add bob           # demande le mot de passe
docker exec -it syncdoc /syncdoc-server user add carol --admin
docker exec -it syncdoc /syncdoc-server user passwd bob
docker exec -it syncdoc /syncdoc-server user list
docker exec -it syncdoc /syncdoc-server user del bob           # son dossier personnel est conservé
```

### Mise à jour depuis la 0.1

En 0.1, chaque utilisateur avait sa propre arborescence. Au premier démarrage de la 0.2, ses fichiers sont rangés
dans son dossier personnel : `Docs/a.txt` devient `<nom>/Docs/a.txt`. Rien n'est déplacé sur le disque.

Les clients 0.2 se mettent à jour seuls. Ils recopient localement les fichiers vers leur nouvel emplacement, sans
les retélécharger. Mettez à jour les clients en même temps que le serveur.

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
  syncdoc.db                 index SQLite (utilisateurs, groupes, droits, jetons, métadonnées, partages)
  files/...                  les fichiers, en clair (files/<utilisateur>/ = dossiers personnels)
  trash/<date>/...           corbeille
  thumbs/                    miniatures des photos (cache, peut être supprimé)
  tmp/                       envois en cours
```

Pour restaurer un fichier, copiez-le depuis `trash/` vers un dossier synchronisé sur un client, ou envoyez-le par l'interface web.

## API

L'authentification se fait avec `Authorization: Bearer <jeton>`, le jeton étant obtenu par `POST /api/login`.
Les chemins partent de la racine commune (`bob/Photos/a.jpg`), sont séparés par `/`, et chaque segment est encodé en URL.
Un chemin invisible pour l'utilisateur répond `404`. Une écriture refusée répond `403`.
`mtime` est exprimé en millisecondes Unix et `hash` est le SHA-256 du contenu, en hexadécimal.

| Méthode | Route | Description |
|---|---|---|
| `POST` | `/api/login` | `{username, password, device}` → `{token}` |
| `POST` | `/api/logout` | Révoque le jeton courant |
| `GET` | `/api/me` | Utilisateur, groupes, droits, fichiers et octets de son dossier personnel |
| `POST` | `/api/password` | `{old, new}` : change son mot de passe (révoque tous ses appareils) |
| `GET` | `/api/changes?since=N&wait=S` | Entrées visibles modifiées après la séquence `N`, triées. Attend jusqu'à `S` s (max 120) s'il n'y a rien. Réponse `{cursor, more, reset, restore, changes:[Entry], admin, perms:[{path, level}]}` |
| `GET` | `/api/list?path=P` | Enfants visibles d'un dossier, avec `access` (`none`/`read`/`write`) et `manage` |
| `GET` | `/api/thumb/P?s=320` | Miniature JPEG d'une photo (jpg, png, gif, webp), orientée selon l'EXIF |
| `GET` | `/api/files/P` | Télécharge (gère `Range` ; en-têtes `ETag` et `X-Content-Hash`). `?dl=1` force le téléchargement |
| `PUT` | `/api/files/P?mtime=M&base=H` | Envoie le corps de la requête. `base` absent : écrase sans condition. `base=` vide : le fichier ne doit pas exister. `base=<hash>` : la version serveur doit avoir ce hash, sinon `409 {current}`. En-tête `X-Content-Hash` optionnel pour vérifier l'intégrité |
| `DELETE` | `/api/files/P?base=H` | Supprime un fichier ou un dossier (récursif). `409` si `base` ne correspond pas |
| `POST` | `/api/mkdir` | `{path}`, crée aussi les parents |
| `POST` | `/api/move` | `{from, to}`, pour un fichier ou un dossier |
| `GET` `POST` `DELETE` | `/api/shares[/token]` | Liens de partage `{path, days}` |
| `GET` | `/s/<token>` | Téléchargement public d'un lien de partage (tant que son créateur a accès au fichier) |
| `GET` | `/api/principals` | Noms des utilisateurs et des groupes (pour partager) |
| `GET` `PUT` | `/api/acl?path=P` / `{path, rules:[{subject, level}]}` | Règles d'un dossier. `subject` vaut `*`, `u:<nom>` ou `g:<groupe>`. Réservé aux admins, et à chacun dans son dossier personnel |
| `GET` `POST` `PATCH` `DELETE` | `/api/admin/users[/nom]` | Administration des utilisateurs `{name, password, admin, groups}` |
| `GET` `POST` `DELETE` | `/api/admin/groups[/nom]` | Administration des groupes |
| `GET` | `/api/admin/rules` | Toutes les règles |
| `GET` | `/healthz` | Sonde de santé |

Le format d'une entrée `Entry` est `{path, dir, size, mtime, hash, deleted, seq}`.

Chaque modification reçoit un numéro de séquence croissant, et un client n'a qu'à mémoriser le dernier `cursor` reçu.
Lors d'un déplacement, les créations sont émises **avant** les suppressions. Un client peut donc copier le fichier
local encore présent au lieu de le retélécharger.

Quand les droits changent, un client dont le `cursor` est antérieur au changement reçoit `reset: true` et un
**instantané complet** de ce qu'il peut voir. Cet instantané contient les entrées présentes et les suppressions
postérieures à son curseur. Ce qui n'y figure plus doit être retiré localement.

`restore: true` signale un serveur restauré depuis une sauvegarde plus ancienne que le client. Ce qui manque doit
alors être renvoyé. `perms` permet au client de savoir à l'avance où il peut écrire.

## Développement

```sh
go test ./...                    # tests d'intégration de l'API
SYNCDOC_DATA=./data SYNCDOC_ADMIN_USER=admin SYNCDOC_ADMIN_PASSWORD=password123 go run .
```

Sans Go installé, Docker suffit :

```sh
docker run --rm -v "$PWD:/src" -w /src golang:1.26-alpine go test ./...
```
