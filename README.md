# INCEPTION:

🚀 Récapitulatif des commandes Docker
🔹 1. Gestion des images

docker pull <image>
→ Télécharge une image depuis Docker Hub (ou un registre privé).
Exemple : docker pull debian:bullseye

docker build -t <nom_image> <chemin>
→ Construit une image à partir d’un Dockerfile.
Exemple : docker build -t nginx ./requirements/nginx

docker images
→ Liste toutes les images présentes localement.

docker rmi <image>
→ Supprime une image.
Exemple : docker rmi nginx

🔹 2. Gestion des conteneurs

docker run <options> <image>
→ Lance un conteneur à partir d’une image.
Options utiles :

-d → détaché (background)

-it → interactif + terminal

--name <nom> → donne un nom au conteneur

-p host:container → mappe un port
Exemple : docker run -d -p 8080:80 nginx
Exemple : docker run -it --rm -e FTP_USER=ftp42 -e FTP_PASSWORD=ftp42! ftp:latest /bin/sh


docker ps
→ Liste les conteneurs en cours d’exécution.

docker ps -a
→ Liste tous les conteneurs (même arrêtés).

docker stop <container>
→ Arrête un conteneur en cours.

docker start <container>
→ Relance un conteneur déjà existant.

docker restart <container>
→ Redémarre un conteneur.

docker rm <container>
→ Supprime un conteneur.
(il faut qu’il soit arrêté avant, sinon -f pour forcer)

docker exec -it <container> <commande>
→ Exécute une commande dans un conteneur en cours.
Exemple : docker exec -it nginx bash
Exemple pour PID : docker exec -it wordpress ps -ef / docker exec -it wordpress ps -aux 

🔹 3. Volumes & Réseaux

docker volume ls
→ Liste les volumes.

docker volume rm <volume>
→ Supprime un volume.

docker network ls
→ Liste les réseaux Docker.

docker network inspect <réseau>
→ Détaille un réseau.

🔹 4. Nettoyage

docker system prune
→ Supprime conteneurs arrêtés + réseaux non utilisés + caches.

docker system prune -a
→ Supprime aussi les images non utilisées (dangereux, ça vide beaucoup).

docker volume prune
→ Supprime les volumes inutilisés.

🔹 5. Avec Docker Compose

docker compose up -d
→ Lance tous les services définis dans docker-compose.yml.

docker compose down
→ Arrête et supprime les conteneurs, réseaux, volumes liés au projet.

docker compose build
→ Reconstruit les images définies dans le docker-compose.yml.

docker compose ps
→ Liste les conteneurs gérés par docker compose.

📌 Résumé rapide

Images = docker pull, docker build, docker images, docker rmi

Conteneurs = docker run, docker ps, docker stop/start/rm, docker exec

Nettoyage = docker system prune, docker volume prune

Compose = docker compose up/down/build









🔎 Commandes utiles pour inspecter le cache Redis avec redis-cli

Connecte-toi d’abord à Redis si besoin :

redis-cli -h redis -a "your_password"

📋 Lister les clés en cache
KEYS *


Liste toutes les clés stockées (⚠️ à éviter en production si trop de données).

🔍 Rechercher des clés avec un pattern
KEYS wp:*


Affiche les clés qui commencent par wp:, souvent le préfixe utilisé par WordPress.

🧠 Connaitre le nombre total de clés
DBSIZE


Donne le nombre total de clés présentes dans la base Redis.

🔄 Afficher les types de valeur associée à une clé
TYPE nom_de_la_clé


Exemple :

TYPE wp:cache:key

📦 Lire le contenu d'une clé

Si la clé est une string :

GET nom_de_la_clé


Si la clé est un hash :

HGETALL nom_de_la_clé


Si la clé est un set :

SMEMBERS nom_de_la_clé


Si la clé est une list :

LRANGE nom_de_la_clé 0 -1

⏳ Vérifier le TTL (temps avant expiration) d'une clé
TTL nom_de_la_clé

🔥 Voir l’espace mémoire utilisé (par clé ou globalement)

Global :

INFO memory


Par clé (en Redis 4.0+ uniquement) :

MEMORY USAGE nom_de_la_clé

⚙️ Infos sur les statistiques du cache Redis
INFO stats


Montre les hits/misses, nombre de connexions, etc.

🎯 Vérifier les hits/misses de cache
INFO stats | grep keyspace_hits
INFO stats | grep keyspace_misses

🧹 Vérifier si l’object cache de WordPress fonctionne

Dans wp-cli, pour être complet :

wp redis status --allow-root



✅ Étapes pour voir les posts (ou données relatives) dans Redis :
1. 📡 Connecte-toi à Redis
redis-cli -h redis -a "your_password"

2. 🔍 Liste les clés en rapport avec les posts
KEYS *post*


Tu peux essayer aussi :

KEYS *wp:posts*
KEYS *wp_post*
KEYS *wp:post*:*  # souvent utilisé pour objets sérialisés

ex.:
KEYS *wp:posts*

3. 📦 Inspecte une clé trouvée

Exemple :

GET wp:post:12345

ex.:
GET Ipu5BmS2LK^wSV1+]~{L!3,Q(LGKn7P]%G8ER3}>[%0:)fzel@i]m?U9C_e^joNCwp:posts:7

ou

HGETALL wp:post:12345