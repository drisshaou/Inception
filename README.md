*This project has been created as part of the 42 curriculum by drhaouha.*

# Inception

## Description

System administration project centered on Docker. The goal is to set up a small multi-service infrastructure inside a personal virtual machine, orchestrated entirely with `docker-compose`. Each service runs in its own dedicated container built from scratch — no pre-made images from DockerHub allowed (except base Alpine/Debian).

The infrastructure exposes a WordPress site over HTTPS, with NGINX as the sole entry point (port 443, TLSv1.2/1.3), backed by a MariaDB database. All data is persisted via Docker named volumes stored on the host at `/home/drhaouha/data`.

### Architecture

```
WWW (port 443)
      │
  [NGINX] ──────────── TLSv1.2/1.3
      │
  [WordPress + php-fpm] (port 9000)
      │
  [MariaDB] (port 3306)
      │          │
   [volume:db]  [volume:wordpress]
```

### Design Choices

| Topic | Choice | Rationale |
|-------|--------|-----------|
| **VM vs Docker** | Docker | Lighter than a full VM — shares the host kernel, faster startup, easier to reproduce |
| **Secrets vs Env Variables** | `.env` file (gitignored) | Single source of truth for all credentials; Docker secrets add complexity without benefit at this scale |
| **Docker Network vs Host Network** | Docker bridge network | Isolates containers from the host; `network: host` and `--link` are explicitly forbidden |
| **Named Volumes vs Bind Mounts** | Named volumes | Managed by Docker, portable, and required by the subject for WordPress and DB data |

## Instructions

### Prerequisites

- A Linux virtual machine with Docker and Docker Compose installed
- `make` available
- Domain `drhaouha.42.fr` pointing to your local IP (add to `/etc/hosts`)

### Setup

```bash
# Clone the repository
git clone <repo_url>
cd inception

# Create the environment file (never commit this)
cp srcs/.env.example srcs/.env
# Edit srcs/.env with your values
```

The `.env` file at `srcs/.env` holds all configuration — database credentials, WordPress users, Redis password, FTP credentials, and domain name. It must be present before running `make` and must **never** be committed to git.

Example variables:

```env
LOGIN=drhaouha
DOMAIN_NAME=drhaouha.42.fr
MYSQL_HOST=mariadb
MYSQL_ROOT_PASSWORD=...
MYSQL_USER=...
MYSQL_PASSWORD=...
WORDPRESS_ADMIN=...
WORDPRESS_AUTHOR=...
REDIS_PASSWORD=...
FTP_USER=...
FTP_PASSWORD=...
```

### Build and run

```bash
make        # builds mandatory images and starts all containers (nginx, wordpress, mariadb)
make bonus  # builds and starts all services including bonus (docker compose profile: bonus)
make down   # stops and removes containers
make clean  # stops containers and removes volumes
make re     # full rebuild (mandatory only)
```

### Access

- WordPress site: `https://drhaouha.42.fr`
- WordPress admin: `https://drhaouha.42.fr/wp-admin`

## Directory Structure

```
.
├── Makefile
└── srcs/
    ├── docker-compose.yml
    ├── .env
    └── requirements/
        ├── nginx/
        │   ├── Dockerfile
        │   └── conf/
        ├── wordpress/
        │   ├── Dockerfile
        │   └── tools/
        ├── mariadb/
        │   ├── Dockerfile
        │   └── tools/
        └── bonus/
```

## Rules

- Containers built from penultimate stable Alpine or Debian only
- One `Dockerfile` per service, called via `docker-compose.yml`
- No ready-made images, no DockerHub pulls (Alpine/Debian excepted)
- No `network: host`, no `--link`, no `links:`
- No infinite loop entrypoints (`tail -f`, `sleep infinity`, `while true`, bare `bash`)
- No hardcoded passwords in Dockerfiles — use environment variables and secrets
- No `latest` tag
- NGINX is the only entrypoint — port 443 only
- WordPress DB must have two users; administrator username must not contain `admin` or `administrator`
- All credentials, API keys, and passwords must be gitignored

## Bonus

All bonus services use the `bonus` docker compose profile and are started with `make bonus`.

| Service | Container | Port | Description |
|---------|-----------|------|-------------|
| Redis cache | `redis` | — | Object cache for WordPress via `redis-server`; config mounted from `redis_volume` |
| FTP server | `ftp` | 21, 30000–30009 | vsftpd container pointing to the WordPress `html_volume` |
| Static site | `static_site` | 3000 | Node.js app served with `npm start`; source bind-mounted from `srcs/requirements/bonus/static_site/app` |
| Adminer | `adminer` | 8081 | Database management UI — `php -S [::]:8081` |
| Portainer | `portainer` | 9443 | Docker management UI; mounts `/var/run/docker.sock` and `portainer_volume` |

## Resources

- [Docker documentation](https://docs.docker.com/)
- [Docker Compose reference](https://docs.docker.com/compose/compose-file/)
- [NGINX — SSL/TLS configuration](https://nginx.org/en/docs/http/configuring_https_servers.html)
- [WordPress CLI (WP-CLI)](https://wp-cli.org/)
- [MariaDB Docker setup](https://mariadb.com/kb/en/installing-and-using-mariadb-via-docker/)
- [php-fpm configuration](https://www.php.net/manual/en/install.fpm.configuration.php)
- [PID 1 and init in containers — tini](https://github.com/krallin/tini)
- [Docker secrets overview](https://docs.docker.com/engine/swarm/secrets/)

---

## Docker Command Reference

### Image Management

```bash
docker pull <image>          # Download an image from Docker Hub
docker build -t <name> <path> # Build an image from a Dockerfile
docker images                # List all local images
docker rmi <image>           # Remove an image
```

### Container Management

```bash
docker run -d -p 8080:80 <image>         # Run detached with port mapping
docker run -it --rm <image> /bin/sh      # Run interactive with auto-remove
docker ps                                # List running containers
docker ps -a                             # List all containers (including stopped)
docker stop <container>                  # Stop a running container
docker start <container>                 # Start an existing stopped container
docker restart <container>               # Restart a container
docker rm <container>                    # Remove a container (must be stopped, or use -f)
docker exec -it <container> bash         # Open a shell inside a running container
docker exec -it <container> ps -ef       # Check processes (useful to verify PID 1)
```

### Volumes & Networks

```bash
docker volume ls                  # List volumes
docker volume rm <volume>         # Remove a volume
docker network ls                 # List networks
docker network inspect <network>  # Show network details
```

### Cleanup

```bash
docker system prune     # Remove stopped containers, unused networks, build cache
docker system prune -a  # Also remove unused images (destructive)
docker volume prune     # Remove unused volumes
```

### Docker Compose

```bash
docker compose up -d    # Start all services in background
docker compose down     # Stop and remove containers, networks, volumes
docker compose build    # Rebuild images defined in docker-compose.yml
docker compose ps       # List containers managed by compose
```

---

## Redis Inspection (Bonus)

Connect to the Redis CLI:

```bash
redis-cli -h redis -a "your_password"
```

```bash
KEYS *              # List all cached keys (avoid in production at scale)
KEYS wp:*           # List keys with WordPress prefix
DBSIZE              # Total number of keys in the database
TYPE <key>          # Show the type of a key's value

GET <key>           # Read a string key
HGETALL <key>       # Read a hash key
SMEMBERS <key>      # Read a set key
LRANGE <key> 0 -1   # Read a list key

TTL <key>           # Time to live before expiration (seconds)
INFO memory         # Global memory usage
MEMORY USAGE <key>  # Memory used by a specific key (Redis 4.0+)
INFO stats          # Cache statistics (hits, misses, connections)
INFO stats | grep keyspace_hits    # Cache hit count
INFO stats | grep keyspace_misses  # Cache miss count
```

Inspect WordPress post data in Redis:

```bash
KEYS *post*        # Search for post-related keys
KEYS *wp:posts*
GET wp:post:<id>   # Read a specific post object
```

Verify WordPress object cache status via WP-CLI:

```bash
wp redis status --allow-root
```
