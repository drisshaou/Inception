MAKEFLAGS += --no-print-directory

ENV_FILE = srcs/.env

ifneq (,$(shell test -f ${ENV_FILE} && echo OK))
$(shell sed -i 's|^PWD=.*|PWD=$(shell pwd)|' ${ENV_FILE})
include ${ENV_FILE}
export $(shell sed -n 's/^\([^#=]\+\)=.*/\1/p' ${ENV_FILE})
HASH=$(shell htpasswd -nbB admin '${ADMIN_PASSWORD}' | cut -d ":" -f 2 | sed 's|\$$|\$$$$|g')
$(shell sed -i 's|^BCRYPT_HASH_PASSWORD=.*|BCRYPT_HASH_PASSWORD=${HASH}|' ${ENV_FILE})
else
$(error 🚨 ${ENV_FILE} not found.)
endif



# all: build up

all: up

bonus:
	@if docker ps --format '{{.Names}}' | grep -q '^nginx$$' \
			&& docker ps --format '{{.Names}}' | grep -q '^wordpress$$' \
			&& docker ps --format '{{.Names}}' | grep -q '^mariadb$$'; then \
		sed -i 's|^HAS_BONUS=.*|HAS_BONUS=true|' srcs/.env; \
		mkdir -p /home/${LOGIN}/data/redis; \
		mkdir -p /home/${LOGIN}/data/portainer; \
		docker compose -f ${COMPOSE_FILE_PATH} build static_site ftp adminer redis portainer; \
		docker compose -f ${COMPOSE_FILE_PATH} up -d static_site ftp adminer redis portainer; \
		$(MAKE) enable-redis; \
	else \
		echo "Mandatory part not found, need make before."; \
	fi

enable-redis:
	@i=0;
	@until docker exec wordpress wp core is-installed --path=/var/www/html --allow-root >/dev/null 2>&1 || [ $$i -ge 30 ]; do \
		sleep 2; i=$$((i+1)); \
	done
	@if docker ps --format '{{.Names}}' | grep -q '^wordpress$$' && \
			docker ps --format '{{.Names}}' | grep -q '^redis$$'; then \
		if ! docker exec wordpress wp plugin is-active redis-cache --path=/var/www/html --allow-root; then \
			docker exec wordpress wp plugin activate redis-cache --path=/var/www/html --allow-root; \
			docker exec wordpress wp redis enable --path=/var/www/html --allow-root; \
		fi \
	fi

config:
    # Validate and view final docker-compose config
	@docker compose -f ${COMPOSE_FILE_PATH} config

private volumes-dir:
    # Create main data folder if it doesn't exist
	@mkdir -p /home/${LOGIN}/data
    # Create html folder
	@mkdir -p /home/${LOGIN}/data/html
    # Create mariadb volume folder
	@mkdir -p /home/${LOGIN}/data/mariadb
    # Create bonus directories
	@if [ "${HAS_BONUS}" = "true" ]; then \
		mkdir -p /home/${LOGIN}/data/redis; \
		mkdir -p /home/${LOGIN}/data/portainer; \
	fi

# private build:
#     # Create main data folder if it doesn't exist
# 	@mkdir -p /home/${LOGIN}/data
#     # Create html folder
# 	@mkdir -p /home/${LOGIN}/data/html
#     # Create mariadb volume folder
# 	@mkdir -p /home/${LOGIN}/data/mariadb
#     # Build nginx mariadb wordpress
# 	@docker compose -f ${COMPOSE_FILE_PATH} build nginx mariadb wordpress

up: volumes-dir
    # Start static_site container in detached mode
	@if [ "${HAS_BONUS}" = "true" ]; then \
		docker compose -f ${COMPOSE_FILE_PATH} up --build -d redis; \
		docker compose -f ${COMPOSE_FILE_PATH} up --build -d static_site; \
		docker compose -f ${COMPOSE_FILE_PATH} up --build -d ftp; \
		docker compose -f ${COMPOSE_FILE_PATH} up --build -d adminer; \
		docker compose -f ${COMPOSE_FILE_PATH} up --build -d portainer; \
	fi
	@sudo sed -i '\|^1.*.42.fr$$|d' /etc/hosts
    # Start others containers in detached mode
	@docker compose -f ${COMPOSE_FILE_PATH} up -d --build mariadb wordpress nginx
    # Map nginx container IP to ${LOGIN}.42.fr in /etc/hosts
	@if docker ps -a --format '{{.Names}}' | grep -q '^nginx$$'; then \
		( ( docker inspect --format='{{range.NetworkSettings.Networks}}{{.IPAddress}}{{end}}' nginx | xargs echo -n ) && ( echo "	${LOGIN}.42.fr" ) ) | sudo tee -a /etc/hosts > /dev/null; \
	fi
    # Remove dangling images
	@docker image prune -af

down:
    # Stop and remove containers, network
	@docker compose -f ${COMPOSE_FILE_PATH} down
    # Clean host mapping for ${LOGIN}.42.fr
	@sudo sed -i '\|^1.*.42.fr$$|d' /etc/hosts

start:
    # Start existing stopped containers
	@docker compose -f ${COMPOSE_FILE_PATH} start

stop:
    # Stop running containers without removing them
	@docker compose -f ${COMPOSE_FILE_PATH} stop

clean: down

fclean:
    # Remove containers, volumes, and images
	@docker compose -f ${COMPOSE_FILE_PATH} down --volumes --rmi all
    # Force system-wide cleanup (dangling images, containers, volumes)
	@docker system prune --all --force --volumes
    # Remove all local data folders
	@sudo rm -rf /home/${LOGIN}/data
    # Restore HAS_BONUS .env variable
	@sed -i 's|^HAS_BONUS=.*|HAS_BONUS=false|' srcs/.env


re:
	$(MAKE) fclean
	$(MAKE) all

.PHONY: all bonus config build up down start stop clean fclean re
