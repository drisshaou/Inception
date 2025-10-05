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


all: up

bonus:
	@sed -i 's|^PROFIL=.*|PROFIL=bonus|' ${ENV_FILE}
	@$(MAKE) up

enable-redis:
	@i=0; \
	while ! docker exec redis redis-cli ping >/dev/null 2>&1 && [ "$$i" -lt 30 ]; do \
		echo "Waiting for Redis... [$$i]"; \
		sleep 2; i=$$((i+1)); \
	done; \
	if [ "$$i" -ne 30 ]; then \
		j=0; \
		while ! docker exec wordpress wp core is-installed --allow-root --path=/var/www/html >/dev/null 2>&1 && [ "$$j" -lt 30 ]; do \
			echo "Waiting for WordPress... [$$j]"; \
			sleep 2; j=$$((j+1)); \
		done; \
		j=0; \
		while ! docker exec wordpress wp plugin is-installed redis-cache --allow-root --path=/var/www/html >/dev/null 2>&1 && [ "$$j" -lt 30 ]; do \
			echo "Waiting for redis-cache plugin... [$$j]"; \
			sleep 2; j=$$((j+1)); \
		done; \
		sleep 3; \
		echo "Ensuring Redis plugin is active..."; \
		docker exec wordpress wp plugin is-active redis-cache --allow-root --path=/var/www/html \
			|| docker exec wordpress wp plugin activate redis-cache --allow-root --path=/var/www/html; \
		docker exec wordpress wp redis enable --allow-root --path=/var/www/html; \
		echo "Redis object cache status:"; \
		docker exec wordpress wp redis status --allow-root --path=/var/www/html; \
	fi

config:
    # Validate and view final docker-compose config
	@docker compose -f ${COMPOSE_FILE_PATH} --profile ${PROFIL} config

private volumes-dir:
    # Create main data folder if it doesn't exist
	@mkdir -p /home/${LOGIN}/data
    # Create html folder
	@mkdir -p /home/${LOGIN}/data/html
    # Create mariadb volume folder
	@mkdir -p /home/${LOGIN}/data/mariadb
    # Create bonus directories
	@if [ "${PROFIL}" = "bonus" ]; then \
		mkdir -p /home/${LOGIN}/data/redis; \
		mkdir -p /home/${LOGIN}/data/portainer; \
	fi

up: volumes-dir
    # Start all containers default/bonus in detached mode
	@docker compose -f ${COMPOSE_FILE_PATH} --profile ${PROFIL} up --build -d
    # Enable redis in wordpress container
	@if [ "${PROFIL}" = "bonus" ]; then \
		$(MAKE) enable-redis; \
	fi

    # Remove mapping
	@sudo sed -i '\|^1.*.42.fr$$|d' /etc/hosts
    # Wating for nginx
	@i=0; while ! docker ps -a --format '{{.Names}}' | grep -q '^nginx$$' && [ "$$i" -lt 30 ]; do \
		sleep 2; i=$$((i+1)); \
	done
    # Map nginx container IP to ${LOGIN}.42.fr in /etc/hosts
	@if docker ps -a --format '{{.Names}}' | grep -q '^nginx$$'; then \
		( ( docker inspect --format='{{range.NetworkSettings.Networks}}{{.IPAddress}}{{end}}' nginx | xargs echo -n ) && ( echo "	${LOGIN}.42.fr" ) ) | sudo tee -a /etc/hosts > /dev/null; \
	else \
		echo "nginx not found!"; \
	fi
    # Remove dangling images
	@docker image prune -af

down:
    # Stop and remove containers, network
	@docker compose -f ${COMPOSE_FILE_PATH} --profile ${PROFIL} down
    # Clean host mapping for ${LOGIN}.42.fr
	@sudo sed -i '\|^1.*.42.fr$$|d' /etc/hosts

start:
    # Start existing stopped containers
	@docker compose -f ${COMPOSE_FILE_PATH} --profile ${PROFIL} start

stop:
    # Stop running containers without removing them
	@docker compose -f ${COMPOSE_FILE_PATH} --profile ${PROFIL} stop

clean:
	@$(MAKE) down

fclean: clean
    # Remove containers, volumes, and images
	@docker compose -f ${COMPOSE_FILE_PATH} --profile ${PROFIL} down --volumes --rmi all
    # Force system-wide cleanup (dangling images, containers, volumes)
	@docker system prune --all --force --volumes
    # Remove all local data folders
	@sudo rm -rf /home/${LOGIN}/data
    # Restore PROFIL .env variable
	@sed -i 's|^PROFIL=.*|PROFIL=default|' ${ENV_FILE}

re:
	@$(MAKE) fclean
	@$(MAKE) all

.PHONY: all bonus config build up down start stop clean fclean re
