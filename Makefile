MAKEFLAGS += --no-print-directory

ENV_FILE = srcs/.env

ifneq (,$(shell test -f ${ENV_FILE} && echo OK))
include ${ENV_FILE}
export $(shell sed -n 's/^\([^#=]\+\)=.*/\1/p' ${ENV_FILE})
else
$(error 🚨 ${ENV_FILE} not found.)
endif

all: build up

# 		sed -i 's|^USE_FTP=.*|USE_FTP=true|' srcs/.env; \
# 		docker compose -f ${COMPOSE_FILE_PATH} build ftp; \
# 		docker compose -f ${COMPOSE_FILE_PATH} up -d ftp; \
# 		sed -i 's|^USE_ADMINER=.*|USE_ADMINER=true|' srcs/.env; \
# 		docker compose -f ${COMPOSE_FILE_PATH} build adminer; \
# 		docker compose -f ${COMPOSE_FILE_PATH} up -d adminer; \
# 		sed -i 's|^USE_PORTAINER=.*|USE_PORTAINER=true|' srcs/.env; \
# 		mkdir -p /home/${LOGIN}/data/portainer; \
# 		docker compose -f ${COMPOSE_FILE_PATH} build portainer; \
# 		docker compose -f ${COMPOSE_FILE_PATH} up -d portainer; \
# 		sed -i 's|^USE_REDIS=.*|USE_REDIS=true|' srcs/.env; \
# 		mkdir -p /home/${LOGIN}/data/redis; \
# 		docker compose -f ${COMPOSE_FILE_PATH} build redis; \
# 		docker compose -f ${COMPOSE_FILE_PATH} up -d redis; \
# 		$(MAKE) enable-redis; \

# 		mkdir -p /home/${LOGIN}/data/static_site; \

# 		sed -i 's|^USE_STATIC_SITE=.*|USE_STATIC_SITE=true|' srcs/.env; \
# 		docker compose -f ${COMPOSE_FILE_PATH} build static_site; \
# 		docker compose -f ${COMPOSE_FILE_PATH} up -d static_site; \

bonus:
	@if docker ps --format '{{.Names}}' | grep -q '^nginx$$' \
			&& docker ps --format '{{.Names}}' | grep -q '^wordpress$$' \
			&& docker ps --format '{{.Names}}' | grep -q '^mariadb$$'; then \
		sed -i 's|^USE_STATIC_SITE2=.*|USE_STATIC_SITE2=true|' srcs/.env; \
		docker compose -f ${COMPOSE_FILE_PATH} build static_site2; \
		docker compose -f ${COMPOSE_FILE_PATH} up -d static_site2; \
		if ! grep -q "${LOGIN}.portfolio.42.fr" /etc/hosts; then \
			( ( docker inspect --format='{{range.NetworkSettings.Networks}}{{.IPAddress}}{{end}}' static_site2 | xargs echo -n ) && ( echo "	${LOGIN}.portfolio.42.fr" ) ) | sudo tee -a /etc/hosts > /dev/null; \
		fi \
	else \
		echo "Mandatory not found, need make before."; \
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

private build:
    # Create main data folder if it doesn't exist
	@mkdir -p /home/${LOGIN}/data
    # Create html folder
	@mkdir -p /home/${LOGIN}/data/html
    # Create mariadb volume folder
	@mkdir -p /home/${LOGIN}/data/mariadb
    # Build nginx mariadb wordpress
	@docker compose -f ${COMPOSE_FILE_PATH} build nginx mariadb wordpress

up:
    # Start static_site container in detached mode
	@if [ "${USE_STATIC_SITE2}" = "true" ]; then \
		docker compose -f ${COMPOSE_FILE_PATH} up --build -d static_site2; \
	fi
#     # Start static_site container in detached mode
# 	@if [ "${USE_STATIC_SITE}" = "true" ]; then \
# 		docker compose -f ${COMPOSE_FILE_PATH} up --build -d static_site; \
# 	fi
#     # Start ftp container in detached mode
# 	@if [ "${USE_FTP}" = "true" ]; then \
# 		docker compose -f ${COMPOSE_FILE_PATH} up --build -d ftp; \
# 	fi
#     # Start adminer container in detached mode
# 	@if [ "${USE_ADMINER}" = "true" ]; then \
# 		docker compose -f ${COMPOSE_FILE_PATH} up --build -d adminer; \
# 	fi
#     # Start portainer container in detached mode
# 	@if [ "${USE_PORTAINER}" = "true" ]; then \
# 		docker compose -f ${COMPOSE_FILE_PATH} up --build -d portainer; \
# 	fi
#     # Start redis container in detached mode (--build prevent pull)
# 	@if [ "${USE_REDIS}" = "true" ]; then \
# 		docker compose -f ${COMPOSE_FILE_PATH} up --build -d redis; \
# 	fi
	@sudo sed -i '\|^1.*.42.fr$$|d' /etc/hosts
    # Start others containers in detached mode
	@docker compose -f ${COMPOSE_FILE_PATH} up -d --build mariadb wordpress nginx
    # Map nginx container IP to ${LOGIN}.42.fr in /etc/hosts
	@if docker ps -a --format '{{.Names}}' | grep -q '^nginx$$'; then \
		( ( docker inspect --format='{{range.NetworkSettings.Networks}}{{.IPAddress}}{{end}}' nginx | xargs echo -n ) && ( echo "	${LOGIN}.42.fr" ) ) | sudo tee -a /etc/hosts > /dev/null; \
	fi
#     # Map static_site container IP to ${LOGIN}.portfolio.42.fr in /etc/hosts
# 	@if docker ps -a --format '{{.Names}}' | grep -q '^static_site$$'; then \
# 		( ( docker inspect --format='{{range.NetworkSettings.Networks}}{{.IPAddress}}{{end}}' static_site | xargs echo -n ) && ( echo "	${LOGIN}.portfolio.42.fr" ) ) | sudo tee -a /etc/hosts > /dev/null; \
# 	fi
    # Map static_site2 container IP to ${LOGIN}.portfolio.42.fr in /etc/hosts
	@if docker ps -a --format '{{.Names}}' | grep -q '^static_site2$$'; then \
		( ( docker inspect --format='{{range.NetworkSettings.Networks}}{{.IPAddress}}{{end}}' static_site2 | xargs echo -n ) && ( echo "	${LOGIN}.portfolio.42.fr" ) ) | sudo tee -a /etc/hosts > /dev/null; \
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
    # Restore .env variable
	@sed -i 's|^USE_REDIS=.*|USE_REDIS=false|' srcs/.env
	@sed -i 's|^USE_PORTAINER=.*|USE_PORTAINER=false|' srcs/.env
	@sed -i 's|^USE_ADMINER=.*|USE_ADMINER=false|' srcs/.env
	@sed -i 's|^USE_FTP=.*|USE_FTP=false|' srcs/.env
	@sed -i 's|^USE_STATIC_SITE=.*|USE_STATIC_SITE=false|' srcs/.env
	@sed -i 's|^USE_STATIC_SITE2=.*|USE_STATIC_SITE2=false|' srcs/.env


re:
	$(MAKE) fclean
	$(MAKE) all

.PHONY: all bonus config build up down start stop clean fclean re
