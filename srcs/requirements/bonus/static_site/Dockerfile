# From Debian bookworm
FROM debian:bookworm

ARG DEBIAN_FRONTEND=noninteractive

# Install Node.js + npm
RUN		apt-get update && apt-get install -y \
        curl \
        gnupg \
		&& curl -fsSL https://deb.nodesource.com/setup_20.x | bash - \
		&& apt-get install -y nodejs \
		&& rm -rf /var/lib/apt/lists/*

# Create user and set working directory
RUN		useradd -m nodeuser
WORKDIR	/usr/src/app

# Copy package.json + package-lock.json first
COPY	./app/package*.json ./

# Install dependencies (express sera installé ici)
RUN		npm install

# Copy remaining code (app.js, public/, etc.)
COPY	./app ./

# Mode non-root user
USER	nodeuser

# Expose internal port
EXPOSE	3000

# Start server
CMD ["npm", "start"]
