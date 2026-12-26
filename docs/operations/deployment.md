# Build the images and deploy them to a server

This guide takes you from source code to a running platform on one Linux server: build four Docker images, send them
to the server, start them behind HTTPS, and later update or roll back.

| Image | Built from | What it is |
| --- | --- | --- |
| `identityplatform-api` | this repository | The API and OpenID Connect endpoints |
| `identityplatform-login` | [IdentityPlatform.ui](https://github.com/behnamhadipanah/IdentityPlatform.ui), `APP=login` | Sign-in pages |
| `identityplatform-admin-console` | IdentityPlatform.ui, `APP=admin-console` | Admin Console |
| `identityplatform-account-console` | IdentityPlatform.ui, `APP=account-console` | Account Console |

The images contain no passwords or addresses. Those come from a `.env` file on the server, so the same images run in
every environment. PostgreSQL and Caddy (HTTPS) use their public images.

## 1. Before you start

- **Your computer:** Docker, and both repositories cloned next to each other.
- **The server:** Linux with [Docker Engine and the compose plugin](https://docs.docker.com/engine/install/), and SSH
  access as a user who can run `docker`. 2 GB of memory is enough to run a test setup. To build the images on the
  server, use 4 GB, or 2 GB plus a 4 GB swap file.
- **DNS:** three names that point to the server's public IP, for example `id.example.com`, `admin.example.com` and
  `account.example.com`. Caddy can't get certificates until they do.
- **Firewall:** ports 80 and 443 open to the internet, and SSH open to you. Nothing else is needed; PostgreSQL is not
  published.

The images must match the server's processor. Run `uname -m` on the server: `x86_64` means `linux/amd64`, and
`aarch64` means `linux/arm64`. If your computer has a different type (for example an Apple Silicon Mac and an
`x86_64` server), clone the repositories on the server and build there, because .NET builds are unreliable under
emulation. You can then skip step 3.

## 2. Build the images

Give every release a new version number and never reuse one, because rolling back depends on the old tag. Replace
`1.0.0` with your version in every command below.

```bash
cd IdentityPlatform
git switch Main && git pull
docker build -t identityplatform-api:1.0.0 .

cd ../IdentityPlatform.ui
git switch Main && git pull
docker build --build-arg APP=login -t identityplatform-login:1.0.0 .
docker build --build-arg APP=admin-console -t identityplatform-admin-console:1.0.0 .
docker build --build-arg APP=account-console -t identityplatform-account-console:1.0.0 .
cd ..
```

`docker images` should now list all four.

## 3. Send the images to the server

Pick one way. A is the simplest for a single server. B is better once you release often or have several servers.

### A. Copy a file over SSH

On your computer (these commands also work in PowerShell):

```bash
docker save -o identityplatform-1.0.0.tar identityplatform-api:1.0.0 identityplatform-login:1.0.0 identityplatform-admin-console:1.0.0 identityplatform-account-console:1.0.0
scp identityplatform-1.0.0.tar user@SERVER:
```

On the server:

```bash
docker load -i identityplatform-1.0.0.tar
rm identityplatform-1.0.0.tar
```

The file is about 130 MB. If the server can't reach Docker Hub, add `postgres:17-alpine` and `caddy:2-alpine` to the
`docker save` command (`docker pull` them first).

### B. Use a registry

This example uses GitHub Container Registry. Create a personal access token (classic) with `write:packages` for your
computer, and another with only `read:packages` for the server. `docker login` asks for the token as the password.

On your computer, for each of the four images:

```bash
docker login ghcr.io -u YOUR_GITHUB_USER
docker tag identityplatform-api:1.0.0 ghcr.io/YOUR_GITHUB_USER/identityplatform-api:1.0.0
docker push ghcr.io/YOUR_GITHUB_USER/identityplatform-api:1.0.0
```

On the server, run `docker login ghcr.io -u YOUR_GITHUB_USER` once. In step 4, set
`IMAGE_PREFIX=ghcr.io/YOUR_GITHUB_USER/` in `.env`, with the slash at the end. Compose then downloads the images
itself. New packages on GitHub are private; keep them that way.

## 4. Configure the server (first time only)

Create the folder on the server:

```bash
sudo mkdir -p /opt/identityplatform && sudo chown "$USER" /opt/identityplatform
```

Copy the deployment files from your computer, in the `IdentityPlatform` folder:

```bash
scp ops/deploy/docker-compose.production.yml user@SERVER:/opt/identityplatform/docker-compose.yml
scp ops/deploy/Caddyfile ops/backup/backup.sh ops/backup/restore.sh user@SERVER:/opt/identityplatform/
scp ops/deploy/.env.example user@SERVER:/opt/identityplatform/.env
```

On the server, fill in `.env`:

```bash
cd /opt/identityplatform
chmod 600 .env
mkdir backups && chmod 700 backups   # backups contain encryption keys
openssl rand -hex 24      # use for POSTGRES_PASSWORD
openssl rand -base64 32   # use for AUDIT_INTEGRITY_KEY
nano .env
```

| Setting | Notes |
| --- | --- |
| `API_TAG`, `UI_TAG` | The version you built |
| `AUTH_DOMAIN`, `ADMIN_DOMAIN`, `ACCOUNT_DOMAIN` | Your three DNS names, without `https://`. Choose `AUTH_DOMAIN` carefully: it is part of every token's issuer and of every passkey, so changing it later breaks connected apps and passkeys |
| `POSTGRES_PASSWORD` | Read only when the database is first created. Changing it here later doesn't change the database |
| `AUDIT_INTEGRITY_KEY` | Set it before the first start and don't change it. Keep a copy in a password manager |
| `ADMIN_USERNAME`, `ADMIN_PASSWORD` | Your first sign-in. Use a long password. Put it in single quotes if it contains `$` or `#` |
| `SMTP_*` | Needed for email verification and password reset. Can be added later |

## 5. Start and check

```bash
docker compose up -d
docker compose ps
curl https://id.example.com/health/ready
```

The last command prints `Healthy`. The first start creates the database tables, so give it half a minute. During
that first start the API logs show `fail` lines about tables that don't exist yet; they stop once the tables are
created. Then:

1. Open `https://admin.example.com` and sign in with `ADMIN_USERNAME` and `ADMIN_PASSWORD`.
2. Open `https://account.example.com` and check that your account page loads.
3. In `.env`, empty `ADMIN_USERNAME` and `ADMIN_PASSWORD`, then run `docker compose up -d` again. The administrator
   stays in the database; the password no longer sits in a file.

### No domain name: use the IP address and ports

A test server without DNS names can run on its public IP address, with one port per app:

| Address | App |
| --- | --- |
| `https://SERVER_IP` | API and login |
| `https://SERVER_IP:8443` | Admin Console |
| `https://SERVER_IP:8444` | Account Console |

1. Open ports 8443 and 8444 in the firewall as well as 80 and 443.
2. Copy two more files from your computer, in the `IdentityPlatform` folder:

   ```bash
   scp ops/deploy/docker-compose.ip.yml ops/deploy/Caddyfile.ip user@SERVER:/opt/identityplatform/
   ```

3. In `.env`, set `AUTH_DOMAIN`, `ADMIN_DOMAIN` and `ACCOUNT_DOMAIN` all to the IP address, and add this line:

   ```bash
   COMPOSE_FILE=docker-compose.yml:docker-compose.ip.yml
   ```

4. Run `docker compose up -d`.

What is different from a setup with domains:

- **HTTPS is still required.** The consoles can't sign in over plain `http://` on an IP address, because browsers turn
  off the cryptography they need there.
- **Certificates last about 6 days.** Let's Encrypt only issues short-lived certificates for IP addresses, and only for
  public ones. Caddy renews them itself, so the server must stay on with ports 80 and 443 reachable.
- **Passkeys are not offered.** Browsers don't allow them on an IP address.
- **Moving to domains later signs everyone out** and changes the issuer, so connected applications need the new
  address. To move, set the three domains, remove the `COMPOSE_FILE` line and run `docker compose up -d` again.

### Other applications on the same server

Only one program can use ports 80 and 443, and certificates need them. An application on the same server can use this
Caddy instead of its own:

1. Copy the overlay from your computer, in the `IdentityPlatform` folder, and create the `apps` folder on the server.
   If your `Caddyfile` or `Caddyfile.ip` has no `import /etc/caddy/apps/*.caddy` line at the end, copy that file again too.

   ```bash
   scp ops/deploy/docker-compose.apps.yml user@SERVER:/opt/identityplatform/
   ssh user@SERVER mkdir -p /opt/identityplatform/apps
   ```

2. Add the overlay to `COMPOSE_FILE` in `.env`. On an IP address, also set `APPS_PORTS` to the port or range the
   applications use, and open it in the firewall:

   ```bash
   COMPOSE_FILE=docker-compose.yml:docker-compose.ip.yml:docker-compose.apps.yml
   APPS_PORTS=8445
   ```

3. Put one `NAME.caddy` file per application in `apps/`, for example:

   ```
   https://{$AUTH_DOMAIN}:8445 {
   	reverse_proxy myapp-web:80
   }
   ```

4. Run `docker compose up -d`, then `docker compose restart caddy` after every later change in `apps/`.

The application's web container joins the external network `identityplatform-apps` under a name of its own. Don't use
the names `api`, `login`, `admin-console` or `account-console` there, because Caddy would send platform traffic to it.

## 6. Update to a new version

1. Build with a new version (step 2) and send the images (step 3).
2. On the server, take a backup:

   ```bash
   cd /opt/identityplatform
   docker compose run --rm backup
   ```

3. Set the new `API_TAG` and `UI_TAG` in `.env`, then run:

   ```bash
   docker compose up -d
   curl https://id.example.com/health/ready
   ```

Database migrations run when the API starts. Expect a few seconds of downtime, because one server runs one copy of the
API. If a release changes `docker-compose.production.yml` or the `Caddyfile`, copy them again first; after a
`Caddyfile` change, also run `docker compose restart caddy`.

## 7. Roll back

Set the previous `API_TAG` and `UI_TAG` in `.env` and run `docker compose up -d`. The old images are still on the
server.

This is safe unless the release contained a `[DestructiveMigration]`. In that case the old version can't use the new
database, so set the old tags but restore the backup from step 6 (see [Restore a backup](#restore-a-backup)) before
you start the API.

Once you are happy with a release, remove versions you no longer need with
`docker rmi identityplatform-api:OLD_VERSION` and the same for the other three images.

## 8. Backups

`docker compose run --rm backup` writes the database and the encryption keys to
`/opt/identityplatform/backups/<time>/` and deletes backups older than 14 days. Run it every night with `crontab -e`:

```cron
0 2 * * * cd /opt/identityplatform && docker compose run --rm backup >> backup.log 2>&1
```

Copy the backups to another machine and store them encrypted. A backup on the same server doesn't help if the server
is lost, and these files contain the keys that protect your signing keys.

### Restore a backup

This **replaces all current data** with the backup, and anything written since is lost. List the backups with
`ls backups`, then:

```bash
cd /opt/identityplatform
docker compose stop api
docker compose run --rm restore /backups/20261226T020000Z --force
docker compose up -d
curl https://id.example.com/health/ready
```

To restore on a new server, do steps 3 and 4 first, copy the backup folder into `backups/`, use the same
`AUDIT_INTEGRITY_KEY` as before, and run the same commands. For the checks to make afterwards, see
[Restoring](backup-and-restore.md#restoring).

**Never run `docker compose down -v`.** The `-v` deletes the database and the encryption keys. Plain
`docker compose down` is safe.

## If something goes wrong

| Problem | Likely cause and fix |
| --- | --- |
| `exec format error` in the logs | The image was built for another processor. See step 1 |
| `pull access denied` for `identityplatform-…` | The tag in `.env` isn't on the server. Compare with `docker images`; with a registry, check `IMAGE_PREFIX` and `docker login` |
| `set in .env` error from compose | That setting is empty |
| Browser shows a certificate error | DNS doesn't point to the server yet, or port 80 or 443 is blocked. Look at `docker compose logs caddy` |
| 502 from Caddy | The API is still starting or has stopped. Look at `docker compose logs api` |
| `password authentication failed` in the API logs | `POSTGRES_PASSWORD` was changed after the first start. Put the old value back |
| `Pool overlaps with other one on this address space` | Another Docker network uses `172.30.50.0/24`. Change the subnet and both `172.30.50.10` addresses in `docker-compose.yml` |
| Sign-in fails with an invalid redirect | You opened a console on a name other than `ADMIN_DOMAIN` or `ACCOUNT_DOMAIN` |

## Before real users depend on it

This setup is one server with no failover, and its Data Protection key ring is a plain Docker volume, not protected by
a KMS. Go through the [release checklist](runbooks.md#release-checklist-go-live-gate) first; the KMS and the external
penetration test are still open there.
