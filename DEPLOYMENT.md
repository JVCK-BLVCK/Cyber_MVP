# Deployment and security flow

This guide explains both the order of deployment and the reason for each stage. The Compose file supports a short HTTP-only bootstrap window so that Let's Encrypt can prove domain ownership before the HTTPS Nginx configuration starts.

## First deployment with HTTPS

### 1. Prepare the public name and secrets

For a new checkout, copy `.env.example` to `.env` and replace every sample value. If `.env` already exists, preserve its secret values and add `DOMAIN` and `CERTBOT_EMAIL`. Keep `.env` out of Git. Set `DOMAIN` to a public DNS name that points to this host and `CERTBOT_EMAIL` to an address for certificate notices. The host and any cloud firewall must accept inbound TCP traffic on ports 80 and 443.

The domain and open ports are prerequisites for the HTTP-01 proof: Let's Encrypt connects to the domain on port 80 and requests a temporary challenge file. The email is used for certificate account notices. The certificate files themselves live in a Docker named volume, so they survive container replacement.

### 2. Start the data services first

```sh
docker compose up -d postgres redis
```

PostgreSQL stores scans and findings; Redis carries queued scan jobs. They start first so that their health checks can pass before dependent services are launched. Neither service needs a public host port: the API, worker, and migration container reach them over the private Compose network using service names. Redis is also bound to loopback for optional host-side debugging.

### 3. Start the application and temporary HTTP server

```sh
docker compose up -d scanner worker prometheus grafana nginx
```

The API and Celery worker both wait for healthy PostgreSQL and Redis, and for the one-shot migration service to complete. That ordering gives the application its schema before it serves requests or consumes queued work. The bootstrap Nginx service is started now because the certificate authority must be able to reach the HTTP challenge route before the first certificate exists.

During this short stage, the bootstrap Nginx serves only `/.well-known/acme-challenge/`; every other HTTP path returns `503`. This keeps API credentials and requests off plain HTTP while still allowing the ownership check. The API is available directly at `127.0.0.1:8000` for local development and setup checks.

### 4. Issue the first certificate

```sh
docker compose --profile tls-bootstrap run --rm certbot-init
```

Certbot writes a challenge token into the shared `certbot_webroot` volume. The running bootstrap Nginx serves that same file to Let's Encrypt. Once the authority confirms the challenge, Certbot writes the certificate and private key into the shared `certbot_certs` volume under the fixed lineage name `scanme`.

The HTTPS Nginx configuration refers to those files at startup. Therefore this command must succeed before starting `nginx-tls`; otherwise Nginx cannot load its certificate and will fail to start. The configured certificate covers the single `DOMAIN` value. Supporting additional domain names requires adding them to the certificate request and configuring the corresponding Nginx server names.

### 5. Switch from bootstrap Nginx to HTTPS Nginx

```sh
docker compose stop nginx
docker compose --profile tls up -d nginx-tls certbot
```

The bootstrap and HTTPS Nginx services both need host port 80, so stop the bootstrap container before starting the TLS profile. The HTTPS server accepts TLS on port 443 and keeps port 80 only for ACME challenges and redirects to HTTPS. Certbot renews the certificate periodically. Because Nginx reads certificate files at startup rather than watching the volume itself, its small watcher checks the certificate's modification time and asks Nginx to reload after renewal.

After deployment, public API traffic should enter through Nginx. Nginx applies HTTPS, request-rate limiting, and proxy headers before sending requests to the API over the private Compose network. Prometheus and Grafana remain reachable from the Docker host at `127.0.0.1:9090` and `127.0.0.1:3000`; the scanner API is reachable locally at `127.0.0.1:8000`. These loopback bindings prevent remote clients from bypassing the reverse proxy or reaching the administration interfaces directly.

## What happens to a scan request

```mermaid
sequenceDiagram
    participant C as Client
    participant N as Nginx
    participant A as FastAPI
    participant D as DNS
    participant R as Redis / Celery
    participant W as Scan worker
    participant U as Nuclei
    participant P as PostgreSQL

    C->>N: HTTPS request with target URL and API key
    N->>A: Proxy request over Compose network
    A->>A: Authenticate key; parse URL and reject unsafe forms
    A->>D: Resolve all A and AAAA answers
    D-->>A: Candidate addresses
    A->>A: Reject if any answer is non-global
    A->>P: Save queued scan state
    A->>R: Enqueue scan ID and target URL
    R->>W: Deliver task
    W->>D: Resolve and validate again immediately before scanning
    D-->>W: Candidate addresses
    W->>W: Pin one public IP; retain Host and TLS SNI
    W->>U: Scan literal IP; disable redirects
    U-->>W: Stream JSON findings
    W->>P: Persist findings and final status
    C->>N: Poll scan status
    N->>A: Forward status request
    A->>P: Read scan state
    P-->>A: Current state and findings
    A-->>C: Status response
```

The route deliberately checks the target at API intake and again in the worker. Intake validation rejects malformed URLs, credentials embedded in URLs, unsupported schemes, and names that resolve to private, reserved, or otherwise non-global addresses. It examines every DNS answer and fails closed if even one answer is not globally routable; checking only the first answer could miss an unsafe address returned alongside a public one.

The worker repeats DNS validation because a scan may wait in Redis before execution. DNS can change during that delay, so an intake-only check would leave a gap. After the second check, the worker gives Nuclei a literal public IP instead of the hostname, preventing Nuclei from doing a fresh DNS lookup after validation. For a DNS-name target, the worker also supplies the original `Host` header and TLS SNI name so the request still reaches the intended virtual host while the network connection remains pinned to the checked IP. Redirect following is disabled so that a server response cannot send the scanner to a second, unchecked destination.

API-key comparisons use `hmac.compare_digest` to avoid exposing comparison timing, and authentication logs record the failure event without recording the submitted key. This preserves useful operational signals without copying credentials into long-lived log storage.

## Local access and operational notes

- `http://127.0.0.1:8000` reaches the API directly from the Docker host; this is useful for development. Public callers should use the Nginx HTTPS endpoint.
- `http://127.0.0.1:9090` and `http://127.0.0.1:3000` reach Prometheus and Grafana from the Docker host. They are not published on external interfaces.
- PostgreSQL has no published host port. Compose services use `postgres:5432` and `redis:6379` over the internal network.
- If you change a port binding in Compose, recreate the affected container for Docker to apply it.
- Initial certificate issuance requires working public DNS and inbound port 80. Renewal also needs the HTTP-01 challenge path to remain reachable.
