# Gizlet Mirror

Run a Gizlet mirror with an nginx reverse proxy and optional download caching. Gizlet OS devices and desktop Launchers only use a mirror once its domain is listed in `sites.gizlet.io` (for local development or testing, `GIZLET_MIRROR` overrides the site for a single run). GitHub Actions publishes Linux `amd64` and `arm64` images to `ghcr.io/gizlet/gizlet-mirror`.

## Deploy

Point the mirror domain and its `www` host at your server and obtain a TLS certificate for both names. The mirror domain serves the website, `/api/v1/...`, and `/assets/...`. The `www` host redirects to the mirror domain.

```sh
docker run -d --name gizlet-mirror --restart unless-stopped \
  -p 80:80 -p 443:443 \
  -e MIRROR_DOMAIN=gizlet.example \
  --mount type=bind,src=/mnt/big-disk/gizlet,dst=/cache \
  --mount type=bind,src=/etc/letsencrypt,dst=/etc/letsencrypt,readonly \
  --mount type=bind,src=/var/www/acme,dst=/var/www/acme,readonly \
  ghcr.io/gizlet/gizlet-mirror:latest
```

Create the host directories first. HTTP serves ACME challenges from `/var/www/acme` and redirects other requests to HTTPS. Restart the container after renewing the certificate.

With caching enabled, mount a persistent directory or Docker named volume at `/cache`. Use a separate local volume per container. To stream downloads without caching, set `-e CACHE_ENABLED=false` and omit the `/cache` mount and any S3 settings.

| Variable | Default | Purpose |
| --- | --- | --- |
| `MIRROR_DOMAIN` | Required | Domain to serve, without a scheme |
| `DOWNLOAD_CDN_DOMAIN` | Unset | Optional HTTPS hostname for compatible public downloads |
| `STORE_ART_CDN_DOMAIN` | Unset | Public Store image hostname registered for this mirror at the origin. Can match `DOWNLOAD_CDN_DOMAIN` |
| `DOWNLOAD_ORIGIN_AUTH_TOKEN` | Unset | Optional shared Bearer token (16–255 chars of `[A-Za-z0-9._~+-]`) authorizing CDN origin pulls on `Authorization: Bearer <token>` (requires `DOWNLOAD_CDN_DOMAIN`; mutually exclusive with `DOWNLOAD_ORIGIN_AUTH_TOKEN_FILE`) |
| `DOWNLOAD_ORIGIN_AUTH_TOKEN_FILE` | Unset | Optional path to a readable file containing the shared CDN origin Bearer token |
| `DOWNLOAD_REQUIRE_ORIGIN_AUTH` | `false` | Set to `true` (with `DOWNLOAD_CDN_DOMAIN` and an origin token) to ignore unauthenticated `X-Gizlet-Download-Redirect: 0` bypasses and return `403` for direct download proxies while keeping small metadata/artwork assets accessible |
| `ORIGIN_DOMAIN` | `gizlet.io` | Gizlet origin |
| `SERVE_SITE` | `true` | Set to `false` to serve only the API and downloads |
| `SSL_CERT`, `SSL_KEY` | `/etc/letsencrypt/live/<mirror>/fullchain.pem`, `privkey.pem` | Mirror certificate and key |
| `IP_SSL_CERT`, `IP_SSL_KEY` | Unset | Optional IP-SAN certificate and key served on HTTPS `default_server` (for no-SNI `https://<ip>` requests); set both or neither |
| `CA_BUNDLE` | `/etc/ssl/certs/ca-certificates.crt` | Origin CA bundle |
| `RESOLVER` | `1.1.1.1 8.8.8.8` | DNS resolvers used by nginx |
| `ACME_ROOT` | `/var/www/acme` | Webroot for HTTP certificate challenges |
| `HTTP_PORT`, `HTTPS_PORT` | `80`, `443` | Container listen ports |
| `ORIGIN_HTTPS_PORT` | `443` | HTTPS port on the origin hosts |
| `CACHE_ENABLED` | `true` | Set to `false` to stream downloads without local or S3 caching |
| `CACHE_MAX_SIZE` | `100g` | nginx disk cache target size |
| `CACHE_MIN_FREE` | `5g` | Free space nginx tries to maintain on the cache filesystem |
| `CACHE_INACTIVE` | `30d` | Evict entries that have not been accessed for this long |

For an API and download mirror, add `-e SERVE_SITE=false` to `docker run`. Requests to `/api/v1/...` and `/assets/...` still work on the mirror domain. Other website paths return `404`. Website links and redirects point to `ORIGIN_DOMAIN`.

Gizlet AI responses stream through the mirror with the model's text and audio intact. The transcription endpoint accepts multipart requests up to 26 MiB, enough for a 25 MiB recording and its form fields. Hosted and GitHub manual build uploads (`PUT /api/v1/gizlets/{gizlet.io,github.com}/<owner>/<repo>/(builds/<n>/)?blobs/<sha256>/<part>`) accept parts up to 65 MiB (supporting both the new 16 MiB part size and the legacy 64 MiB ceiling during transition) with 300s upload/proxy timeouts, and stream them to the origin, so developers can publish through the mirror. Other requests are limited to 1 MiB.

## Downloads

The mirror forwards `/assets/...` to the same path on `ORIGIN_DOMAIN`, including `Authorization` and `X-Gizlet-Device` headers for authenticated package downloads while stripping cookies. With the default origin, Gizlet's download service reads files from Cloudflare R2 and handles GitHub fallbacks. With `CACHE_ENABLED=false`, the mirror streams responses from that service and forwards byte-range requests for resume, checksum headers, and the origin's `Cache-Control` headers.

The OS release lookup at `https://<mirror>/api/v1/os/releases/latest` uses the same path on `ORIGIN_DOMAIN`. The mirror rewrites the returned manifest and signature URLs to `MIRROR_DOMAIN`. A first-party mirror can also use a subdomain of the origin, such as `hk.gizlet.io`. Use a trusted host, since browsers can send origin-domain cookies to subdomains.

### Direct Store images

Set `STORE_ART_CDN_DOMAIN` to advertise an image CDN through `X-Gizlet-Store-Art-CDN` on site and API requests. The mirror overwrites client values and strips this header on `/assets/`. The origin must trust this mirror and allow the same CDN hostname. Otherwise the existing mirror URLs still work.

Public Store images go directly to the CDN without a client token or an extra redirect. Include the full query string in the cache key and preserve it on origin pulls. The origin can cache `?rev=` images for 365 days. Honor shorter lifetimes on legacy URLs and `no-store` on private responses. The download redirect policy and CDN origin authentication apply independently.

### Optional download redirects

Set `DOWNLOAD_CDN_DOMAIN` to a hostname serving the same asset paths. GET and HEAD requests for versioned desktop installers (`.exe`, `.dmg`, `.zip`), versioned OS card images (`.img.gz`), and SHA-256-pinned store packages (`.gzl` and `.gzla`) receive a temporary 307 to the same path and query, even when browsers send site cookies or handhelds send `X-Gizlet-Device` / `Authorization` (clients drop mirror credentials before following the cross-origin redirect). For other OS release files (such as OTA manifests and launcher updates), the client must send `X-Gizlet-Download-Redirect: 1` so legacy updaters keep streaming through the mirror. Clients must trust the target and verify their original signed release and digests. Requests with `X-Gizlet-Download-Redirect: 0` (for download CDNs pulling through this mirror as their origin) continue through the mirror with `X-Gizlet-Download-Redirect` stripped upstream, as do unpinned packages, update pointers and all API calls. Leave the variable unset to proxy all downloads.

To authenticate CDN origin pulls and block unauthenticated direct downloads on the mirror, set `DOWNLOAD_ORIGIN_AUTH_TOKEN` or `DOWNLOAD_ORIGIN_AUTH_TOKEN_FILE` (preferred for secret mounts). Requests carrying `Authorization: Bearer <token>` bypass download redirects and stream from `ORIGIN_DOMAIN` with the origin `Authorization` header stripped upstream. During rollout (`DOWNLOAD_REQUIRE_ORIGIN_AUTH=false`), legacy `X-Gizlet-Download-Redirect: 0` remains accepted alongside the Bearer token. Once the CDN sends the Bearer token, set `DOWNLOAD_REQUIRE_ORIGIN_AUTH=true` so unauthenticated `X-Gizlet-Download-Redirect: 0` headers are ignored (eligible paths still 307 to the CDN) and unauthenticated direct downloads under release paths or binary package extensions return `403`, while update metadata (`latest.json`) and small artwork remain reachable.

### Local cache

The mirror caches complete responses that the origin marks public and immutable. It admits versioned Gizlet OS files. Store package requests pass through to the origin Worker for release and visibility checks. Credentials, mutable downloads, redirects, and private or `no-store` responses bypass storage. The download header `X-Mirror-Cache` reports nginx's result. A cached file supports Range and resume. A Range request starting at byte zero can fill an empty cache. On a cache miss, a resume from a later byte goes directly to the origin.

### S3

With caching enabled, set `S3_BUCKET` to add a shared second cache behind local disk. A full download missed on disk looks in S3, then falls back to the origin. A successful S3 read warms the disk cache. Origin downloads fill S3 in the background when the upload slot is available. A failed S3 lookup or upload does not prevent origin downloads.

| Variable | Default | Purpose |
| --- | --- | --- |
| `S3_BUCKET` | Unset | Existing bucket for cache objects |
| `S3_ENDPOINT` | AWS S3 | Custom service URL, including `https://`. Custom endpoints use path-style requests. |
| `S3_PREFIX` | `gizlet-mirror` | Prefix within the bucket |
| `AWS_REGION` | `us-east-1` | Signing region, for example `auto` on Cloudflare R2 |
| `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN` | AWS credential chain | Static or temporary credentials when needed |

For S3-compatible storage such as Cloudflare R2 or MinIO, set the endpoint and provider credentials. Keep the bucket private and grant the mirror `s3:GetObject` and `s3:PutObject` only for its cache prefix. Use the bucket's lifecycle policy to expire old objects. nginx's local size and eviction settings apply to local storage.

The S3 layer stages at most one full response at a time on `/cache`. It stages responses up to 5 GB. Larger responses still use the local nginx cache.

## Domain and account behavior

The proxy rewrites Gizlet URLs, redirects, cookie domains, and account CORS headers for the mirror, and forwards the client's direct socket address in `X-Gizlet-Client-IP` (alongside `X-Forwarded-For`, `X-Forwarded-Host`, and `X-Forwarded-Proto`) on all API, site, and `/assets/` requests. Store publishing requests use the canonical origin as the OIDC audience. GitHub sign-in and linking use the origin callback. Email and password sign-in and the device flow work on the mirror. To have account emails link to a mirror, the Gizlet maintainers add its domain to the origin's `SITE_DOMAINS` setting, and list trusted mirror server IPs in `TRUSTED_MIRROR_IPS` so the origin attributes analytics and account rate limits to the forwarded client address.

## Development

Run `bash tests/native-nginx.sh` with nginx 1.27.3 or newer, dnsmasq, curl, and OpenSSL on your path. The script starts local DNS and HTTPS fixtures on high ports and checks both site modes, URL rewriting, hosted gizlet uploads, disk cache hits, and uncached Range downloads. It uses an isolated nginx prefix and runs as the current user.

Run `go test -race ./...`, `docker build -t gizlet-mirror:test .`, and `bash tests/disk.sh` to test the S3 helper and the container. `./smoke.sh` checks the live Gizlet origin with Hurl and includes one sign-in attempt with an invalid password and one 2 MiB upload that the origin refuses.

## Releases

GitHub Actions tests each pull request, push to `main`, and release tag. Successful `main` builds publish `sha-<commit>` images. To publish a release, push a `vMAJOR.MINOR.PATCH` Git tag from `main`. GitHub Actions publishes the matching image tag after the tests pass and points `latest` to the newest version.
