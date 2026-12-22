#!/usr/bin/env bash
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
mirror="${1:-}"
origin="${ORIGIN_DOMAIN:-gizlet.io}"
cdn="${DOWNLOAD_CDN_DOMAIN:-}"
art_cdn="${STORE_ART_CDN_DOMAIN:-}"
origin_auth_token="${DOWNLOAD_ORIGIN_AUTH_TOKEN:-}"
origin_auth_token_file="${DOWNLOAD_ORIGIN_AUTH_TOKEN_FILE:-}"
require_origin_auth="${DOWNLOAD_REQUIRE_ORIGIN_AUTH:-false}"

domain='^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$'
if [[ ! "$mirror" =~ $domain ]]; then
  echo "usage: $0 <mirror-domain>   (for example gizlet.xyz)" >&2
  exit 2
fi
if [[ ! "$origin" =~ $domain ]]; then
  echo "ORIGIN_DOMAIN is not a domain: $origin" >&2
  exit 2
fi
case "$mirror" in
  "$origin"|"www.$origin")
    echo "the mirror domain conflicts with a Gizlet origin host: $mirror" >&2
    exit 2
    ;;
esac

cdn_filter=""
if [[ -z "$cdn" ]]; then
  cdn_filter='/^@CDN_BEGIN@$/,/^@CDN_END@$/d'
elif [[ ! "$cdn" =~ $domain || "$cdn" == "$mirror" || "$cdn" == "www.$mirror" ]]; then
  echo 'DOWNLOAD_CDN_DOMAIN must be a hostname distinct from the mirror' >&2
  exit 2
fi

if [[ -n "$art_cdn" && ( ! "$art_cdn" =~ $domain || "$art_cdn" == "$mirror" || "$art_cdn" == "www.$mirror" || "$art_cdn" == "$origin" ) ]]; then
  echo 'STORE_ART_CDN_DOMAIN must be a hostname distinct from the mirror and origin' >&2
  exit 2
fi

if [[ -n "$origin_auth_token" && -n "$origin_auth_token_file" ]]; then
  echo 'set at most one of DOWNLOAD_ORIGIN_AUTH_TOKEN and DOWNLOAD_ORIGIN_AUTH_TOKEN_FILE' >&2
  exit 2
fi
if [[ -n "$origin_auth_token_file" ]]; then
  if [[ ! -r "$origin_auth_token_file" || ! -f "$origin_auth_token_file" ]]; then
    echo "DOWNLOAD_ORIGIN_AUTH_TOKEN_FILE is not a readable regular file: $origin_auth_token_file" >&2
    exit 2
  fi
  origin_auth_token="$(tr -d '\r\n' < "$origin_auth_token_file")"
  if [[ -z "$origin_auth_token" ]]; then
    echo "DOWNLOAD_ORIGIN_AUTH_TOKEN_FILE is empty: $origin_auth_token_file" >&2
    exit 2
  fi
fi
case "$require_origin_auth" in
  true | false) ;;
  *) echo 'DOWNLOAD_REQUIRE_ORIGIN_AUTH must be true or false' >&2; exit 2 ;;
esac
if [[ -n "$origin_auth_token" ]]; then
  if [[ -z "$cdn" ]]; then
    echo 'DOWNLOAD_ORIGIN_AUTH_TOKEN requires DOWNLOAD_CDN_DOMAIN' >&2
    exit 2
  fi
  if (( ${#origin_auth_token} < 16 || ${#origin_auth_token} > 255 )) || [[ ! "$origin_auth_token" =~ ^[A-Za-z0-9._~+-]+$ ]]; then
    echo 'DOWNLOAD_ORIGIN_AUTH_TOKEN must be 16-255 characters of [A-Za-z0-9._~+-]' >&2
    exit 2
  fi
fi
if [[ "$require_origin_auth" == true && -z "$origin_auth_token" ]]; then
  echo 'DOWNLOAD_REQUIRE_ORIGIN_AUTH=true requires DOWNLOAD_CDN_DOMAIN and DOWNLOAD_ORIGIN_AUTH_TOKEN or DOWNLOAD_ORIGIN_AUTH_TOKEN_FILE' >&2
  exit 2
fi

origin_auth_filter='/^@ORIGIN_AUTH_BEGIN@$/,/^@ORIGIN_AUTH_END@$/d'
cdn_redirect_open_filter=''
cdn_redirect_transition_filter='/^@CDN_REDIRECT_TRANSITION_BEGIN@$/,/^@CDN_REDIRECT_TRANSITION_END@$/d'
cdn_redirect_strict_filter='/^@CDN_REDIRECT_STRICT_BEGIN@$/,/^@CDN_REDIRECT_STRICT_END@$/d'
if [[ -n "$origin_auth_token" ]]; then
  origin_auth_filter=''
  cdn_redirect_open_filter='/^@CDN_REDIRECT_OPEN_BEGIN@$/,/^@CDN_REDIRECT_OPEN_END@$/d'
  if [[ "$require_origin_auth" == true ]]; then
    cdn_redirect_strict_filter=''
  else
    cdn_redirect_transition_filter=''
  fi
fi

site_domain="$mirror"
site_server_names="www.$mirror"
site_response="301 https://$mirror\$request_uri"
case "${SERVE_SITE-true}" in
  true) ;;
  false)
    site_domain="$origin"
    site_server_names="www.$mirror"
    site_response=404
    ;;
  *) echo "SERVE_SITE must be true or false" >&2; exit 2 ;;
esac

ssl_cert="${SSL_CERT:-/etc/letsencrypt/live/$mirror/fullchain.pem}"
ssl_key="${SSL_KEY:-/etc/letsencrypt/live/$mirror/privkey.pem}"
ip_ssl_cert="${IP_SSL_CERT:-}"
ip_ssl_key="${IP_SSL_KEY:-}"
proxy_include_file="${PROXY_INCLUDE_FILE:-}"
ca_bundle="${CA_BUNDLE:-/etc/ssl/certs/ca-certificates.crt}"
resolver="${RESOLVER:-1.1.1.1 8.8.8.8}"
acme_root="${ACME_ROOT:-/var/www/acme}"
https_port="${HTTPS_PORT:-443}"
http_port="${HTTP_PORT:-80}"
origin_https_port="${ORIGIN_HTTPS_PORT:-443}"
cache_filter=""
cache_path=""
cache_max_size=""
cache_min_free=""
cache_inactive=""
download_buffering=off
asset_upstream="https://gizlet_mirror_site"
case "${CACHE_ENABLED-true}" in
  true)
    cache_path="${CACHE_PATH:-/cache/nginx}"
    cache_max_size="${CACHE_MAX_SIZE:-100g}"
    cache_min_free="${CACHE_MIN_FREE:-5g}"
    cache_inactive="${CACHE_INACTIVE:-30d}"
    size='^[1-9][0-9]*[kKmMgG]?$'
    duration='^[1-9][0-9]*[smhdwMy]?$'
    [[ "$cache_path" =~ ^/[A-Za-z0-9._/-]+$ ]] || { echo "invalid CACHE_PATH" >&2; exit 2; }
    [[ "$cache_max_size" =~ $size && "$cache_min_free" =~ $size ]] || { echo "invalid cache size (example: 500g)" >&2; exit 2; }
    [[ "$cache_inactive" =~ $duration ]] || { echo "invalid CACHE_INACTIVE (example: 30d)" >&2; exit 2; }
    download_buffering=on
    if [[ -n "${S3_BUCKET:-}" ]]; then
      asset_upstream="http://127.0.0.1:8081"
    fi
    ;;
  false) cache_filter='/^@CACHE_BEGIN@$/,/^@CACHE_END@$/d' ;;
  *) echo "CACHE_ENABLED must be true or false" >&2; exit 2 ;;
esac

if [[ ( -n "$ip_ssl_cert" && -z "$ip_ssl_key" ) || ( -z "$ip_ssl_cert" && -n "$ip_ssl_key" ) ]]; then
  echo 'set both IP_SSL_CERT and IP_SSL_KEY, or neither' >&2
  exit 2
fi
ip_ssl_filter='/^@IP_SSL_BEGIN@$/,/^@IP_SSL_END@$/d'
if [[ -n "$ip_ssl_cert" ]]; then
  ip_ssl_filter=''
  for v in "$ip_ssl_cert" "$ip_ssl_key"; do
    [[ "$v" =~ ^/[A-Za-z0-9._/-]+$ ]] || { echo "not an absolute path of plain characters: $v" >&2; exit 2; }
  done
fi
if [[ -n "$proxy_include_file" ]]; then
  [[ "$proxy_include_file" =~ ^/[A-Za-z0-9._/-]+$ ]] || { echo "not an absolute path of plain characters: $proxy_include_file" >&2; exit 2; }
fi

for v in "$ssl_cert" "$ssl_key" "$ca_bundle" "$acme_root"; do
  [[ "$v" =~ ^/[A-Za-z0-9._/-]+$ ]] || { echo "not an absolute path of plain characters: $v" >&2; exit 2; }
done
addresses='^[][A-Za-z0-9.: -]+$'
[[ "$resolver" =~ $addresses ]] || { echo "RESOLVER is not a list of addresses: $resolver" >&2; exit 2; }
for port in "$https_port" "$http_port" "$origin_https_port"; do
  if [[ ! "$port" =~ ^[1-9][0-9]{0,4}$ ]] || (( port > 65535 )); then
    echo "invalid port: $port" >&2
    exit 2
  fi
done

# Every value is checked above to hold no sed metacharacters but "." and "/" ("|" is the delimiter).
re() { printf '%s' "$1" | sed 's/\./\\\\./g'; }
render_template() {
  sed \
    -e "$cdn_filter" \
    -e "$origin_auth_filter" \
    -e "$cdn_redirect_open_filter" \
    -e "$cdn_redirect_transition_filter" \
    -e "$cdn_redirect_strict_filter" \
    -e "$ip_ssl_filter" \
    -e '/^@CDN_.*@$/d' \
    -e '/^@ORIGIN_AUTH_.*@$/d' \
    -e '/^@IP_SSL_.*@$/d' \
    -e "s|@DOWNLOAD_CDN@|$cdn|g" \
    -e "s|@STORE_ART_CDN@|$art_cdn|g" \
    -e "s|@DOWNLOAD_ORIGIN_AUTH_TOKEN@|$origin_auth_token|g" \
    -e "$cache_filter" \
    -e '/^@CACHE_.*@$/d' \
    -e "s|@MIRROR_RE@|$(re "$mirror")|g" \
    -e "s|@ORIGIN_RE@|$(re "$origin")|g" \
    -e "s|@MIRROR@|$mirror|g" \
    -e "s|@ORIGIN@|$origin|g" \
    -e "s|@SITE_DOMAIN@|$site_domain|g" \
    -e "s|@SITE_SERVER_NAMES@|$site_server_names|g" \
    -e "s|@SITE_RESPONSE@|$site_response|g" \
    -e "s|@SSL_CERT@|$ssl_cert|g" \
    -e "s|@SSL_KEY@|$ssl_key|g" \
    -e "s|@IP_SSL_CERT@|$ip_ssl_cert|g" \
    -e "s|@IP_SSL_KEY@|$ip_ssl_key|g" \
    -e "s|@CA_BUNDLE@|$ca_bundle|g" \
    -e "s|@RESOLVER@|$resolver|g" \
    -e "s|@ACME_ROOT@|$acme_root|g" \
    -e "s|@HTTPS_PORT@|$https_port|g" \
    -e "s|@HTTP_PORT@|$http_port|g" \
    -e "s|@ORIGIN_HTTPS_PORT@|$origin_https_port|g" \
    -e "s|@CACHE_PATH@|$cache_path|g" \
    -e "s|@CACHE_MAX_SIZE@|$cache_max_size|g" \
    -e "s|@CACHE_MIN_FREE@|$cache_min_free|g" \
    -e "s|@CACHE_INACTIVE@|$cache_inactive|g" \
    -e "s|@DOWNLOAD_BUFFERING@|$download_buffering|g" \
    -e "s|@ASSET_UPSTREAM@|$asset_upstream|g" \
    -e "s|@SERVE_SITE@|${SERVE_SITE-true}|g" \
    "$1"
}

proxy_rendered="$(render_template "$here/proxy.conf.template")"
if [[ -n "$proxy_include_file" ]]; then
  printf '%s\n' "$proxy_rendered" > "$proxy_include_file"
  proxy_snippet="    include $proxy_include_file;"
else
  proxy_snippet="$proxy_rendered"
fi

rendered="$(render_template "$here/nginx.conf.template")"
while IFS= read -r line; do
  if [[ "$line" == "@PROXY_CONFIG@" ]]; then
    printf '%s\n' "$proxy_snippet"
  else
    printf '%s\n' "$line"
  fi
done <<< "$rendered"
