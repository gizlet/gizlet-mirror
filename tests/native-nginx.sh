#!/usr/bin/env bash
set -Eeuo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
nginx="${NGINX_BIN:-nginx}"
dnsmasq="${DNSMASQ_BIN:-dnsmasq}"
http_port="${TEST_HTTP_PORT:-19080}"
https_port="${TEST_HTTPS_PORT:-19443}"
origin_port="${TEST_ORIGIN_PORT:-19444}"
dns_port="${TEST_DNS_PORT:-19535}"
work="$(mktemp -d "${TMPDIR:-/tmp}/gizlet-nginx.XXXXXX")"
pids=()

cleanup() {
  local status=$?
  for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
  for pid in "${pids[@]}"; do wait "$pid" 2>/dev/null || true; done
  if [[ "$status" -ne 0 ]]; then
    for log in "$work"/*.log; do [[ ! -f "$log" ]] || cat "$log"; done
  fi
  rm -rf "$work"
}
trap 'echo "tests/native-nginx.sh failed at line $LINENO: $BASH_COMMAND" >&2' ERR
trap cleanup EXIT

"$nginx" -v
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=mirror.test \
  -addext 'subjectAltName=DNS:mirror.test,DNS:www.mirror.test,DNS:origin.test,DNS:hk.origin.test' \
  -keyout "$work/key.pem" -out "$work/cert.pem" 2>"$work/openssl.log"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 -subj /CN=127.0.0.1 \
  -addext 'basicConstraints=critical,CA:TRUE' \
  -addext 'keyUsage=critical,digitalSignature,keyEncipherment,keyCertSign' \
  -addext 'extendedKeyUsage=serverAuth' \
  -addext 'subjectAltName=IP:127.0.0.1' \
  -keyout "$work/ip-key.pem" -out "$work/ip-cert.pem" 2>>"$work/openssl.log"
mkdir -p "$work/acme/.well-known/acme-challenge"
printf 'ip-acme-ok' > "$work/acme/.well-known/acme-challenge/probe"

"$dnsmasq" --conf-file=/dev/null --keep-in-foreground --bind-interfaces \
  --listen-address=127.0.0.1 --port="$dns_port" --no-resolv \
  --address=/origin.test/127.0.0.1 --pid-file="$work/dns.pid" >"$work/dns.log" 2>&1 &
pids+=("$!")

printf '0123456789abcdefghijklmnopqrstuvwxyz\n' > "$work/artifact"
checksum="$(openssl dgst -sha256 -r "$work/artifact" | cut -d ' ' -f1)"
printf 'gzla-shared-asset-fixture-0123456789abcdef\n' > "$work/asset.gzla"
asset_sha="$(openssl dgst -sha256 -r "$work/asset.gzla" | cut -d ' ' -f1)"
asset_size="$(wc -c < "$work/asset.gzla" | tr -d ' ')"
sha=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
cat > "$work/temp-paths.conf" <<EOF
client_body_temp_path $work/client_temp;
proxy_temp_path $work/proxy_temp;
fastcgi_temp_path $work/fastcgi_temp;
uwsgi_temp_path $work/uwsgi_temp;
scgi_temp_path $work/scgi_temp;
EOF
cat > "$work/origin.conf" <<EOF
daemon off;
pid $work/origin.pid;
error_log stderr info;
events {}
http {
    access_log off;
    include $work/temp-paths.conf;
    server {
        listen 127.0.0.1:$origin_port ssl;
        ssl_certificate $work/cert.pem;
        ssl_certificate_key $work/key.pem;

        location = / {
            default_type text/html;
            return 200 '<a href="https://origin.test/api/v1">API</a>';
        }

        location = /api/v1 {
            default_type application/json;
            return 200 '{"download":"https://origin.test/assets/releases/v1.2.3/artifact","verification_uri":"https://origin.test/device"}';
        }

        location = /api/v1/featured {
            default_type application/json;
            add_header X-Seen-Art-CDN "\$http_x_gizlet_store_art_cdn";
            return 200 '{"icon_url":"https://downloads.test/assets/github.com/fixture/app/v1.0.0/~device/icon.png?rev=2.123","url":"https://origin.test/assets/github.com/fixture/app/v1.0.0/app.gzl?sha256=$sha"}';
        }

        location = /api/v1/os/releases/latest {
            default_type application/json;
            add_header X-Seen-Client-IP "\$http_x_gizlet_client_ip";
            add_header X-Seen-Forwarded-Host "\$http_x_forwarded_host";
            add_header X-Seen-Forwarded-For "\$http_x_forwarded_for";
            return 200 '{"tag":"v1.2.3","manifest_url":"https://origin.test/assets/releases/v1.2.3/manifest.json","signature_url":"https://origin.test/assets/releases/v1.2.3/manifest.json.sig"}';
        }

        location = /api/v1/chat/completions {
            default_type application/json;
            return 200 '{"content":"https://origin.test/device"}';
        }

        location = /api/v1/audio/transcriptions {
            client_max_body_size 26m;
            default_type application/json;
            return 200 '{"text":"https://origin.test/device"}';
        }

        # Stores each uploaded blob part, so the test can compare it with what it sent.
        location ~ ^/api/v1/gizlets/(?:gizlet\.io|github\.com)/[^/]+/[^/]+/(?:builds/[0-9]+/)?blobs/ {
            client_max_body_size 65m;
            root $work/uploads;
            dav_methods PUT;
            create_full_put_path on;
        }

        location = /api/v1/gizlets/gizlet.io/fixture/app/builds/9/submit {
            default_type application/json;
            return 202 '{"repo":"gizlet.io/fixture/app","tag":"v0.1.0-dev.9","status":"checking","status_url":"https://origin.test/api/v1/gizlets/gizlet.io/fixture/app/releases/v0.1.0-dev.9","share_url":"https://origin.test/fixture/app"}';
        }

        location = /api/v1/gizlets/github.com/fixture/app/builds/53/submit {
            default_type application/json;
            return 202 '{"repo":"github.com/fixture/app","tag":"v0.2.4-dev.53","status":"checking","status_url":"https://origin.test/api/v1/gizlets/github.com/fixture/app/releases/v0.2.4-dev.53","share_url":"https://origin.test/github.com/fixture/app"}';
        }

        location = /api/v1/gizlets/gizlet.io/fixture/app/install {
            default_type application/json;
            return 200 '{"repo":"gizlet.io/fixture/app","id":"io.gizlet.fixture","tag":"v0.1.0-dev.9","package":{"file":"io.gizlet.fixture-0.1.0-dev.9-aarch64-unknown-linux-gnu-lite.gzl","sha256":"$sha","url":"https://origin.test/assets/gizlet.io/fixture/app/v0.1.0-dev.9/io.gizlet.fixture-0.1.0-dev.9-aarch64-unknown-linux-gnu-lite.gzl?sha256=$sha","assets":[{"name":"common","file":"io.gizlet.fixture-assets-common.gzla","mount":"assets","size":$asset_size,"sha256":"$asset_sha","url":"https://origin.test/assets/gizlet.io/fixture/app/v0.1.0-dev.9/io.gizlet.fixture-assets-common.gzla?sha256=$asset_sha"}]}}';
        }

        location = /api/v1/gizlets/github.com/gizlet/pm-gta-sa/install {
            default_type application/json;
            add_header Cache-Control 'no-store' always;
            add_header X-Seen-Query "\$args" always;
            if (\$arg_split != "2") {
                return 409 '{"error":{"code":"launcher_upgrade_required","message":"upgrade Gizlet Launcher for Schema 5"}}';
            }
            return 200 '{"repo":"github.com/gizlet/pm-gta-sa","id":"io.gizlet.pm-gta-sa","version":"0.1.0","tag":"v0.1.0","package":{"file":"io.gizlet.pm-gta-sa-0.1.0-aarch64-unknown-linux-gnu-lite.gzl","target":"aarch64-unknown-linux-gnu","tier":"lite","entry":"port.sh","size":14820352,"sha256":"$sha","url":"https://origin.test/assets/github.com/gizlet/pm-gta-sa/v0.1.0/io.gizlet.pm-gta-sa-0.1.0-aarch64-unknown-linux-gnu-lite.gzl?sha256=$sha","assets":[{"name":"gamedata","title":"GTA: San Andreas Data","titles":{"zh-CN":"圣安地列斯游戏数据"},"kind":"dir","mount":"","download":false,"required":true,"detect":[{"dirs":["gtasa","gtasa_zh","GTA San Andreas"],"files":["libGTASA.so","CINFO.BIN","assets/Fonts/GTALICENSE-REGULAR.TTF"]}]},{"name":"zh-patch","title":"Simplified Chinese UI Pack","titles":{"zh-CN":"简体中文界面扩展包"},"kind":"dir","mount":"patches/zh","download":true,"required":false,"file":"io.gizlet.pm-gta-sa-assets-zh-patch.gzla","size":$asset_size,"sha256":"$asset_sha","url":"https://origin.test/assets/github.com/gizlet/pm-gta-sa/v0.1.0/io.gizlet.pm-gta-sa-assets-zh-patch.gzla?sha256=$asset_sha"}]},"runtimes":["github.com/gizlet/runtime-pm"]}';
        }

        location = /api/v1/updates {
            default_type application/json;
            add_header Cache-Control 'no-store' always;
            return 200 '{"gizlets":[{"repo":"origin.test/fixture/app","status":"update","package":{"url":"https://origin.test/assets/gizlet.io/fixture/app/v0.1.0-dev.9/io.gizlet.fixture-0.1.0-dev.9-aarch64-unknown-linux-gnu-lite.gzl?sha256=$sha","assets":[{"name":"common","file":"io.gizlet.fixture-assets-common.gzla","mount":"assets","size":$asset_size,"sha256":"$asset_sha","url":"https://origin.test/assets/gizlet.io/fixture/app/v0.1.0-dev.9/io.gizlet.fixture-assets-common.gzla?sha256=$asset_sha"}]}},{"repo":"github.com/fixture/app","status":"update","package":{"url":"https://origin.test/assets/github.com/fixture/app/v1.0.0/app.gzl?sha256=$sha","assets":[{"name":"common","file":"io.gizlet.fixture-assets-common.gzla","mount":"assets","size":$asset_size,"sha256":"$asset_sha","url":"https://origin.test/assets/github.com/fixture/app/v1.0.0/io.gizlet.fixture-assets-common.gzla?sha256=$asset_sha"}]}},{"repo":"github.com/gizlet/pm-gta-sa","status":"update","device_icon_url":"https://origin.test/assets/github.com/gizlet/pm-gta-sa/v0.1.0/icon.png","package":{"url":"https://origin.test/assets/github.com/gizlet/pm-gta-sa/v0.1.0/io.gizlet.pm-gta-sa-0.1.0-aarch64-unknown-linux-gnu-lite.gzl?sha256=$sha","assets":[{"name":"gamedata","kind":"dir","mount":"","download":false,"required":true,"detect":[{"dirs":["gtasa_zh"],"files":["libGTASA.so"]}]},{"name":"zh-patch","kind":"dir","mount":"patches/zh","download":true,"required":false,"file":"io.gizlet.pm-gta-sa-assets-zh-patch.gzla","size":$asset_size,"sha256":"$asset_sha","url":"https://origin.test/assets/github.com/gizlet/pm-gta-sa/v0.1.0/io.gizlet.pm-gta-sa-assets-zh-patch.gzla?sha256=$asset_sha"}]}},{"repo":"gizlet.io/gizlet/castlevania-aria-of-sorrow","status":"update","device_icon_url":"https://origin.test/assets/gizlet.io/gizlet/castlevania-aria-of-sorrow/v0.1.0/icon.png","package":{"url":"https://origin.test/assets/gizlet.io/gizlet/castlevania-aria-of-sorrow/v0.1.0/rom-shell.gzl?sha256=$sha","assets":[{"name":"rom","kind":"file","mount":"rom/castlevania-aria-of-sorrow.gba","download":false,"required":true,"detect":[{"extensions":[".gba"]}]}]}}]}';
        }

        location = /assets/redirect {
            return 302 https://origin.test/device;
        }

        location = /assets/releases/v1.2.3/artifact {
            alias $work/artifact;
            add_header Cache-Control 'public, max-age=3600, immutable';
            add_header X-Checksum-Sha256 $checksum;
        }

        location = /assets/github.com/fixture/app/v1.0.0/app.gzl {
            default_type application/octet-stream;
            add_header Cache-Control 'public, max-age=0, must-revalidate';
            add_header X-Seen-Authorization "\$http_authorization";
            add_header X-Seen-Device "\$http_x_gizlet_device";
            add_header X-Seen-Cookie "\$http_cookie";
            add_header X-Seen-Redirect "\$http_x_gizlet_download_redirect";
            add_header X-Seen-Client-IP "\$http_x_gizlet_client_ip";
            add_header X-Seen-Forwarded-Host "\$http_x_forwarded_host";
            add_header X-Seen-Forwarded-For "\$http_x_forwarded_for";
            return 200 'package-bytes';
        }

        location = /assets/gizlet.io/fixture/app/v0.1.0-dev.9/io.gizlet.fixture-assets-common.gzla {
            alias $work/asset.gzla;
            default_type application/vnd.gizlet.assets+zip;
            add_header Cache-Control 'public, max-age=31536000, immutable';
            add_header X-Checksum-Sha256 $asset_sha;
            add_header X-Seen-Authorization "\$http_authorization";
            add_header X-Seen-Device "\$http_x_gizlet_device";
            add_header X-Seen-Cookie "\$http_cookie";
            add_header X-Seen-Redirect "\$http_x_gizlet_download_redirect";
            add_header X-Seen-Client-IP "\$http_x_gizlet_client_ip";
            add_header X-Seen-Forwarded-Host "\$http_x_forwarded_host";
            add_header X-Seen-Forwarded-For "\$http_x_forwarded_for";
        }

        location = /assets/github.com/fixture/app/v1.0.0/io.gizlet.fixture-assets-common.gzla {
            alias $work/asset.gzla;
            default_type application/vnd.gizlet.assets+zip;
            add_header Cache-Control 'public, max-age=31536000, immutable';
            add_header X-Checksum-Sha256 $asset_sha;
            add_header X-Seen-Authorization "\$http_authorization";
            add_header X-Seen-Device "\$http_x_gizlet_device";
            add_header X-Seen-Cookie "\$http_cookie";
            add_header X-Seen-Redirect "\$http_x_gizlet_download_redirect";
        }

        location = /assets/macos/releases/v1.2.3/Gizlet.dmg {
            default_type application/octet-stream;
            add_header Cache-Control 'public, max-age=31536000, immutable';
            add_header X-Seen-Redirect "\$http_x_gizlet_download_redirect";
            return 200 'dmg-bytes';
        }

        location = /assets/github.com/fixture/app/~videos/11111111-2222-3333-4444-555555555555-0123456789abcdef.mp4 {
            alias $work/asset.gzla;
            default_type video/mp4;
            add_header Cache-Control 'public, max-age=31536000, immutable';
            add_header X-Seen-Authorization "\$http_authorization";
            add_header X-Seen-Redirect "\$http_x_gizlet_download_redirect";
        }

        location = /assets/macos/latest.json {
            default_type application/json;
            add_header Cache-Control 'no-cache';
            add_header X-Seen-Client-IP "\$http_x_gizlet_client_ip";
            add_header X-Seen-Forwarded-Host "\$http_x_forwarded_host";
            return 200 '{"version":"1.0.0"}';
        }

        location = /assets/windows/update.json {
            default_type application/json;
            add_header Cache-Control 'no-cache';
            return 200 '{"version":"1.0.0"}';
        }

        location = /assets/github.com/gizlet/pm-gta-sa/v0.1.0/icon.png {
            default_type image/png;
            add_header X-Seen-Art-CDN "\$http_x_gizlet_store_art_cdn";
            add_header X-Seen-Query "\$args";
            add_header Cache-Control 'public, max-age=31536000, immutable';
            add_header X-Seen-Authorization "\$http_authorization";
            return 200 'png-bytes';
        }
    }
}
EOF
"$nginx" -e stderr -p "$work/" -c "$work/origin.conf" >"$work/origin.log" 2>&1 &
pids+=("$!")

render_mirror() {
  SSL_CERT="$work/cert.pem" SSL_KEY="$work/key.pem" CA_BUNDLE="$work/cert.pem" \
    CACHE_PATH="$work/cache" CACHE_MAX_SIZE=64m CACHE_MIN_FREE=1m \
    HTTP_PORT="$http_port" HTTPS_PORT="$https_port" ORIGIN_HTTPS_PORT="$origin_port" \
    ORIGIN_DOMAIN=origin.test RESOLVER="127.0.0.1:$dns_port" \
    "$here/render.sh" "${1:-mirror.test}" > "$work/mirror.conf"
}
cat > "$work/nginx.conf" <<EOF
daemon off;
pid $work/mirror.pid;
error_log stderr info;
events {}
http {
    access_log off;
    include $work/temp-paths.conf;
    include $work/mirror.conf;
}
EOF

start_mirror() {
  render_mirror "$@"
  "$nginx" -t -e stderr -p "$work/" -c "$work/nginx.conf"
  "$nginx" -e stderr -p "$work/" -c "$work/nginx.conf" >"$work/mirror.log" 2>&1 &
  pids[2]=$!
}

# A header that must not be there. (`! grep` would not do: set -e ignores a negated command.)
absent() {
  if grep -qi "$1" "$work/headers"; then
    echo "unexpected header: $(grep -i "$1" "$work/headers")" >&2
    return 1
  fi
}

body_absent() {
  if grep -Fq "$1" "$work/body"; then
    echo "unexpected body content ($1): $(cat "$work/body")" >&2
    return 1
  fi
}

request() {
  local host="$1" path="$2"
  shift 2
  : > "$work/headers"
  : > "$work/body"
  curl -fsS --noproxy '*' --max-time 3 --cacert "$work/cert.pem" \
    --resolve "$host:$https_port:127.0.0.1" -D "$work/headers" -o "$work/body" \
    "$@" "https://$host:$https_port$path"
}

unset SERVE_SITE CACHE_ENABLED S3_BUCKET DOWNLOAD_CDN_DOMAIN DOWNLOAD_ORIGIN_AUTH_TOKEN DOWNLOAD_ORIGIN_AUTH_TOKEN_FILE DOWNLOAD_REQUIRE_ORIGIN_AUTH
check_ai() {
  request mirror.test /api/v1/chat/completions -H 'Content-Type: application/json' --data '{"stream":false}'
  grep -Fxq '{"content":"https://origin.test/device"}' "$work/body"
  request mirror.test /api/v1/audio/transcriptions -F "file=@$work/recording.wav" -F "model=fixture/asr"
  grep -Fxq '{"text":"https://origin.test/device"}' "$work/body"
}
dd if=/dev/zero of="$work/recording.wav" bs=1048576 count=2 2>/dev/null
# Hosted and GitHub manual build uploads: 16 MiB and 64 MiB parts stream through to the origin on
# both legacy .../blobs/ and build-scoped .../builds/{n}/blobs/ paths, oversized parts and large
# bodies on non-blob API paths stop at the mirror, and other endpoints rewrite URLs without altering
# gizlet.io/... or github.com/... repo keys.
hosted=/api/v1/gizlets/gizlet.io/fixture/app
github_hosted=/api/v1/gizlets/github.com/fixture/app
blob="$hosted/blobs/$sha"
hosted_build_blob="$hosted/builds/9/blobs/$sha"
hosted_asset_blob="$hosted/builds/9/blobs/$asset_sha"
github_blob="$github_hosted/blobs/$sha"
github_build_blob="$github_hosted/builds/53/blobs/$sha"
github_asset_blob="$github_hosted/builds/53/blobs/$asset_sha"
mkdir -p "$work/uploads"
dd if=/dev/urandom of="$work/part" bs=1048576 count=64 2>/dev/null
dd if=/dev/urandom of="$work/part16" bs=1048576 count=16 2>/dev/null
head -c $((65 * 1048576 + 1)) /dev/zero > "$work/oversized-part"
check_hosted() {
  request mirror.test "$blob/1" -X PUT -H 'Content-Type: application/octet-stream' --data-binary "@$work/part"
  grep -q '^HTTP/.* 201' "$work/headers"
  cmp "$work/part" "$work/uploads$blob/1"
  rm "$work/uploads$blob/1"
  request mirror.test "$hosted_build_blob/1" -X PUT -H 'Content-Type: application/octet-stream' --data-binary "@$work/part16"
  grep -q '^HTTP/.* 201' "$work/headers"
  cmp "$work/part16" "$work/uploads$hosted_build_blob/1"
  rm "$work/uploads$hosted_build_blob/1"
  for part_path in "$hosted_asset_blob/1" "$hosted_asset_blob/2" "$github_asset_blob/1" "$github_asset_blob/2"; do
    request mirror.test "$part_path" -X PUT -H 'Content-Type: application/octet-stream' --data-binary "@$work/part16"
    grep -q '^HTTP/.* 201' "$work/headers"
    cmp "$work/part16" "$work/uploads$part_path"
    rm "$work/uploads$part_path"
  done
  request mirror.test "$github_blob/1" -X PUT -H 'Content-Type: application/octet-stream' --data-binary "@$work/part16"
  grep -q '^HTTP/.* 201' "$work/headers"
  cmp "$work/part16" "$work/uploads$github_blob/1"
  rm "$work/uploads$github_blob/1"
  request mirror.test "$github_build_blob/1" -X PUT -H 'Content-Type: application/octet-stream' --data-binary "@$work/part"
  grep -q '^HTTP/.* 201' "$work/headers"
  cmp "$work/part" "$work/uploads$github_build_blob/1"
  rm "$work/uploads$github_build_blob/1"
  request mirror.test "$blob/2" -X PUT -H 'Content-Type: application/octet-stream' --data-binary "@$work/oversized-part" --no-fail
  grep -q '^HTTP/.* 413' "$work/headers"
  [[ ! -e "$work/uploads$blob/2" ]]
  request mirror.test "$github_build_blob/2" -X PUT -H 'Content-Type: application/octet-stream' --data-binary "@$work/oversized-part" --no-fail
  grep -q '^HTTP/.* 413' "$work/headers"
  [[ ! -e "$work/uploads$github_build_blob/2" ]]
  request mirror.test "$hosted/builds" -H 'Content-Type: application/json' --data-binary "@$work/recording.wav" --no-fail
  grep -q '^HTTP/.* 413' "$work/headers"
  request mirror.test "$github_hosted/builds/53/packages" -X PUT -H 'Content-Type: application/json' --data-binary "@$work/recording.wav" --no-fail
  grep -q '^HTTP/.* 413' "$work/headers"
  request mirror.test "$hosted/builds/9/submit" -X POST
  grep -Fq '"repo":"gizlet.io/fixture/app"' "$work/body"
  grep -Fq '"status_url":"https://mirror.test/api/v1/gizlets/gizlet.io/fixture/app/releases/v0.1.0-dev.9"' "$work/body"
  grep -Fq "\"share_url\":\"https://$1/fixture/app\"" "$work/body"
  request mirror.test "$github_hosted/builds/53/submit" -X POST
  grep -Fq '"repo":"github.com/fixture/app"' "$work/body"
  grep -Fq '"status_url":"https://mirror.test/api/v1/gizlets/github.com/fixture/app/releases/v0.2.4-dev.53"' "$work/body"
  grep -Fq "\"share_url\":\"https://$1/github.com/fixture/app\"" "$work/body"
  request mirror.test "$hosted/install?target=aarch64-unknown-linux-gnu&tier=lite&split=1"
  grep -Fq '"repo":"gizlet.io/fixture/app"' "$work/body"
  grep -Fq "\"url\":\"https://mirror.test/assets/gizlet.io/fixture/app/v0.1.0-dev.9/io.gizlet.fixture-0.1.0-dev.9-aarch64-unknown-linux-gnu-lite.gzl?sha256=$sha\"" "$work/body"
  grep -Fq "\"url\":\"https://mirror.test/assets/gizlet.io/fixture/app/v0.1.0-dev.9/io.gizlet.fixture-assets-common.gzla?sha256=$asset_sha\"" "$work/body"
  body_absent 'https://origin.test/'
  request mirror.test /api/v1/updates -H 'Content-Type: application/json' --data '{"target":"aarch64-unknown-linux-gnu","tier":"lite","split":true,"installed":[]}'
  grep -Fq '"repo":"origin.test/fixture/app"' "$work/body"
  grep -Fq '"repo":"github.com/fixture/app"' "$work/body"
  grep -Fq "\"url\":\"https://mirror.test/assets/gizlet.io/fixture/app/v0.1.0-dev.9/io.gizlet.fixture-assets-common.gzla?sha256=$asset_sha\"" "$work/body"
  grep -Fq "\"url\":\"https://mirror.test/assets/github.com/fixture/app/v1.0.0/io.gizlet.fixture-assets-common.gzla?sha256=$asset_sha\"" "$work/body"
  body_absent 'https://origin.test/'
}
check_schema5() {
  local host="$1"
  request "$host" '/api/v1/gizlets/github.com/gizlet/pm-gta-sa/install?target=aarch64-unknown-linux-gnu&tier=lite&split=2'
  grep -q '^HTTP/.* 200' "$work/headers"
  tr -d '\r' < "$work/headers" | grep -Fxqi 'Cache-Control: no-store'
  tr -d '\r' < "$work/headers" | grep -Fxqi 'X-Seen-Query: target=aarch64-unknown-linux-gnu&tier=lite&split=2'
  grep -Fq '"repo":"github.com/gizlet/pm-gta-sa"' "$work/body"
  grep -Fq "\"url\":\"https://$host/assets/github.com/gizlet/pm-gta-sa/v0.1.0/io.gizlet.pm-gta-sa-0.1.0-aarch64-unknown-linux-gnu-lite.gzl?sha256=$sha\"" "$work/body"
  grep -Fq '"name":"gamedata","title":"GTA: San Andreas Data","titles":{"zh-CN":"圣安地列斯游戏数据"},"kind":"dir","mount":"","download":false,"required":true,"detect":' "$work/body"
  grep -Fq "\"url\":\"https://$host/assets/github.com/gizlet/pm-gta-sa/v0.1.0/io.gizlet.pm-gta-sa-assets-zh-patch.gzla?sha256=$asset_sha\"" "$work/body"
  body_absent 'https://origin.test/'

  request "$host" '/api/v1/gizlets/github.com/gizlet/pm-gta-sa/install?target=aarch64-unknown-linux-gnu&tier=lite&split=1' --no-fail
  grep -q '^HTTP/.* 409' "$work/headers"
  grep -Fq '"code":"launcher_upgrade_required"' "$work/body"

  request "$host" /api/v1/updates -H 'Content-Type: application/json' --data '{"target":"aarch64-unknown-linux-gnu","tier":"lite","split":2,"installed":[]}'
  grep -q '^HTTP/.* 200' "$work/headers"
  tr -d '\r' < "$work/headers" | grep -Fxqi 'Cache-Control: no-store'
  grep -Fq '"repo":"github.com/gizlet/pm-gta-sa"' "$work/body"
  grep -Fq '"repo":"gizlet.io/gizlet/castlevania-aria-of-sorrow"' "$work/body"
  grep -Fq "\"device_icon_url\":\"https://$host/assets/github.com/gizlet/pm-gta-sa/v0.1.0/icon.png\"" "$work/body"
  grep -Fq "\"url\":\"https://$host/assets/github.com/gizlet/pm-gta-sa/v0.1.0/io.gizlet.pm-gta-sa-assets-zh-patch.gzla?sha256=$asset_sha\"" "$work/body"
  grep -Fq '"name":"rom","kind":"file","mount":"rom/castlevania-aria-of-sorrow.gba","download":false,"required":true' "$work/body"
  body_absent 'https://origin.test/'
}
start_mirror
for _ in {1..15}; do
  if request mirror.test / 2>/dev/null; then break; fi
  sleep 1
done
grep -Fq 'https://mirror.test/api/v1' "$work/body"
check_ai
check_hosted mirror.test
check_schema5 mirror.test
request mirror.test /api/v1/featured -H 'X-Gizlet-Store-Art-CDN: caller.test'
absent '^X-Seen-Art-CDN:'
request www.mirror.test /device
grep -qi '^Location: https://mirror.test/device' "$work/headers"
curl -fsS --noproxy '*' --max-time 3 --resolve "mirror.test:$http_port:127.0.0.1" \
  -D "$work/headers" -o /dev/null "http://mirror.test:$http_port/api/v1"
grep -q '^HTTP/.* 301' "$work/headers"
grep -qi '^Location: https://mirror.test/api/v1' "$work/headers"
request mirror.test /api/v1
grep -Fq 'https://mirror.test/assets/releases/v1.2.3/artifact' "$work/body"
grep -Fq 'https://mirror.test/device' "$work/body"
request mirror.test /api/v1/os/releases/latest -H 'X-Gizlet-Client-IP: 203.0.113.99' -H 'X-Forwarded-For: 203.0.113.88'
grep -Fq '"manifest_url":"https://mirror.test/assets/releases/v1.2.3/manifest.json"' "$work/body"
grep -Fq '"signature_url":"https://mirror.test/assets/releases/v1.2.3/manifest.json.sig"' "$work/body"
tr -d '\r' < "$work/headers" | grep -Fxqi 'X-Seen-Client-IP: 127.0.0.1'
tr -d '\r' < "$work/headers" | grep -Fxqi 'X-Seen-Forwarded-Host: mirror.test'
grep -qi '^X-Seen-Forwarded-For: .*127\.0\.0\.1' "$work/headers"
request mirror.test /assets/redirect
grep -qi '^Location: https://mirror.test/device' "$work/headers"

artifact=/assets/releases/v1.2.3/artifact
request mirror.test "$artifact" -H 'X-Gizlet-Download-Redirect: 1'
grep -qi '^X-Mirror-Cache: MISS' "$work/headers"
request mirror.test "$artifact"
grep -qi '^X-Mirror-Cache: HIT' "$work/headers"
cmp "$work/artifact" "$work/body"

pkg=/assets/github.com/fixture/app/v1.0.0/app.gzl
asset_pkg=/assets/gizlet.io/fixture/app/v0.1.0-dev.9/io.gizlet.fixture-assets-common.gzla
gh_asset_pkg=/assets/github.com/fixture/app/v1.0.0/io.gizlet.fixture-assets-common.gzla
request mirror.test "$pkg" -H 'Authorization: Bearer device-session' -H 'X-Gizlet-Device: 0123456789abcdef' -H 'Cookie: session_token=drop' -H 'X-Gizlet-Client-IP: 203.0.113.99'
grep -qi '^X-Mirror-Cache: BYPASS' "$work/headers"
grep -qi '^X-Seen-Authorization: Bearer device-session' "$work/headers"
grep -qi '^X-Seen-Device: 0123456789abcdef' "$work/headers"
tr -d '\r' < "$work/headers" | grep -Fxqi 'X-Seen-Client-IP: 127.0.0.1'
tr -d '\r' < "$work/headers" | grep -Fxqi 'X-Seen-Forwarded-Host: mirror.test'
grep -qi '^X-Seen-Forwarded-For: .*127\.0\.0\.1' "$work/headers"
absent '^X-Seen-Cookie: session_token'

# Shared .gzla asset packs bypass mirror cache (non-OS-release) and support Range resume with checksums.
for _ in 1 2; do
  request mirror.test "$asset_pkg?sha256=$asset_sha"
  grep -q '^HTTP/.* 200' "$work/headers"
  grep -qi '^X-Mirror-Cache: BYPASS' "$work/headers"
  grep -qi '^Content-Type: application/vnd.gizlet.assets+zip' "$work/headers"
  grep -qi "^X-Checksum-Sha256: $asset_sha" "$work/headers"
  cmp "$work/asset.gzla" "$work/body"
done
request mirror.test "$asset_pkg?sha256=$asset_sha" -H 'Range: bytes=5-10'
grep -q '^HTTP/.* 206' "$work/headers"
grep -qi "^Content-Range: bytes 5-10/$asset_size" "$work/headers"
grep -qi "^X-Checksum-Sha256: $asset_sha" "$work/headers"
grep -qi '^X-Mirror-Cache: BYPASS' "$work/headers"
printf 'shared' | cmp - "$work/body"
request mirror.test "$asset_pkg?sha256=$asset_sha" -H 'Range: bytes=0-3' \
  -H 'Authorization: Bearer device-session' -H 'X-Gizlet-Device: 0123456789abcdef' \
  -H 'Cookie: session_token=drop' -H 'X-Gizlet-Client-IP: 203.0.113.99'
grep -q '^HTTP/.* 206' "$work/headers"
grep -qi "^Content-Range: bytes 0-3/$asset_size" "$work/headers"
grep -qi "^X-Checksum-Sha256: $asset_sha" "$work/headers"
grep -qi '^X-Mirror-Cache: BYPASS' "$work/headers"
grep -qi '^X-Seen-Authorization: Bearer device-session' "$work/headers"
grep -qi '^X-Seen-Device: 0123456789abcdef' "$work/headers"
tr -d '\r' < "$work/headers" | grep -Fxqi 'X-Seen-Client-IP: 127.0.0.1'
tr -d '\r' < "$work/headers" | grep -Fxqi 'X-Seen-Forwarded-Host: mirror.test'
absent '^X-Seen-Cookie: session_token'
printf 'gzla' | cmp - "$work/body"

for manifest in /assets/macos/latest.json /assets/windows/update.json; do
  request mirror.test "$manifest" -H 'X-Gizlet-Client-IP: 203.0.113.99'
  grep -qi '^X-Mirror-Cache: BYPASS' "$work/headers"
  grep -qi '^Cache-Control: no-cache' "$work/headers"
  if [[ "$manifest" == /assets/macos/latest.json ]]; then
    tr -d '\r' < "$work/headers" | grep -Fxqi 'X-Seen-Client-IP: 127.0.0.1'
    tr -d '\r' < "$work/headers" | grep -Fxqi 'X-Seen-Forwarded-Host: mirror.test'
  fi
done

kill "${pids[2]}"
wait "${pids[2]}"
unset 'pids[2]'
start_mirror hk.origin.test
for _ in {1..15}; do
  if request hk.origin.test /api/v1/os/releases/latest 2>/dev/null; then break; fi
  sleep 1
done
grep -Fq '"manifest_url":"https://hk.origin.test/assets/releases/v1.2.3/manifest.json"' "$work/body"
grep -Fq '"signature_url":"https://hk.origin.test/assets/releases/v1.2.3/manifest.json.sig"' "$work/body"
request hk.origin.test "$artifact" -H 'Range: bytes=5-9'
grep -q '^HTTP/.* 206' "$work/headers"
printf '56789' | cmp - "$work/body"
request hk.origin.test "$hosted/install?target=aarch64-unknown-linux-gnu&tier=lite&split=1"
grep -Fq '"repo":"gizlet.io/fixture/app"' "$work/body"
grep -Fq "\"url\":\"https://hk.origin.test/assets/gizlet.io/fixture/app/v0.1.0-dev.9/io.gizlet.fixture-assets-common.gzla?sha256=$asset_sha\"" "$work/body"
body_absent 'https://origin.test/'
check_schema5 hk.origin.test
request hk.origin.test "$asset_pkg?sha256=$asset_sha" -H 'Range: bytes=5-10'
grep -q '^HTTP/.* 206' "$work/headers"
grep -qi "^Content-Range: bytes 5-10/$asset_size" "$work/headers"
grep -qi "^X-Checksum-Sha256: $asset_sha" "$work/headers"
printf 'shared' | cmp - "$work/body"
kill "${pids[2]}"
wait "${pids[2]}"
unset 'pids[2]'
SERVE_SITE=false CACHE_ENABLED=false S3_BUCKET=unused start_mirror
for _ in {1..15}; do
  if request mirror.test /api/v1 2>/dev/null; then break; fi
  sleep 1
done
grep -Fq 'https://origin.test/device' "$work/body"
grep -Fq 'https://mirror.test/assets/releases/v1.2.3/artifact' "$work/body"
check_ai
check_hosted origin.test
check_schema5 mirror.test
for host in mirror.test www.mirror.test; do
  request "$host" /device --no-fail
  grep -q '^HTTP/.* 404' "$work/headers"
done
request mirror.test /assets/redirect
grep -qi '^Location: https://origin.test/device' "$work/headers"

request mirror.test "$artifact"
grep -qi '^Cache-Control: public, max-age=3600, immutable' "$work/headers"
grep -qi "^X-Checksum-Sha256: $checksum" "$work/headers"
cmp "$work/artifact" "$work/body"
request mirror.test "$artifact" -H 'Range: bytes=5-9'
grep -q '^HTTP/.* 206' "$work/headers"
grep -qi '^Content-Range: bytes 5-9/37' "$work/headers"
grep -qi "^X-Checksum-Sha256: $checksum" "$work/headers"
printf '56789' | cmp - "$work/body"
request mirror.test "$pkg" -H 'Authorization: Bearer device-session' -H 'X-Gizlet-Device: 0123456789abcdef' -H 'Cookie: session_token=drop'
grep -qi '^X-Seen-Authorization: Bearer device-session' "$work/headers"
grep -qi '^X-Seen-Device: 0123456789abcdef' "$work/headers"
absent '^X-Seen-Cookie: session_token'
request mirror.test "$asset_pkg?sha256=$asset_sha"
grep -q '^HTTP/.* 200' "$work/headers"
grep -qi '^Cache-Control: public, max-age=31536000, immutable' "$work/headers"
grep -qi '^Content-Type: application/vnd.gizlet.assets+zip' "$work/headers"
grep -qi "^X-Checksum-Sha256: $asset_sha" "$work/headers"
cmp "$work/asset.gzla" "$work/body"
request mirror.test "$asset_pkg?sha256=$asset_sha" -H 'Range: bytes=5-10'
grep -q '^HTTP/.* 206' "$work/headers"
grep -qi "^Content-Range: bytes 5-10/$asset_size" "$work/headers"
grep -qi "^X-Checksum-Sha256: $asset_sha" "$work/headers"
printf 'shared' | cmp - "$work/body"
for manifest in /assets/macos/latest.json /assets/windows/update.json; do
  request mirror.test "$manifest"
  grep -qi '^Cache-Control: no-cache' "$work/headers"
done
kill "${pids[2]}"
wait "${pids[2]}"
unset 'pids[2]'
DOWNLOAD_CDN_DOMAIN=downloads.test CACHE_ENABLED=false start_mirror
for _ in {1..15}; do
  if request mirror.test /api/v1 2>/dev/null; then break; fi
  sleep 1
done
redirected() {
  local path=$1
  shift
  request mirror.test "$path" "$@"
  grep -q '^HTTP/.* 307' "$work/headers"
  tr -d '\r' < "$work/headers" | grep -Fxqi "Location: https://downloads.test$path"
  grep -qi '^Cache-Control: private, no-store' "$work/headers"
}
request mirror.test "$artifact"
cmp "$work/artifact" "$work/body"
redirected "$artifact" -H 'X-Gizlet-Download-Redirect: 1' -H 'Range: bytes=5-9'
redirected /assets/releases/v1.2.3-dev.4/launcher/bin -H 'X-Gizlet-Download-Redirect: 1'
redirected /assets/releases/v1.2.3/soc/allwinner/h700/gizlet-os-h700.img.gz
redirected /assets/releases/v1.2.3/soc/allwinner/h700/gizlet-os-h700.img.gz -H 'Cookie: session_token=drop'
redirected /assets/windows/releases/v1.2.3/GizletSetup-1.2.3-x64.exe -I
redirected /assets/windows/releases/v1.2.3/GizletSetup-1.2.3-x64.exe -H 'Cookie: session_token=drop'
redirected /assets/macos/releases/v1.2.3/Gizlet.dmg
redirected /assets/macos/releases/v1.2.3/Gizlet.dmg -H 'Cookie: session_token=drop'
redirected "$pkg?sha256=$sha"
redirected "/assets/gizlet.io/fixture/app/v0.1.0/demo.gzl?sha256=$sha"
redirected "$asset_pkg?sha256=$asset_sha"
redirected "$asset_pkg?sha256=$asset_sha" -I
redirected "$asset_pkg?sha256=$asset_sha" -H 'Range: bytes=5-10'
redirected "$gh_asset_pkg?sha256=$asset_sha"
redirected "$gh_asset_pkg?sha256=$asset_sha" -H 'X-Gizlet-Download-Redirect: 1'
redirected "/assets/github.com/gizlet/pm-gta-sa/v0.1.0/io.gizlet.pm-gta-sa-assets-zh-patch.gzla?sha256=$asset_sha"
video_path="/assets/github.com/fixture/app/~videos/11111111-2222-3333-4444-555555555555-0123456789abcdef.mp4"
redirected "$video_path"
redirected "$video_path" -I
redirected "$video_path" -H 'Range: bytes=0-5'
redirected "$video_path" -H 'Cookie: session_token=drop'
for header in 'Authorization: Bearer device-session' 'X-Gizlet-Device: fixture' 'Cookie: session_token=drop'; do
  redirected "$pkg?sha256=$sha" -H "$header"
  redirected "$asset_pkg?sha256=$asset_sha" -H "$header"
done
request mirror.test "$pkg?sha256=$sha" -H 'X-Gizlet-Download-Redirect: 0'
grep -q '^HTTP/.* 200' "$work/headers"
absent '^X-Seen-Redirect: .'
request mirror.test "$asset_pkg?sha256=$asset_sha" -H 'X-Gizlet-Download-Redirect: 0'
grep -q '^HTTP/.* 200' "$work/headers"
absent '^X-Seen-Redirect: .'
cmp "$work/asset.gzla" "$work/body"
request mirror.test "$asset_pkg?sha256=$asset_sha" -H 'X-Gizlet-Download-Redirect: 0' -H 'Range: bytes=5-10'
grep -q '^HTTP/.* 206' "$work/headers"
grep -qi "^Content-Range: bytes 5-10/$asset_size" "$work/headers"
grep -qi "^X-Checksum-Sha256: $asset_sha" "$work/headers"
absent '^X-Seen-Redirect: .'
printf 'shared' | cmp - "$work/body"
upper_asset_sha="$(printf '%s' "$asset_sha" | tr 'a-f' 'A-F')"
for non_cdn_asset in \
  "$asset_pkg" \
  "$asset_pkg?sha256=${asset_sha%?}" \
  "$asset_pkg?sha256=${asset_sha}0" \
  "$asset_pkg?sha256=$upper_asset_sha" \
  "$asset_pkg?sha256=g${asset_sha#?}" \
  "$asset_pkg?sha256=$asset_sha&other=1"; do
  request mirror.test "$non_cdn_asset"
  grep -q '^HTTP/.* 200' "$work/headers"
  cmp "$work/asset.gzla" "$work/body"
done
for bad_ext in .gzlb .gzlaa; do
  request mirror.test "/assets/gizlet.io/fixture/app/v0.1.0-dev.9/io.gizlet.fixture-assets-common${bad_ext}?sha256=$asset_sha" --no-fail
  grep -q '^HTTP/.* 404' "$work/headers"
done
request mirror.test /assets/macos/releases/v1.2.3/Gizlet.dmg -H 'X-Gizlet-Download-Redirect: 0'
grep -q '^HTTP/.* 200' "$work/headers"
absent '^X-Seen-Redirect: .'
request mirror.test /assets/macos/releases/v1.2.3/Gizlet.dmg -I -H 'X-Gizlet-Download-Redirect: 0'
grep -q '^HTTP/.* 200' "$work/headers"
request mirror.test "$artifact" -H 'X-Gizlet-Download-Redirect: 0'
grep -q '^HTTP/.* 200' "$work/headers"
cmp "$work/artifact" "$work/body"
request mirror.test "$artifact" -H 'X-Gizlet-Download-Redirect: 0' -H 'Range: bytes=5-9'
grep -q '^HTTP/.* 206' "$work/headers"
printf '56789' | cmp - "$work/body"
request mirror.test "$pkg?sha256=$sha&other=1"
grep -q '^HTTP/.* 200' "$work/headers"
request mirror.test "$artifact" -H 'X-Gizlet-Download-Redirect: 1' -X POST --no-fail
grep -q '^HTTP/.* 403' "$work/headers"
request mirror.test /api/v1/os/releases/latest -H 'X-Gizlet-Download-Redirect: 1'
grep -Fq 'https://mirror.test/assets/' "$work/body"
for bad in mirror.test www.mirror.test 'https://downloads.test' 'downloads.test/path'; do
  if DOWNLOAD_CDN_DOMAIN="$bad" "$here/render.sh" mirror.test > /dev/null 2>"$work/invalid.log"; then
    echo 'accepted invalid download CDN' >&2
    exit 1
  fi
done

# CDN origin Bearer token authentication: transition mode and strict direct-download blocking.
origin_token="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
printf '%s\n' "$origin_token" > "$work/origin-token"
chmod 600 "$work/origin-token"

kill "${pids[2]}"
wait "${pids[2]}"
unset 'pids[2]'
DOWNLOAD_CDN_DOMAIN=downloads.test CACHE_ENABLED=false \
  DOWNLOAD_ORIGIN_AUTH_TOKEN_FILE="$work/origin-token" DOWNLOAD_REQUIRE_ORIGIN_AUTH=false start_mirror
for _ in {1..15}; do
  if request mirror.test /api/v1 2>/dev/null; then break; fi
  sleep 1
done
redirected "$pkg?sha256=$sha"
request mirror.test "$pkg?sha256=$sha" -H "Authorization: Bearer $origin_token"
grep -q '^HTTP/.* 200' "$work/headers"
absent '^X-Seen-Authorization: .'
request mirror.test "$asset_pkg?sha256=$asset_sha" -H "Authorization: Bearer $origin_token" -H 'Range: bytes=5-10'
grep -q '^HTTP/.* 206' "$work/headers"
absent '^X-Seen-Authorization: .'
printf 'shared' | cmp - "$work/body"
# Transition mode still accepts legacy X-Gizlet-Download-Redirect: 0 during CDN rollout.
request mirror.test "$pkg?sha256=$sha" -H 'X-Gizlet-Download-Redirect: 0'
grep -q '^HTTP/.* 200' "$work/headers"
absent '^X-Seen-Redirect: .'

kill "${pids[2]}"
wait "${pids[2]}"
unset 'pids[2]'
DOWNLOAD_CDN_DOMAIN=downloads.test CACHE_ENABLED=false \
  DOWNLOAD_ORIGIN_AUTH_TOKEN_FILE="$work/origin-token" DOWNLOAD_REQUIRE_ORIGIN_AUTH=true STORE_ART_CDN_DOMAIN=downloads.test start_mirror
for _ in {1..15}; do
  if request mirror.test /api/v1 2>/dev/null; then break; fi
  sleep 1
done
# Only the configured domain reaches the origin. Direct image links keep their revision.
request mirror.test /api/v1/featured -H 'X-Gizlet-Store-Art-CDN: caller.test'
tr -d '\r' < "$work/headers" | grep -Fxqi 'X-Seen-Art-CDN: downloads.test'
grep -Fq 'https://downloads.test/assets/github.com/fixture/app/v1.0.0/~device/icon.png?rev=2.123' "$work/body"
grep -Fq "https://mirror.test/assets/github.com/fixture/app/v1.0.0/app.gzl?sha256=$sha" "$work/body"
request mirror.test '/assets/github.com/gizlet/pm-gta-sa/v0.1.0/icon.png?rev=2.123' -H 'X-Gizlet-Store-Art-CDN: caller.test' -H "Authorization: Bearer $origin_token"
grep -q '^HTTP/.* 200' "$work/headers"
absent '^X-Seen-Authorization:'
absent '^X-Seen-Art-CDN:'
tr -d '\r' < "$work/headers" | grep -Fxqi 'X-Seen-Query: rev=2.123'
tr -d '\r' < "$work/headers" | grep -Fxqi 'Cache-Control: public, max-age=31536000, immutable'
# Authenticated CDN origin pulls bypass 307 and 403 and strip Authorization upstream.
request mirror.test "$pkg?sha256=$sha" -H "Authorization: Bearer $origin_token"
grep -q '^HTTP/.* 200' "$work/headers"
absent '^X-Seen-Authorization: .'
request mirror.test "$asset_pkg?sha256=$asset_sha" -H "Authorization: Bearer $origin_token" -H 'Range: bytes=5-10'
grep -q '^HTTP/.* 206' "$work/headers"
absent '^X-Seen-Authorization: .'
printf 'shared' | cmp - "$work/body"
request mirror.test "$artifact" -H "Authorization: Bearer $origin_token"
grep -q '^HTTP/.* 200' "$work/headers"
cmp "$work/artifact" "$work/body"
request mirror.test /assets/macos/releases/v1.2.3/Gizlet.dmg -H "Authorization: Bearer $origin_token"
grep -q '^HTTP/.* 200' "$work/headers"
request mirror.test "$video_path" -H "Authorization: Bearer $origin_token" -H 'Range: bytes=5-10'
grep -q '^HTTP/.* 206' "$work/headers"
absent '^X-Seen-Authorization: .'
printf 'shared' | cmp - "$work/body"
# Unauthenticated callers still receive 307 on eligible downloads, even if spoofing X-Gizlet-Download-Redirect: 0.
redirected /assets/releases/v1.2.3/soc/allwinner/h700/gizlet-os-h700.img.gz -H 'X-Gizlet-Download-Redirect: 0'
redirected /assets/macos/releases/v1.2.3/Gizlet.dmg -H 'X-Gizlet-Download-Redirect: 0'
redirected "$pkg?sha256=$sha" -H 'X-Gizlet-Download-Redirect: 0'
redirected "$asset_pkg?sha256=$asset_sha" -H 'X-Gizlet-Download-Redirect: 0'
redirected "$video_path" -H 'X-Gizlet-Download-Redirect: 0'
redirected "$video_path" -H 'Authorization: Bearer wrong-origin-token-0000'
redirected "$artifact" -H 'X-Gizlet-Download-Redirect: 1'
redirected "$pkg?sha256=$sha" -H 'Authorization: Bearer wrong-origin-token-0000'
# Unauthenticated direct download bypasses are denied with 403.
for blocked in \
  "$artifact" \
  "$asset_pkg" \
  "$asset_pkg?sha256=${asset_sha%?}" \
  "$asset_pkg?sha256=$asset_sha&other=1" \
  "$pkg" \
  "$pkg?sha256=$sha&other=1" \
  "$video_path?bypass=1" \
  "/assets/github.com/fixture/app/~videos/noncanonical.webm" \
  "/assets/releases/v1.2.3/soc/allwinner/h700/gizlet-os-h700.img.gz?bypass=1"; do
  request mirror.test "$blocked" --no-fail
  grep -q '^HTTP/.* 403' "$work/headers"
  grep -qi '^Cache-Control: private, no-store' "$work/headers"
done
request mirror.test "$artifact" -H 'X-Gizlet-Download-Redirect: 0' --no-fail
grep -q '^HTTP/.* 403' "$work/headers"
request mirror.test "$artifact" -H 'Authorization: Bearer wrong-origin-token-0000' --no-fail
grep -q '^HTTP/.* 403' "$work/headers"
# Non-download metadata, artwork, and API remain accessible; user Authorization stays intact on allowed assets.
for manifest in /assets/macos/latest.json /assets/windows/update.json; do
  request mirror.test "$manifest"
  grep -q '^HTTP/.* 200' "$work/headers"
done
request mirror.test /assets/github.com/gizlet/pm-gta-sa/v0.1.0/icon.png -H 'Authorization: Bearer device-session'
grep -q '^HTTP/.* 200' "$work/headers"
grep -qi '^X-Seen-Authorization: Bearer device-session' "$work/headers"
request mirror.test /api/v1/os/releases/latest
grep -q '^HTTP/.* 200' "$work/headers"

for bad in mirror.test www.mirror.test gizlet.io 'https://downloads.test' 'downloads.test/path'; do
  if STORE_ART_CDN_DOMAIN="$bad" "$here/render.sh" mirror.test > /dev/null 2>"$work/invalid.log"; then
    echo 'accepted invalid STORE_ART_CDN_DOMAIN' >&2
    exit 1
  fi
done
# Origin auth validation errors in render.sh.
if DOWNLOAD_ORIGIN_AUTH_TOKEN="$origin_token" "$here/render.sh" mirror.test > /dev/null 2>"$work/invalid.log"; then
  echo 'accepted DOWNLOAD_ORIGIN_AUTH_TOKEN without DOWNLOAD_CDN_DOMAIN' >&2
  exit 1
fi
if DOWNLOAD_CDN_DOMAIN=downloads.test DOWNLOAD_REQUIRE_ORIGIN_AUTH=true "$here/render.sh" mirror.test > /dev/null 2>"$work/invalid.log"; then
  echo 'accepted DOWNLOAD_REQUIRE_ORIGIN_AUTH=true without token' >&2
  exit 1
fi
if DOWNLOAD_CDN_DOMAIN=downloads.test DOWNLOAD_ORIGIN_AUTH_TOKEN="$origin_token" DOWNLOAD_ORIGIN_AUTH_TOKEN_FILE="$work/origin-token" "$here/render.sh" mirror.test > /dev/null 2>"$work/invalid.log"; then
  echo 'accepted both token and token file' >&2
  exit 1
fi
for bad_tok in 'short' 'has space 0123456789' 'has"quote0123456789' 'has;semi01234567890'; do
  if DOWNLOAD_CDN_DOMAIN=downloads.test DOWNLOAD_ORIGIN_AUTH_TOKEN="$bad_tok" "$here/render.sh" mirror.test > /dev/null 2>"$work/invalid.log"; then
    echo "accepted invalid origin auth token: $bad_tok" >&2
    exit 1
  fi
done
if DOWNLOAD_CDN_DOMAIN=downloads.test DOWNLOAD_ORIGIN_AUTH_TOKEN="$origin_token" DOWNLOAD_REQUIRE_ORIGIN_AUTH=invalid "$here/render.sh" mirror.test > /dev/null 2>"$work/invalid.log"; then
  echo 'accepted invalid DOWNLOAD_REQUIRE_ORIGIN_AUTH value' >&2
  exit 1
fi

kill "${pids[2]}"
wait "${pids[2]}"
unset 'pids[2]'
DOWNLOAD_CDN_DOMAIN=downloads.test CACHE_ENABLED=false \
  IP_SSL_CERT="$work/ip-cert.pem" IP_SSL_KEY="$work/ip-key.pem" \
  PROXY_INCLUDE_FILE="$work/proxy.conf" ACME_ROOT="$work/acme" start_mirror
for _ in {1..15}; do
  if curl -fsS --noproxy '*' --max-time 3 --cacert "$work/ip-cert.pem" \
    -D "$work/headers" -o "$work/body" "https://127.0.0.1:$https_port/api/v1/os/releases/latest" 2>"$work/ip-curl.log"; then break; fi
  sleep 1
done
if ! grep -q '^HTTP/.* 200' "$work/headers"; then
  cat "$work/ip-curl.log" >&2
  cat "$work/headers" >&2
fi
grep -q '^HTTP/.* 200' "$work/headers"
tr -d '\r' < "$work/headers" | grep -Fxqi 'X-Seen-Forwarded-Host: mirror.test'
grep -Fq '"manifest_url":"https://mirror.test/assets/releases/v1.2.3/manifest.json"' "$work/body"
curl -fsS --noproxy '*' --max-time 3 --cacert "$work/ip-cert.pem" \
  -H 'X-Gizlet-Download-Redirect: 1' -D "$work/headers" -o /dev/null \
  "https://127.0.0.1:$https_port/assets/releases/v1.2.3/artifact"
grep -q '^HTTP/.* 307' "$work/headers"
tr -d '\r' < "$work/headers" | grep -Fxqi 'Location: https://downloads.test/assets/releases/v1.2.3/artifact'
request mirror.test /api/v1/os/releases/latest
grep -q '^HTTP/.* 200' "$work/headers"
request www.mirror.test /device
grep -q '^HTTP/.* 301' "$work/headers"
grep -qi '^Location: https://mirror.test/device' "$work/headers"
acme_body="$(curl -fsS --noproxy '*' --max-time 3 "http://127.0.0.1:$http_port/.well-known/acme-challenge/probe")"
[[ "$acme_body" == ip-acme-ok ]]
if IP_SSL_CERT="$work/ip-cert.pem" "$here/render.sh" mirror.test > /dev/null 2>"$work/invalid.log"; then
  echo 'accepted IP_SSL_CERT without IP_SSL_KEY' >&2
  exit 1
fi
if IP_SSL_KEY="$work/ip-key.pem" "$here/render.sh" mirror.test > /dev/null 2>"$work/invalid.log"; then
  echo 'accepted IP_SSL_KEY without IP_SSL_CERT' >&2
  exit 1
fi

kill "${pids[1]}"
wait "${pids[1]}" || true
unset 'pids[1]'
request mirror.test "$artifact" -H "Authorization: Bearer $origin_token" --no-fail
grep -q '^HTTP/.* 502' "$work/headers"
if SERVE_SITE=invalid "$here/render.sh" mirror.test > /dev/null 2>"$work/invalid.log"; then
  echo 'render.sh accepted an invalid SERVE_SITE value' >&2
  exit 1
fi
grep -Fq 'SERVE_SITE must be true or false' "$work/invalid.log"
if CACHE_ENABLED=invalid "$here/render.sh" mirror.test > /dev/null 2>"$work/invalid.log"; then
  echo 'render.sh accepted an invalid CACHE_ENABLED value' >&2
  exit 1
fi
grep -Fq 'CACHE_ENABLED must be true or false' "$work/invalid.log"
if ORIGIN_DOMAIN=origin.test "$here/render.sh" www.origin.test > /dev/null 2>"$work/invalid.log"; then
  echo 'render.sh accepted a hostname used by the origin' >&2
  exit 1
fi
grep -Fq 'the mirror domain conflicts with a Gizlet origin host' "$work/invalid.log"
echo 'Native nginx site, TLS, and download cache modes passed.'
