#!/usr/bin/env bash
# Runs docker-compose.prod.yml's dstack-ingress entrypoint and command in the image it pins, on both start paths, and
# checks that nothing a caller chose reaches the container's output or a file under /var/log/nginx.
#
# Usage: scripts/test-ingress-access-log.sh
#   INGRESS_ROOTFS=<dir>   use bwrap over an unpacked `crane export` of the pinned image instead of Docker
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d "${TMPDIR:-/var/tmp}/ingress-access-test.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT

env -i PATH="$PATH" HOME="$HOME" DOCKER_IMAGE=example.invalid/api:test \
    docker compose -f "$here/../docker-compose.prod.yml" config --format json 2>"$work/compose-warnings" |
    jq -e '.services["dstack-ingress"]' >"$work/ingress.json" || { cat "$work/compose-warnings" >&2; exit 1; }
image=$(jq -er '.image | select(test("@sha256:[a-f0-9]{64}$"))' "$work/ingress.json")
# Compose prints a literal dollar as $$.
mapfile -d '' -t argv < <(jq -j '(.entrypoint + .command)[] | gsub("\\$\\$"; "$") + "\u0000"' "$work/ingress.json")

read -r -d '' inside <<'INSIDE' || true
set -euo pipefail
mode=$1
shift
fail() { echo "FAIL ($mode): $*" >&2; tail -n 25 /tmp/out/stdout /tmp/out/stderr >&2 2>/dev/null || true; exit 1; }
mkdir -p /tmp/stub-bin /tmp/out /opt/app-venv/bin
export DOMAIN=api.openkey.so PORT=8443 TARGET_ENDPOINT=http://127.0.0.1:8000 SET_CAA=false DNS_PROVIDER=cloudflare
export CLOUDFLARE_API_TOKEN=synthetic GATEWAY_DOMAIN=gateway.example.invalid CERTBOT_EMAIL=ops@example.invalid
export MODE=$mode PATH=/tmp/stub-bin:$PATH
cert=/etc/letsencrypt/live/$DOMAIN

# Stand-ins for what needs the network: Certbot, DNS and the evidence quote. nginx and both entrypoints are the real ones.
echo : >/opt/app-venv/bin/activate
printf '#!/bin/bash\n' >/opt/app-venv/bin/certbot
touch /.venv_bootstrapped
cat >/tmp/stub-bin/make-cert <<'STUB'
#!/bin/bash
mkdir -p "/etc/letsencrypt/live/$DOMAIN"
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=$DOMAIN" \
    -keyout "/etc/letsencrypt/live/$DOMAIN/privkey.pem" -out "/etc/letsencrypt/live/$DOMAIN/fullchain.pem" 2>/dev/null
STUB
# On the fast path nginx serves while this waits, so requests can be sent before the reload that follows it.
cat >/tmp/stub-bin/certman.py <<'STUB'
#!/bin/bash
[ "$MODE" = cold ] || until [ -e /tmp/continue ]; do sleep 0.1; done
STUB
cat >/tmp/stub-bin/renew-certificate.sh <<'STUB'
#!/bin/bash
[ -s "/etc/letsencrypt/live/$DOMAIN/fullchain.pem" ] || make-cert
STUB
printf '#!/bin/bash\necho "DNS write" >>/tmp/dns-writes\nexit 99\n' >/tmp/stub-bin/dnsman.py
printf '#!/bin/bash\n' | tee /tmp/stub-bin/generate-evidences.sh >/tmp/stub-bin/renewal-daemon.sh
chmod +x /tmp/stub-bin/* /opt/app-venv/bin/certbot
[ "$mode" = cold ] || make-cert

# Keep the synthetic upstream out of the ingress's config directory.
cat >/tmp/upstream.conf <<'NGINX'
pid /tmp/upstream.pid;
error_log /dev/null;
events {}
http {
    access_log off;
    server {
        listen 127.0.0.1:8000;
        location /api/secrets { return 444; }
        location / { return 200 "ok\n"; }
    }
}
NGINX
nginx -e /dev/null -c /tmp/upstream.conf
cp /etc/nginx/nginx.conf /tmp/nginx.conf.image

# What the requests below carry, each named after its place.
path=INGRESS-PATH query=INGRESS-QUERY authorization=INGRESS-AUTHORIZATION
cookies=INGRESS-COOKIES referer=INGRESS-REFERER agent=INGRESS-AGENT
forwarded=INGRESS-FORWARDED host=INGRESS-HOST body=INGRESS-BODY
method=INGRESS-METHOD protocol=HTTP/1.7 junk=INGRESS-JUNK sni=INGRESS-SNI
markers=("$path" "$query" "$authorization" "$cookies" "$referer" "$agent" "$forwarded" "$host" "$body" "$method" "$protocol" "$junk" "$sni"
    127.0.0.1 "ok@")

start() {
    "$@" </dev/null >>/tmp/out/stdout 2>>/tmp/out/stderr &
    pid=$!
}
stop() {
    kill -QUIT "$pid"
    wait "$pid" || fail 'nginx did not stop cleanly'
    pid=
}
trap '[ -z "${pid:-}" ] || kill "$pid" 2>/dev/null || true' EXIT
request() {
    curl --disable -ksS --noproxy '*' -o /dev/null -w '%{http_code}' --max-time 5 --resolve "$DOMAIN:$PORT:127.0.0.1" \
        -H "Authorization: Bearer $authorization" -H "Cookie: s=$cookies" -H "X-Forwarded-For: $forwarded" \
        -H "Referer: https://$referer.example.invalid/" -A "$agent" "https://$DOMAIN:$PORT$1" "${@:2}" 2>/dev/null </dev/null
}
expect() {
    local want=$1 got
    shift
    got=$(request "$@") || fail "request did not complete: $*"
    [ "$got" = "$want" ] || fail "HTTP status: wanted $want, got $got for $*"
}
# One raw request, so its first line can hold anything.
raw() {
    printf '%b' "$1" | timeout 5 openssl s_client -quiet -connect "127.0.0.1:$PORT" -servername "${2:-$DOMAIN}" "${@:3}" >/dev/null 2>&1 || true
}
ready() {
    local i
    for ((i = 0; i < 150; i++)); do
        kill -0 "$pid" 2>/dev/null || fail 'the ingress exited before serving requests'
        [ "$(request /health --http2 || true)" != 200 ] || return 0
        sleep 0.1
    done
    fail 'the ingress did not become ready'
}
# Counts how often nginx has taken up its config again, by its own notice.
reloads() { grep -c 'signal 1 (SIGHUP) received.*reconfiguring' /tmp/out/stderr || true; }
await_reload() {
    local i
    for ((i = 0; i < 150; i++)); do
        [ "$(reloads)" -le "$1" ] || { sleep 0.5; return 0; }
        sleep 0.1
    done
    fail 'nginx did not reload'
}
batch() {
    expect 200 "/health?q=$query" --http1.1
    expect 200 "/api/keys/$path?q=$query" --http2
    expect 200 "/api/keys-$path?q=$query" --http1.1
    expect 200 "/api/keys?q=$query" --http1.1 -X POST -d "$body"
    expect 200 "/api/auth/oauth2/token?q=$query" --http1.1 -X "$method"
    expect 200 "/$path/api/keys?q=$query" --http1.1 -H "Host: $host.example.invalid"
    expect 200 "/api/account/%0a%22$path" --http1.1 -X DELETE
    expect 502 "/api/secrets/$path?q=$query" --http1.1 -X PUT
    expect 502 "/api/secrets/$path?q=$query" --http2
    expect 404 "/evidences/$path?q=$query" --http1.1
    expect 414 "/health?q=$query&pad=$(printf '%09000d' 0)" --http1.1
    expect 400 "/health?q=$query" --http1.1 -H "X-Long: $junk$(printf '%040000d' 0)"
    raw "GET /health?q=$query $protocol\\r\\nHost: $host\\r\\nConnection: close\\r\\n\\r\\n"
    raw "GET /$path $junk/9.9\\r\\n\\r\\n"
    raw "$junk\\r\\n\\r\\n"
    raw "GET /health HTTP/1.1\\r\\nHost: $DOMAIN\\r\\nConnection: close\\r\\n\\r\\n" "$sni.example.invalid"
    # HTTP/2 preface, empty SETTINGS, then HEADERS with a literal and invalid HPACK index zero.
    raw "PRI * HTTP/2.0\\r\\n\\r\\nSM\\r\\n\\r\\n\\0000\\0000\\0000\\0004\\0000\\0000\\0000\\0000\\0000\\0000\\0000\\0030\\0001\\0005\\0000\\0000\\0000\\0001\\0000\\0010x-marker\\0014$junk\\0200" "$DOMAIN" -alpn h2
    # Plain HTTP on the TLS port.
    curl --disable -sS --noproxy '*' -o /dev/null --max-time 5 "http://127.0.0.1:$PORT/$path?q=$query" </dev/null || true
    # Bytes that are no TLS at all, and a connection that ends in the middle of the handshake.
    { printf '\026\003\001\377\377%s' "$junk" >"/dev/tcp/127.0.0.1/$PORT"; } 2>/dev/null || true
}
expected() {
    cat <<'ROWS'
GET /health HTTP/1.1 200 200
GET /api/keys HTTP/2.0 200 200
GET <other> HTTP/1.1 200 200
POST /api/keys HTTP/1.1 200 200
<other> /api/auth HTTP/1.1 200 200
GET <other> HTTP/1.1 200 200
DELETE /api/account HTTP/1.1 200 200
PUT /api/secrets HTTP/1.1 502 502
GET /api/secrets HTTP/2.0 502 502
GET /evidences HTTP/1.1 404 -
<other> <other> <other> 414 -
GET /health HTTP/1.1 400 -
GET /health <other> 200 200
<other> <other> <other> 400 -
<other> <other> <other> 400 -
GET /health HTTP/1.1 200 200
<other> <other> HTTP/2.0 000 -
GET <other> HTTP/1.1 400 -
ROWS
}
no_marker() {
    local marker
    for marker in "${markers[@]}"; do
        ! grep -aFq -- "$marker" "$@" || fail "found '$marker' in the output of nginx or of the wrapper"
        ! find /var/log/nginx -type f -exec grep -aFl -- "$marker" {} + | grep -q . || fail "found '$marker' under /var/log/nginx"
    done
    [ -z "$(find /var/log/nginx -type f -size +0c -print -quit)" ] || fail 'nginx wrote a regular log file'
}
rows() {
    grep -a '^{' "$1" | jq -Rr 'fromjson |
        if (keys == ["bytes", "method", "protocol", "request_time", "route", "status", "time",
                     "upstream_connect_time", "upstream_response_time", "upstream_status"])
           and ([.bytes, .request_time] | all(type == "number" and . >= 0))
           and (.status | type == "string" and test("^[0-9]{3}$"))
           and (.time | test("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}[+-][0-9:]{5}$"))
           and ([.upstream_connect_time, .upstream_response_time] | all(test("^([0-9]+\\.[0-9]+|-)?$")))
           and (.upstream_status | test("^([0-9]{3})?$"))
        then "\(.method) \(.route) \(.protocol) \(.status) \(if .upstream_status == "" then "-" else .upstream_status end)"
        else error("unexpected access fields") end'
}

start "$@"
ready
case $mode in
fast) grep -q 'starting nginx first' /tmp/out/stdout || fail 'this was not the fast start path' ;;
cold) grep -q 'no cert valid for >1 day: no-DNS fallback entrypoint' /tmp/out/stdout || fail 'this was not the fallback path' ;;
esac
[ "$(reloads)" = 0 ] || fail 'nginx had reloaded already'
probes=$(grep -c '"/health"' /tmp/out/stdout || true)
batch
if [ "$mode" = fast ]; then touch /tmp/continue; else nginx -s reload 2>>/tmp/out/stderr; fi
await_reload 0
batch
nginx -s reload 2>>/tmp/out/stderr
await_reload 1
expect 200 "/health?q=$query" --http1.1
# Stop the upstream listener, not just one connection. nginx removes its pid file on exit.
nginx -e /dev/null -c /tmp/upstream.conf -s stop
for ((i = 0; i < 50; i++)); do
    [ -e /tmp/upstream.pid ] || break
    sleep 0.1
done
[ ! -e /tmp/upstream.pid ] || fail 'the upstream did not stop'
expect 502 "/api/keys/$path?q=$query" --http1.1
nginx -e /dev/null -c /tmp/upstream.conf
stop
no_marker /tmp/out/stdout /tmp/out/stderr
[ ! -e /tmp/dns-writes ] || fail 'a DNS record was written'
grep -q 'start worker process' /tmp/out/stderr || fail "nginx's own notices are missing from stderr"
rows /tmp/out/stdout | sort >/tmp/actual || fail 'an access record has other fields'
{
    expected
    expected
    for ((i = 0; i < probes; i++)); do echo 'GET /health HTTP/2.0 200 200'; done
    echo 'GET /health HTTP/1.1 200 200'
    echo 'GET /api/keys HTTP/1.1 502 502'
} | sort >/tmp/expected
diff /tmp/expected /tmp/actual >&2 || fail 'the access records do not match the requests'
echo "PASS ($mode): access records, output and log files, before and after reloads"

# `restart: unless-stopped` starts the same container again, over its own changes.
: >/tmp/out/stdout
start "$@"
ready
stop
rows /tmp/out/stdout >/tmp/actual || fail 'an access record has other fields after a restart'
[ -s /tmp/actual ] || fail 'no access record after a restart'
echo "PASS ($mode): the same container started again"

# Anything else than the nginx config this was tried with must keep nginx from starting.
refused() {
    local what=$1 rc=0
    : >/tmp/out/stdout
    timeout 10 "${ingress[@]}" </dev/null >/tmp/out/stdout 2>/tmp/out/refusal || rc=$?
    [ "$rc" = 1 ] || fail "$what: exit status $rc, wanted 1"
    grep -q 'ERROR: unexpected nginx config' /tmp/out/refusal || fail "$what: no reason given"
    ! grep -q 'worker process' /tmp/out/refusal || fail "$what: nginx started"
    rm -rf /etc/nginx/conf.d/00-access-log.conf
    cp /tmp/nginx.conf.image /etc/nginx/nginx.conf
}
ingress=("$@")
cp /tmp/nginx.conf.image /etc/nginx/nginx.conf
sed -i 's|conf\.d/\*\.conf|sites/*.conf|' /etc/nginx/nginx.conf
refused 'another include'
sed -i 's|access_log  /var|access_log /var|' /etc/nginx/nginx.conf
refused 'an access log written otherwise'
sed -i 's|^http {|http {\n    include /etc/nginx/more/*.conf;|' /etc/nginx/nginx.conf
refused 'one more include'
sed -i 's|^    sendfile|    error_log /dev/stderr info;\n    sendfile|' /etc/nginx/nginx.conf
refused 'one more error log'
rm /etc/nginx/nginx.conf
refused 'no nginx.conf'
mkdir -p /etc/nginx/conf.d/00-access-log.conf
refused 'a log config that cannot be written'
cp /scripts/entrypoint.sh /tmp/entrypoint.image
sed -i 's|^    server_name|    access_log /dev/stdout;\n    server_name|' /scripts/entrypoint.sh
refused 'an access log in the server that the image writes'
cp /tmp/entrypoint.image /scripts/entrypoint.sh
printf '# Synthetic extra configuration file.\n' >/etc/nginx/conf.d/extra.conf
refused 'an extra conf.d file'
rm /etc/nginx/conf.d/extra.conf
echo "PASS ($mode): no start with an unexpected nginx config"
INSIDE

for mode in fast cold; do
    if [ -n "${INGRESS_ROOTFS:-}" ]; then
        cp -a "$INGRESS_ROOTFS" "$work/root"
        bwrap --die-with-parent --unshare-all --clearenv --setenv PYTHONPATH /scripts \
            --setenv PATH /scripts:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
            --bind "$work/root" / --proc /proc --dev /dev --tmpfs /run --tmpfs /tmp \
            /bin/bash -c "$inside" ingress-test "$mode" "${argv[@]}" </dev/null
        rm -rf "$work/root"
    else
        docker run --rm --network none --entrypoint /bin/bash "$image" -c "$inside" ingress-test "$mode" "${argv[@]}"
    fi
done
jq -e '.logging == {driver: "json-file", options: {"max-size": "10m", "max-file": "3"}}' "$work/ingress.json" >/dev/null ||
    { echo 'FAIL: the ingress log is not capped at 3 files of 10 MB' >&2; exit 1; }
echo "PASS: $image"
