#!/usr/bin/env bash
# Verify the OpenSSL 3.5+ nginx ingress image (TC-2518):
# (a) TLS 1.3 handshakes negotiate X25519MLKEM768, X25519, P-256, and P-384
#     with a single ServerHello (eliminating the P-384 HelloRetryRequest
#     round trip for X25519-first and PQ clients);
# (b) OpenKey's docker-compose.prod.yml inline entrypoint wrapper (#897/#906)
#     extracts setup_nginx_conf cleanly with the PQ ssl_ecdh_curve directive,
#     skips DNS writes on both fast-start and cold/fallback paths, tolerates
#     background certbot errors, and keeps nginx running as PID 1 (#870).
#
# Usage: deploy/ingress/test-pq-tls.sh
#   IMAGE=<ref>   test an existing image instead of building deploy/ingress
#   DOCKER=...    docker command (default: docker)
set -euo pipefail

DOCKER=${DOCKER:-docker}
HERE=$(cd "$(dirname "$0")" && pwd)
REPO_ROOT=$(cd "$HERE/../.." && pwd)
COMPOSE_PATH="$REPO_ROOT/docker-compose.prod.yml"
DOMAIN="api.openkey.so"

RUN_ID="openkey-ingress-pqtest-$$-$RANDOM"
NETWORK="$RUN_ID"
CLIENT="$RUN_ID-client"
CONTAINERS=("$CLIENT")
BUILT_IMAGE=""
TMP_DIR=$(mktemp -d)

cleanup() {
    for c in "${CONTAINERS[@]}"; do
        $DOCKER rm -f "$c" >/dev/null 2>&1 || true
    done
    $DOCKER network rm "$NETWORK" >/dev/null 2>&1 || true
    if [ -n "$BUILT_IMAGE" ]; then
        $DOCKER image rm "$BUILT_IMAGE" >/dev/null 2>&1 || true
    fi
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

[ -f "$COMPOSE_PATH" ] || fail "missing $COMPOSE_PATH"

if [ -z "${IMAGE:-}" ]; then
    IMAGE="$RUN_ID:test"
    BUILT_IMAGE="$IMAGE"
    echo "Building $IMAGE from $HERE..."
    $DOCKER build -q -t "$IMAGE" "$HERE" >/dev/null
fi
echo "Testing image: $IMAGE"

# Verify image metadata preserves upstream entrypoint and CMD (#870 guard).
IMAGE_EP=$($DOCKER inspect -f '{{json .Config.Entrypoint}}' "$IMAGE")
IMAGE_CMD=$($DOCKER inspect -f '{{json .Config.Cmd}}' "$IMAGE")
[ "$IMAGE_EP" = '["/scripts/entrypoint.sh"]' ] || fail "unexpected image Entrypoint: $IMAGE_EP"
[ "$IMAGE_CMD" = '["nginx","-g","daemon off;"]' ] || fail "unexpected image Cmd: $IMAGE_CMD"

# Extract the exact dstack-ingress inline entrypoint wrapper and command from docker-compose.prod.yml.
WRAPPER_FILE="$TMP_DIR/wrapper.sh"
python3 - "$COMPOSE_PATH" "$WRAPPER_FILE" <<'PY'
import pathlib, re, sys

compose_path, out_path = sys.argv[1], sys.argv[2]
lines = pathlib.Path(compose_path).read_text(encoding="utf-8").splitlines()

in_ingress = False
ingress_lines = []
for line in lines:
    if re.match(r"^  dstack-ingress:\s*$", line):
        in_ingress = True
        continue
    if in_ingress:
        if re.match(r"^(  \S|\S)", line):
            break
        ingress_lines.append(line)

if not ingress_lines:
    raise SystemExit("dstack-ingress service not found in docker-compose.prod.yml")

wrapper_lines = []
in_ep = False
in_block = False
block_indent = None
ep_items = []
cmd_items = []
in_cmd = False

for line in ingress_lines:
    if re.match(r"^    entrypoint:\s*$", line):
        in_ep, in_cmd, in_block = True, False, False
        continue
    if re.match(r"^    command:\s*$", line):
        in_cmd, in_ep, in_block = True, False, False
        continue
    if re.match(r"^    [a-zA-Z0-9_-]+:\s*", line):
        in_ep = in_cmd = in_block = False
        continue
    if in_ep:
        if in_block:
            if line.strip() == "":
                wrapper_lines.append("")
                continue
            indent = len(line) - len(line.lstrip(" "))
            if block_indent is None:
                if indent <= 6:
                    in_block = False
                else:
                    block_indent = indent
            if in_block and indent >= block_indent:
                wrapper_lines.append(line[block_indent:])
                continue
            in_block = False
        m = re.match(r"^      - (.+)$", line)
        if m:
            val = m.group(1).strip()
            ep_items.append(val)
            if val == "|":
                in_block = True
    if in_cmd:
        m = re.match(r"^      - (.+)$", line)
        if m:
            val = m.group(1).strip()
            if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
                val = val[1:-1]
            cmd_items.append(val)

if ep_items != ["/bin/bash", "-c", "|", "ingress-wrapper"]:
    raise SystemExit(f"Unexpected dstack-ingress entrypoint items: {ep_items}")
if cmd_items != ["nginx", "-g", "daemon off;"]:
    raise SystemExit(f"Unexpected dstack-ingress command items: {cmd_items}")

wrapper = "\n".join(wrapper_lines).replace("$$", "$") + "\n"
pathlib.Path(out_path).write_text(wrapper, encoding="utf-8")
PY

bash -n "$WRAPPER_FILE" || fail "extracted compose wrapper failed bash -n"
WRAPPER_B64=$(base64 < "$WRAPPER_FILE" | tr -d '\n')

$DOCKER network create "$NETWORK" >/dev/null
$DOCKER run -d --name "$CLIENT" --network "$NETWORK" --entrypoint sleep "$IMAGE" infinity >/dev/null

ip_of() {
    $DOCKER inspect -f "{{(index .NetworkSettings.Networks \"$NETWORK\").IPAddress}}" "$1"
}

# Start an ingress container running the extracted docker-compose.prod.yml wrapper.
# Args: <name> <fast|cold> <certman_exit_code>
start_ingress() {
    local name="$1"
    local mode="$2"
    local certman_rc="$3"
    CONTAINERS+=("$name")

    local setup_script
    setup_script=$(cat <<'CONTAINER_EOF'
set -euo pipefail
mkdir -p /tmp/stub-bin /opt/app-venv/bin
cat >/opt/app-venv/bin/activate <<'ACT'
:
ACT
cat >/opt/app-venv/bin/certbot <<'CB'
#!/bin/bash
exit 0
CB
chmod +x /opt/app-venv/bin/certbot
touch /.venv_bootstrapped

cat >/tmp/stub-bin/dnsman.py <<'STUB'
#!/bin/bash
echo "DNSMAN:$*" >> /tmp/calls.log
exit 99
STUB
cat >/tmp/stub-bin/certman.py <<'STUB'
#!/bin/bash
echo "CERTMAN:$*" >> /tmp/calls.log
exit "${CERTMAN_RC}"
STUB
cat >/tmp/stub-bin/renew-certificate.sh <<'STUB'
#!/bin/bash
echo "RENEW_CERT:$*" >> /tmp/calls.log
if [ ! -s "/etc/letsencrypt/live/${DOMAIN}/fullchain.pem" ]; then
    mkdir -p "/etc/letsencrypt/live/${DOMAIN}"
    openssl req -x509 -newkey rsa:2048 -nodes -days 30 \
        -subj "/CN=${DOMAIN}" -addext "subjectAltName=DNS:${DOMAIN}" \
        -keyout "/etc/letsencrypt/live/${DOMAIN}/privkey.pem" \
        -out "/etc/letsencrypt/live/${DOMAIN}/fullchain.pem" >/dev/null 2>&1
fi
exit 0
STUB
cat >/tmp/stub-bin/generate-evidences.sh <<'STUB'
#!/bin/bash
echo "EVIDENCES" >> /tmp/calls.log
exit 0
STUB
cat >/tmp/stub-bin/renewal-daemon.sh <<'STUB'
#!/bin/bash
echo "RENEWAL_DAEMON" >> /tmp/calls.log
exit 0
STUB
chmod +x /tmp/stub-bin/*

if [ "$TEST_MODE" = "fast" ]; then
    mkdir -p "/etc/letsencrypt/live/${DOMAIN}"
    openssl req -x509 -newkey rsa:2048 -nodes -days 30 \
        -subj "/CN=${DOMAIN}" -addext "subjectAltName=DNS:${DOMAIN}" \
        -keyout "/etc/letsencrypt/live/${DOMAIN}/privkey.pem" \
        -out "/etc/letsencrypt/live/${DOMAIN}/fullchain.pem" >/dev/null 2>&1
fi

# Run the synthetic upstream separately from the ingress config under test.
cat >/tmp/pq-test-upstream.conf <<'UP'
pid /tmp/pq-test-upstream.pid;
error_log /dev/null;
events {}
http {
    access_log off;
    server {
        listen 127.0.0.1:18080;
        location / { return 200 "ok\n"; }
    }
}
UP
nginx -e /dev/null -c /tmp/pq-test-upstream.conf

WRAPPER=$(printf "%s" "$WRAPPER_B64" | base64 -d)
exec /bin/bash -c "$WRAPPER" ingress-wrapper nginx -g "daemon off;"
CONTAINER_EOF
)

    $DOCKER run -d --name "$name" --network "$NETWORK" \
        -e DOMAIN="$DOMAIN" \
        -e PORT=443 \
        -e TARGET_ENDPOINT=http://127.0.0.1:18080 \
        -e CLOUDFLARE_API_TOKEN=test-token \
        -e GATEWAY_DOMAIN=gateway.test.local \
        -e CERTBOT_EMAIL=ops@example.com \
        -e SET_CAA=false \
        -e DNS_PROVIDER=cloudflare \
        -e WRAPPER_B64="$WRAPPER_B64" \
        -e TEST_MODE="$mode" \
        -e CERTMAN_RC="$certman_rc" \
        -e PATH=/tmp/stub-bin:/scripts:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
        --entrypoint /bin/bash "$IMAGE" -c "$setup_script" >/dev/null
}

wait_https_ready() {
    local target_ip="$1"
    local container="$2"
    for _ in $(seq 1 60); do
        if $DOCKER exec "$CLIENT" curl -fsSk --connect-timeout 1 --max-time 2 \
            --resolve "${DOMAIN}:443:${target_ip}" "https://${DOMAIN}/health" 2>/dev/null | grep -qx "ok"; then
            return 0
        fi
        sleep 0.25
    done
    $DOCKER logs "$container" >&2 || true
    fail "$container did not become HTTPS-ready on :443"
}

wait_bootstrapped() {
    local container="$1"
    for _ in $(seq 1 60); do
        if $DOCKER exec "$container" test -f /.bootstrapped 2>/dev/null; then
            return 0
        fi
        sleep 0.25
    done
    $DOCKER logs "$container" >&2 || true
    fail "$container did not finish bootstrap (/.bootstrapped missing)"
}

assert_pid1_nginx() {
    local container="$1"
    local expected_pid="${2:-}"
    local state running restarts pid comm cmdline
    state=$($DOCKER inspect -f '{{.State.Running}} {{.RestartCount}} {{.State.Pid}}' "$container")
    read -r running restarts pid <<<"$state"
    [ "$running" = "true" ] || { $DOCKER logs "$container" >&2 || true; fail "$container is not running ($state)"; }
    [ "$restarts" = "0" ] || fail "$container RestartCount=$restarts (expected 0)"
    if [ -n "$expected_pid" ]; then
        [ "$pid" = "$expected_pid" ] || fail "$container PID changed ($expected_pid -> $pid)"
    fi
    comm=$($DOCKER exec "$container" cat /proc/1/comm 2>/dev/null || true)
    [ "$comm" = "nginx" ] || fail "$container PID 1 comm is '$comm' (expected nginx)"
    cmdline=$($DOCKER exec "$container" cat /proc/1/cmdline 2>/dev/null | tr '\0' ' ' || true)
    case "$cmdline" in
        *"nginx"*"daemon off;"*) ;;
        *) fail "$container PID 1 is not nginx daemon off ($cmdline)" ;;
    esac
}

check_tls_group() {
    local target_ip="$1"
    local offered_groups="$2"
    local expected_pattern="$3"
    local label="$4"
    local out msg_out sh_count

    if [ "$offered_groups" = "default" ]; then
        out=$($DOCKER exec "$CLIENT" openssl s_client \
            -connect "${target_ip}:443" -servername "$DOMAIN" -tls1_3 -brief </dev/null 2>&1 || true)
        msg_out=$($DOCKER exec "$CLIENT" openssl s_client \
            -connect "${target_ip}:443" -servername "$DOMAIN" -tls1_3 -msg </dev/null 2>&1 || true)
    else
        out=$($DOCKER exec "$CLIENT" openssl s_client \
            -connect "${target_ip}:443" -servername "$DOMAIN" -tls1_3 -groups "$offered_groups" -brief </dev/null 2>&1 || true)
        msg_out=$($DOCKER exec "$CLIENT" openssl s_client \
            -connect "${target_ip}:443" -servername "$DOMAIN" -tls1_3 -groups "$offered_groups" -msg </dev/null 2>&1 || true)
    fi

    printf '%s\n' "$out" | grep -q 'CONNECTION ESTABLISHED' || { printf '%s\n' "$out" >&2; fail "$label: TLS handshake failed"; }
    printf '%s\n' "$out" | grep -q 'Protocol version: TLSv1.3' || { printf '%s\n' "$out" >&2; fail "$label: did not negotiate TLSv1.3"; }
    printf '%s\n' "$out" | grep -Eq "$expected_pattern" || { printf '%s\n' "$out" >&2; fail "$label: expected group matching /$expected_pattern/"; }

    sh_count=$(printf '%s\n' "$msg_out" | grep -c 'ServerHello' || true)
    [ "$sh_count" = "1" ] || { printf '%s\n' "$msg_out" >&2; fail "$label: expected 1 ServerHello (no HelloRetryRequest), got $sh_count"; }
    echo "PASS: $label"
}

# --- Test 1: Fast-start path + PQ/classical TLS 1.3 + zero HRR + no-DNS + reload ---
INGRESS_FAST="$RUN_ID-fast"
start_ingress "$INGRESS_FAST" "fast" "0"
FAST_IP=$(ip_of "$INGRESS_FAST")
[ -n "$FAST_IP" ] || fail "missing IP for $INGRESS_FAST"

wait_https_ready "$FAST_IP" "$INGRESS_FAST"
PID_BEFORE=$($DOCKER inspect -f '{{.State.Pid}}' "$INGRESS_FAST")
assert_pid1_nginx "$INGRESS_FAST" "$PID_BEFORE"

# Verify TLS 1.3 negotiation across default, PQ, and classical groups with 1 ServerHello (zero HRR).
check_tls_group "$FAST_IP" "default" \
    'Negotiated TLS1\.3 group: X25519MLKEM768' \
    "TLS 1.3 default negotiates X25519MLKEM768 without HRR"
check_tls_group "$FAST_IP" "X25519MLKEM768" \
    'Negotiated TLS1\.3 group: X25519MLKEM768' \
    "TLS 1.3 explicit X25519MLKEM768 without HRR"
check_tls_group "$FAST_IP" "X25519:secp384r1" \
    'Peer Temp Key: X25519|Negotiated TLS1\.3 group: X25519' \
    "TLS 1.3 X25519-first client negotiates X25519 without P-384 HRR"
check_tls_group "$FAST_IP" "X25519" \
    'Peer Temp Key: X25519|Negotiated TLS1\.3 group: X25519' \
    "TLS 1.3 explicit X25519 without HRR"
check_tls_group "$FAST_IP" "prime256v1" \
    'Peer Temp Key: ECDH, prime256v1|Negotiated TLS1\.3 group: (prime256v1|secp256r1)' \
    "TLS 1.3 explicit P-256 (prime256v1) without HRR"
check_tls_group "$FAST_IP" "secp384r1" \
    'Peer Temp Key: ECDH, secp384r1|Negotiated TLS1\.3 group: secp384r1' \
    "TLS 1.3 explicit P-384 (secp384r1) without HRR"

# Wait for background entrypoint.tolerant.sh to finish bootstrap, reload nginx, and verify PID 1 stability.
wait_bootstrapped "$INGRESS_FAST"
sleep 0.5
assert_pid1_nginx "$INGRESS_FAST" "$PID_BEFORE"

$DOCKER exec "$INGRESS_FAST" bash -n /tmp/entrypoint.no-dns.sh /tmp/entrypoint.tolerant.sh
$DOCKER exec "$INGRESS_FAST" grep -qF 'nginx -s reload || true' /tmp/entrypoint.tolerant.sh
if $DOCKER exec "$INGRESS_FAST" grep -qF 'exec "$@"' /tmp/entrypoint.tolerant.sh; then
    fail "entrypoint.tolerant.sh still contains exec \"\$@\""
fi
$DOCKER exec "$INGRESS_FAST" grep -qF 'ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;' /etc/nginx/conf.d/default.conf

CALLS_FAST=$($DOCKER exec "$INGRESS_FAST" cat /tmp/calls.log)
if printf '%s\n' "$CALLS_FAST" | grep -q '^DNSMAN:'; then
    fail "dnsman.py was called in fast-start path"
fi
printf '%s\n' "$CALLS_FAST" | grep -qx 'CERTMAN:setup' || fail "certman.py setup did not run"
printf '%s\n' "$CALLS_FAST" | grep -qx "RENEW_CERT:${DOMAIN}" || fail "renew-certificate.sh did not run"
printf '%s\n' "$CALLS_FAST" | grep -qx 'EVIDENCES' || fail "generate-evidences.sh did not run"
printf '%s\n' "$CALLS_FAST" | grep -qx 'RENEWAL_DAEMON' || fail "renewal-daemon.sh did not start"

LOGS_FAST=$($DOCKER logs "$INGRESS_FAST" 2>&1)
printf '%s\n' "$LOGS_FAST" | grep -q "valid cert for ${DOMAIN} found: starting nginx first" || fail "missing fast-start log"
printf '%s\n' "$LOGS_FAST" | grep -q "skipping CNAME alias update" || fail "missing CNAME skip log"
printf '%s\n' "$LOGS_FAST" | grep -q "skipping TXT app-address update" || fail "missing TXT skip log"

# Re-verify PQ TLS and HTTPS proxy response after background nginx -s reload.
check_tls_group "$FAST_IP" "X25519MLKEM768" \
    'Negotiated TLS1\.3 group: X25519MLKEM768' \
    "TLS 1.3 X25519MLKEM768 still active after background nginx -s reload"
echo "PASS: fast-start no-DNS wrapper + PQ TLS + reload"

# --- Test 2: Tolerant background failure keeps nginx alive as PID 1 (#870/#897) ---
INGRESS_ERR="$RUN_ID-err"
start_ingress "$INGRESS_ERR" "fast" "1"
ERR_IP=$(ip_of "$INGRESS_ERR")
[ -n "$ERR_IP" ] || fail "missing IP for $INGRESS_ERR"

wait_https_ready "$ERR_IP" "$INGRESS_ERR"
ERR_PID=$($DOCKER inspect -f '{{.State.Pid}}' "$INGRESS_ERR")
wait_bootstrapped "$INGRESS_ERR"
sleep 0.5
assert_pid1_nginx "$INGRESS_ERR" "$ERR_PID"
check_tls_group "$ERR_IP" "X25519MLKEM768" \
    'Negotiated TLS1\.3 group: X25519MLKEM768' \
    "nginx remains PID 1 serving X25519MLKEM768 after background certman error"

# --- Test 3: Cold-start fallback path (no cert) skips DNS and starts nginx as PID 1 ---
INGRESS_COLD="$RUN_ID-cold"
start_ingress "$INGRESS_COLD" "cold" "0"
COLD_IP=$(ip_of "$INGRESS_COLD")
[ -n "$COLD_IP" ] || fail "missing IP for $INGRESS_COLD"

wait_https_ready "$COLD_IP" "$INGRESS_COLD"
assert_pid1_nginx "$INGRESS_COLD"
CALLS_COLD=$($DOCKER exec "$INGRESS_COLD" cat /tmp/calls.log)
if printf '%s\n' "$CALLS_COLD" | grep -q '^DNSMAN:'; then
    fail "dnsman.py was called in cold-start fallback path"
fi
$DOCKER exec "$INGRESS_COLD" grep -qF 'ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;' /etc/nginx/conf.d/default.conf
$DOCKER logs "$INGRESS_COLD" 2>&1 | grep -q 'no cert valid for >1 day: no-DNS fallback entrypoint' || fail "missing cold-start fallback log"
check_tls_group "$COLD_IP" "X25519MLKEM768" \
    'Negotiated TLS1\.3 group: X25519MLKEM768' \
    "cold-start fallback serves X25519MLKEM768 as PID 1 without DNS writes"

echo "ALL PQ TLS & INGRESS WRAPPER CHECKS PASSED"
