FROM dstacktee/dstack-ingress:20250924@sha256:40429d78060ef3066b5f93676bf3ba7c2e9ac47d4648440febfdda558aed4b32 AS upstream-scripts

FROM nginx:1.30.9-trixie@sha256:2ece2c0e9b7e6585b9877609bb3d843d8fd336abc61a05b5b11661e313fdc442

# Runtime dependencies required by dstack-ingress scripts (/scripts/entrypoint.sh,
# certman.py, dnsman.py, generate-evidences.sh, renew-certificate.sh).
# python3-pkg-resources is installed explicitly because certman.py imports
# pkg_resources and Debian Trixie's python3-pip no longer pulls it in.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        openssl \
        bash \
        python3 \
        python3-pip \
        python3-pkg-resources \
        python3-requests \
        python3-venv \
        curl \
        jq \
        coreutils \
    && rm -rf /var/lib/apt/lists/* /var/log/* /var/cache/ldconfig/aux-cache

# Restore nginx stdout/stderr log symlinks removed by /var/log/* cleanup so
# container logs do not accumulate on the CVM overlay filesystem.
RUN mkdir -p \
        /etc/letsencrypt \
        /var/www/certbot \
        /usr/share/nginx/html \
        /etc/nginx/conf.d \
        /var/log/nginx \
    && ln -sf /dev/stdout /var/log/nginx/access.log \
    && ln -sf /dev/stderr /var/log/nginx/error.log

COPY --from=upstream-scripts /scripts /scripts
COPY --from=upstream-scripts /etc/.GIT_REV /etc/.GIT_REV

ENV PATH=/scripts:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
ENV PYTHONPATH=/scripts
ENV PYTHONUNBUFFERED=1

# Offer hybrid ML-KEM (X25519MLKEM768) and classical X25519 / P-256 ahead of
# P-384 so TLS 1.3 clients negotiate without a P-384 HelloRetryRequest round
# trip (TC-2518). Keeps setup_nginx_conf() structure intact for the production
# compose entrypoint wrapper.
RUN chmod +x /scripts/*.sh /scripts/*.py \
    && test "$(grep -cF 'ssl_ecdh_curve secp384r1;' /scripts/entrypoint.sh)" = 1 \
    && sed -i 's#ssl_ecdh_curve secp384r1;#ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;#' /scripts/entrypoint.sh \
    && test "$(grep -cF 'ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;' /scripts/entrypoint.sh)" = 1 \
    && ! grep -qF 'ssl_ecdh_curve secp384r1;' /scripts/entrypoint.sh \
    && bash -n /scripts/entrypoint.sh /scripts/get-all-domains.sh /scripts/renew-certificate.sh /scripts/renewal-daemon.sh /scripts/generate-evidences.sh

# Fail-closed build-time assertions: OpenSSL 3.5+, X25519MLKEM768 TLS group
# and KEM algorithm support, nginx running with OpenSSL 3.5+, and valid Python
# scripts.
RUN openssl_ver="$(openssl version)" \
    && printf '%s\n' "$openssl_ver" \
    && printf '%s\n' "$openssl_ver" | grep -Eq '^OpenSSL (3\.([5-9]|[1-9][0-9])|[4-9])\.' \
    && openssl list -tls-groups | tr ':' '\n' | grep -Fxq 'X25519MLKEM768' \
    && openssl list -kem-algorithms | grep -Eq '^[[:space:]]*X25519MLKEM768([[:space:]]|$)' \
    && nginx_v="$(nginx -V 2>&1)" \
    && printf '%s\n' "$nginx_v" \
    && { printf '%s\n' "$nginx_v" | grep -Eq 'running with OpenSSL (3\.([5-9]|[1-9][0-9])|[4-9])\.' \
         || { printf '%s\n' "$nginx_v" | grep -Eq 'built with OpenSSL (3\.([5-9]|[1-9][0-9])|[4-9])\.' \
              && ! printf '%s\n' "$nginx_v" | grep -q 'running with OpenSSL'; }; } \
    && python3 -m py_compile /scripts/*.py /scripts/dns_providers/*.py \
    && python3 -c 'import certman, dnsman' \
    && rm -rf /scripts/__pycache__ /scripts/dns_providers/__pycache__

ENTRYPOINT ["/scripts/entrypoint.sh"]
CMD ["nginx", "-g", "daemon off;"]
