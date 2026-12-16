#!/bin/bash
# Creates what the Wazuh 5.0 manager container of the acceptance tests needs
# (docker/acc/docker-compose.5.yml): a CA, the certificates of the Server API
# (apid) and of the agent listener (remoted), and the credentials file. Wazuh
# 5.0 images ship neither. Test values only; never use them elsewhere.
set -euo pipefail

DIR="${1:-$(dirname "$0")/../docker/acc/generated}"
mkdir -p "${DIR}/certs"
cd "${DIR}"

if [ ! -f certs/root-ca.pem ]; then
  openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=wazuh-acc-ca" \
    -keyout certs/root-ca-key.pem -out certs/root-ca.pem 2>/dev/null
  for name in apid remoted; do
    openssl req -newkey rsa:2048 -nodes -subj "/CN=wazuh.manager" \
      -keyout "certs/${name}-key.pem" -out "certs/${name}.csr" 2>/dev/null
    printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nsubjectAltName=DNS:wazuh.manager,DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth,clientAuth\n' >"certs/${name}.ext"
    openssl x509 -req -in "certs/${name}.csr" -CA certs/root-ca.pem -CAkey certs/root-ca-key.pem \
      -CAcreateserial -days 30 -extfile "certs/${name}.ext" -out "certs/${name}.pem" 2>/dev/null
    rm -f "certs/${name}.csr" "certs/${name}.ext"
  done
  chmod 644 certs/*.pem
fi

cat >manager.env <<'ENV'
WAZUH_INDEXER_MANAGER_PASSWORD=Acc-Indexer-Pass1.
WAZUH_MANAGER_API_PASSWORD=Acc-Api-Passw0rd.
WAZUH_MANAGER_WUI_PASSWORD=Acc-Wui-Passw0rd.
ENV
chmod 644 manager.env
echo "${DIR}"
