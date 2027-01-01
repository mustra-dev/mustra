#!/usr/bin/env bash
# Generates the CA and server certificate the control plane uses.
#
# Self-signed rather than a public CA because the agents verify against this
# CA specifically -- pinning to one issuer we control is stronger here than
# trusting the world's, and it costs nothing since the install script
# distributes the CA with the agent anyway.
#
# Usage:
#   ./gen-certs.sh 192.0.2.5                # your host's LAN address
#   ./gen-certs.sh 192.0.2.5 mustra.lan     # any number of extra IPs/names
#   ./gen-certs.sh --add 192.0.2.9          # another address for a broker that has
#                                           # a certificate; keeps the CA and every
#                                           # address the current one names
#   MUSTRA_NATS_SANS="IP:192.0.2.5,DNS:nats" ./gen-certs.sh   # full control
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)/certs"
mkdir -p "$DIR"; cd "$DIR"

# openssl is silent unless it fails: then what it said is the only clue, such
# as an address that is none.
quietly() {
  local out
  if ! out=$("$@" 2>&1); then
    printf '%s\n' "$out" >&2
    rm -f server.csr server.ext server.key.new server.crt.new
    echo "error: openssl could not issue the certificate (see above) for: $SANS" >&2
    exit 1
  fi
}

ADD=false
if [ "${1:-}" = --add ]; then
  ADD=true; shift
  if [ $# -eq 0 ]; then echo "error: --add needs an address or a name" >&2; exit 2; fi
  if [ ! -f ca.crt ] || [ ! -f server.crt ]; then
    echo "error: there is no certificate in $DIR to add to; run $0 <address> instead" >&2; exit 1
  fi
elif [ -f ca.crt ] && [ -f server.crt ]; then
  echo "certs already exist in $DIR -- delete them to regenerate"; exit 0
fi

# The SANs must cover every name an agent might dial: the LAN address, the
# in-compose service name, and localhost. A missing SAN fails verification
# with an error that reads like a trust problem, which sends you looking in
# the wrong place entirely. The names compose needs are always included;
# the address agents use comes from the arguments.
SANS="${MUSTRA_NATS_SANS:-DNS:nats,DNS:localhost,IP:127.0.0.1}"
if [ "$ADD" = true ]; then
  # Whatever the current certificate names, some agent may be using.
  now=$(openssl x509 -in server.crt -noout -ext subjectAltName | tail -n 1 | tr -d ' ' | sed 's/IPAddress:/IP:/g')
  case "$now" in
    DNS:*|IP:*) SANS="$now" ;;
    *) echo "error: could not read the names in $DIR/server.crt; nothing was changed" >&2; exit 1 ;;
  esac
  missing=false
  for extra in "$@"; do
    flag=-checkhost
    if [[ "$extra" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ || "$extra" == *:*:* ]]; then flag=-checkip; fi
    # Judged by what it says: whether a mismatch also fails depends on the version.
    case "$(openssl x509 -in server.crt -noout "$flag" "$extra" 2>&1 || true)" in
      *"does match"*) ;;
      *) missing=true ;;
    esac
  done
  if [ "$missing" = false ]; then echo "the certificate already names $*; nothing was changed"; exit 0; fi
fi
for extra in "$@"; do
  if [[ "$extra" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ || "$extra" == *:*:* ]]; then
    SANS="$SANS,IP:$extra"
  else
    SANS="$SANS,DNS:$extra"
  fi
done
if [ $# -eq 0 ] && [ -z "${MUSTRA_NATS_SANS:-}" ]; then
  echo "warning: no LAN address given; agents on other machines will fail TLS verification." >&2
  echo "         re-run as: $0 <this host's LAN IP>" >&2
fi

# An existing CA is kept: every installed agent verifies the broker against
# it, so replacing it would cut the whole fleet off. Deleting only
# server.crt and server.key and re-running issues a new server certificate
# from it, for the addresses given then (for example to move an older install
# to an ECDSA server key); --add keeps the addresses too.
if [ -f ca.crt ] && [ -f ca.key ]; then
  echo "keeping the existing CA; issuing a new server certificate from it"
elif [ -f ca.crt ]; then
  # Moved off this host, say. A new CA in its place would cut every agent off.
  echo "error: ca.crt is here but its key (ca.key) is not, so no server certificate can be issued from it." >&2
  echo "       Put ca.key back in $DIR. Without it, remove ca.crt as well and reinstall every agent." >&2
  exit 1
else
  quietly openssl req -x509 -newkey rsa:4096 -sha256 -days 3650 -nodes \
    -keyout ca.key -out ca.crt \
    -subj "/CN=mustra control plane CA"
fi

# The server key is ECDSA P-256, not RSA: the broker signs with it in every
# TLS handshake, and a fleet reconnects all at once after a broker restart.
# With an RSA-4096 key, 2,000 agents reconnecting saturated the broker on
# handshakes alone and were still not back after 13 minutes; with P-256
# they were back in 8 seconds. Agents verify it against the CA above as
# before, so changing it needs nothing on the endpoints.
#
# Written beside the current pair and moved into place once both are there.
quietly openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout server.key.new -out server.csr \
  -subj "/CN=mustra-nats"

printf "subjectAltName=%s\nextendedKeyUsage=serverAuth\n" "$SANS" > server.ext
quietly openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -out server.crt.new -days 3650 -sha256 \
  -extfile server.ext

rm -f server.csr server.ext ca.srl
chmod 644 ca.crt server.crt.new
chmod 600 ca.key server.key.new
mv -f server.key.new server.key
mv -f server.crt.new server.crt
echo "generated in $DIR:"
openssl x509 -in server.crt -noout -subject -ext subjectAltName | sed 's/^/  /'
