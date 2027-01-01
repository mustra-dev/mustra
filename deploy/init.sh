#!/usr/bin/env bash
# First-run bootstrap for the compose stack, and the upgrade step for an
# existing one. Idempotent: it never overwrites a value already in .env or
# existing certificates, only adds what a newer version needs, so running
# it twice is safe.
#
#   ./init.sh --start               # bootstrap, build and start the stack
#   ./init.sh                       # bootstrap only; detect the LAN address
#   ./init.sh --ip 192.0.2.5        # or name the address yourself
#   ./init.sh --public-hostname mustra.example.com
#                                   # console will sit behind HTTPS: public
#                                   # URL and OIDC redirect filled in
#   MUSTRA_CONSOLE_PORT=18080 MUSTRA_NATS_PORT=14222 ./init.sh --start
#                                   # publish on other host ports (first run
#                                   # records them in .env)
#
# It does three things that every fresh install needs and that, left to a
# README, get skipped: writes .env with generated secrets rather than the
# example placeholders (which the server refuses to run on), generates the
# NATS certificates whose SANs must include the LAN address agents dial,
# and records that address so the install scripts hand it to new agents.
set -euo pipefail
cd "$(dirname "$0")"

IP=""
PUBLIC_HOSTNAME=""
START=false
while [ $# -gt 0 ]; do
  case "$1" in
    --ip|--public-hostname)
      if [ $# -lt 2 ]; then echo "error: $1 needs a value" >&2; exit 2; fi
      if [ "$1" = --ip ]; then IP="$2"; else PUBLIC_HOSTNAME="$2"; fi
      shift 2 ;;
    --start) START=true; shift ;;
    --insecure-http)
      echo "error: --insecure-http was removed: enrollment tokens and sign-ins would cross the network in the clear." >&2
      echo "Use --public-hostname <name> with HTTPS in front, or reach the console over an SSH tunnel." >&2
      exit 2 ;;
    -h|--help) sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
case "$PUBLIC_HOSTNAME" in
  */*) echo "error: --public-hostname takes the name only, such as mustra.example.com, not '$PUBLIC_HOSTNAME'" >&2; exit 2 ;;
esac

# The host ports the console and the broker are published on. The
# containers listen on 8080/4222 regardless; only the host side moves, for
# a host where something else already holds those (or a second stack, such
# as the end-to-end tests). An existing .env's choice wins over the default.
# No .env must succeed with no output: the assignments below take this
# function's status, and under set -e a failure ends the script silently.
existing_port() { [ -f .env ] || return 0; sed -n "s|^$1=||p" .env | head -1; }
CONSOLE_PORT="${MUSTRA_CONSOLE_PORT:-$(existing_port MUSTRA_CONSOLE_PORT)}"
CONSOLE_PORT="${CONSOLE_PORT:-8080}"
NATS_PORT="${MUSTRA_NATS_PORT:-$(existing_port MUSTRA_NATS_PORT)}"
NATS_PORT="${NATS_PORT:-4222}"
for port in "$CONSOLE_PORT" "$NATS_PORT"; do
  case "$port" in
    ''|*[!0-9]*) echo "error: port '$port' is not a number" >&2; exit 2 ;;
  esac
done

# Preflight. Every check here is something that otherwise fails much later,
# in the middle of a ten-minute image build, with an error that does not name
# the thing that is actually wrong.
fail() { echo "error: $*" >&2; exit 1; }

command -v openssl >/dev/null || fail "openssl is required (apt install openssl / brew install openssl)"
command -v docker  >/dev/null || fail "docker is required -- see https://docs.docker.com/engine/install/"
docker info >/dev/null 2>&1 ||
  fail "the docker daemon is not reachable. Start it, or add yourself to the 'docker' group and log in again."
docker compose version >/dev/null 2>&1 ||
  fail "docker compose v2 is required (you may have the older 'docker-compose'). See https://docs.docker.com/compose/install/"

# Both are published to the host, so a conflict means one of them silently
# does not come up rather than a port clash you can read. Only on a genuine
# first run: after that the thing holding 8080 is this stack. Deciding that
# from `docker compose ps` does not work — compose names the project after
# this directory, so a second checkout in a directory also called deploy/
# reports the first one's containers as its own.
port_in_use() {
  local port=$1
  if command -v ss >/dev/null; then
    ss -ltn "sport = :$port" 2>/dev/null | grep -q LISTEN
  elif command -v lsof >/dev/null; then
    lsof -nP -iTCP:"$port" -sTCP:LISTEN >/dev/null 2>&1
  elif command -v netstat >/dev/null; then
    netstat -an 2>/dev/null | grep -Eq "[.:]$port[[:space:]].*LISTEN"
  else
    # Last resort: try to connect. Something answering is something listening.
    (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null
  fi
}
if [ ! -f .env ]; then
  if ! command -v ss >/dev/null && ! command -v lsof >/dev/null && ! command -v netstat >/dev/null; then
    echo "note: neither ss, lsof nor netstat is installed; checking ports by connecting to them" >&2
  fi
  for port in "$CONSOLE_PORT" "$NATS_PORT"; do
    if port_in_use "$port"; then
      fail "port $port is already in use; stop whatever holds it, or publish on another one with MUSTRA_CONSOLE_PORT / MUSTRA_NATS_PORT"
    fi
  done
fi

# The build cross-compiles seven agent binaries and packages a Python runtime
# for each. Running out of room halfway through leaves an unusable cache.
avail_mb=$(df -Pm . | awk 'NR==2 {print $4}')
if [ -n "${avail_mb:-}" ] && [ "$avail_mb" -lt 6000 ]; then
  echo "warning: only ${avail_mb} MB free here; the image build wants ~6 GB" >&2
fi

if [ -z "$IP" ]; then
  # The address of the interface that carries the default route, which is
  # the one other machines on the LAN reach this host at.
  if [ "$(uname)" = "Darwin" ]; then
    IP="$(route -n get default 2>/dev/null | awk '/interface:/{print $2}' | xargs -I{} ipconfig getifaddr {} 2>/dev/null || true)"
  elif command -v ip >/dev/null; then
    IP="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}' | head -1 || true)"
  fi
  # Without iproute2 (minimal images), the first address hostname reports.
  if [ -z "$IP" ] && hostname -I >/dev/null 2>&1; then
    IP="$(hostname -I | awk '{print $1}')"
  fi
fi
if [ -z "$IP" ]; then
  echo "could not detect this host's LAN address; pass --ip <address>" >&2
  exit 1
fi

secret() { openssl rand -base64 32 | tr -d '/+=' | cut -c1-32; }

# The auth-callout account key (nkey seed + public key) and the agent update
# signing key. Generated once; agents pin the update key when they enroll,
# so it must not change underneath them.
gen_callout() {
  local out
  out=$(./nats/gen-callout-key.sh) || fail "could not generate the NATS auth callout key (needs OpenSSL 1.1.1+)"
  CALLOUT_SEED=$(printf '%s\n' "$out" | sed -n 1p)
  CALLOUT_ISSUER=$(printf '%s\n' "$out" | sed -n 2p)
}
gen_signing_key() {
  openssl genpkey -algorithm ed25519 -outform DER 2>/dev/null | tail -c 32 | openssl base64 -A ||
    fail "could not generate the agent update signing key (needs OpenSSL 1.1.1+)"
}

PUBLIC_URL=""
ALLOW_HTTP=false
if [ -n "$PUBLIC_HOSTNAME" ]; then
  PUBLIC_URL="https://$PUBLIC_HOSTNAME"
fi

# env_get / env_add read and append .env entries without touching others.
env_get() { sed -n "s|^$1=||p" .env | head -1; }
env_add() {
  if grep -q "^$1=" .env; then
    sed -i.bak "s|^$1=.*|$1=$2|" .env && rm -f .env.bak
  else
    # A file saved without a newline at its end would get this on its last line.
    if [ -n "$(tail -c 1 .env)" ]; then echo >> .env; fi
    printf '%s=%s\n' "$1" "$2" >> .env
  fi
}

# The one piece of configuration that cannot be changed later without
# revisiting every endpoint: the address baked into each agent's installer.
# The server takes it from .env at its first start only; after that the
# setting in the console counts. The CA stays whatever the address is: every
# installed agent verifies the broker against it.
agent_note() {
  local url
  url=$(env_get MUSTRA_AGENT_NATS_URL)
  cat <<NOTE
New agents are told to connect to ${url:-the address in Settings}, unless it was changed in the
console. If your endpoints cannot reach that address:

  ./nats/gen-certs.sh --add <address>   # a certificate that names it as well
  docker compose up -d --force-recreate nats

Then set the address as MUSTRA_AGENT_NATS_URL in .env if the server has never
been started, otherwise in the console under Administration -> Settings ->
Agent Behavior -> Agent-facing NATS URL.
NOTE
}

# Docker before 29 refuses the empty network config that compose sends when
# MUSTRA_NETWORK_SUBNET and MUSTRA_TOOLS_SUBNET are unset ("invalid subnet"),
# at the end of the image build. So there Docker is asked which subnets it
# would choose, and they are recorded. Networks that already exist are left
# alone, and so are subnets somebody set.
pin_subnets() {
  local major project missing="" key other subnet probe n=0
  major=$(docker version --format '{{.Server.Version}}' 2>/dev/null | cut -d. -f1)
  case "$major" in ''|*[!0-9]*) return 0 ;; esac
  if [ "$major" -ge 29 ]; then return 0; fi
  for key in MUSTRA_NETWORK_SUBNET MUSTRA_TOOLS_SUBNET; do
    if [ -z "$(env_get "$key")" ]; then missing="$missing $key"; fi
  done
  if [ -z "$missing" ]; then return 0; fi
  project=$(docker compose config 2>/dev/null | sed -n 's/^name: //p' | head -1)
  if [ -n "$(docker network ls -q --filter "label=com.docker.compose.project=${project:-deploy}" 2>/dev/null)" ]; then return 0; fi
  # All probes exist at once, so that Docker gives each a subnet of its own.
  # One more than needed: a subnet set by hand may be the one it picks first.
  local probes="" free=""
  for n in 1 2 3; do
    probe="mustra-subnet-probe-$$-$n"
    docker network create "$probe" >/dev/null 2>&1 || break
    probes="$probes $probe"
    free="$free $(docker network inspect -f '{{(index .IPAM.Config 0).Subnet}}' "$probe" 2>/dev/null)"
  done
  for probe in $probes; do docker network rm "$probe" >/dev/null 2>&1 || true; done
  for key in $missing; do
    other=" $(env_get MUSTRA_NETWORK_SUBNET) $(env_get MUSTRA_TOOLS_SUBNET) "
    for subnet in $free; do
      case "$other" in *" $subnet "*) continue ;; esac
      env_add "$key" "$subnet"
      echo "set $key=$subnet (Docker $major cannot choose it by itself here)"
      break
    done
    if [ -z "$(env_get "$key")" ]; then
      echo "warning: could not find a free subnet; set $key in .env (see .env.example) before starting" >&2
    fi
  done
}

EXISTING_INSTALL=false
if [ -f .env ]; then
  EXISTING_INSTALL=true
  # An existing install: add what this version needs and change nothing
  # else. The legacy agent password stays, so the agents already out there
  # keep reporting while they move to credentials of their own.
  echo ".env already exists; keeping every value in it"
  chmod 600 .env
  if [ -z "$(env_get MUSTRA_NATS_CALLOUT_SEED)" ] || [ -z "$(env_get MUSTRA_NATS_CALLOUT_ISSUER)" ]; then
    gen_callout
    env_add MUSTRA_NATS_CALLOUT_SEED "$CALLOUT_SEED"
    env_add MUSTRA_NATS_CALLOUT_ISSUER "$CALLOUT_ISSUER"
    # First run of this version (the callout key was missing), so no agent
    # has pinned an update key yet: safe to add one now.
    if [ -z "$(env_get MUSTRA_AGENT_SIGNING_KEY)" ] && [ -z "$(env_get MUSTRA_AGENT_SIGNING_PUBKEY)" ]; then
      env_add MUSTRA_AGENT_SIGNING_KEY "$(gen_signing_key)"
    fi
    echo "added the per-agent identity keys to .env (auth callout, update signing)"
  fi
  if [ -z "$(env_get MUSTRA_NATS_SYS_PASSWORD)" ]; then
    env_add MUSTRA_NATS_SYS_PASSWORD "$(secret)"
    echo "added MUSTRA_NATS_SYS_PASSWORD (revoked agents are disconnected at once; restart nats and server)"
  fi
  if [ -n "$PUBLIC_URL" ] && [ -z "$(env_get MUSTRA_PUBLIC_URL)" ]; then
    env_add MUSTRA_PUBLIC_URL "$PUBLIC_URL"
    echo "set MUSTRA_PUBLIC_URL=$PUBLIC_URL"
  elif [ -n "$PUBLIC_URL" ] && [ "$(env_get MUSTRA_PUBLIC_URL)" != "$PUBLIC_URL" ]; then
    echo "note: .env keeps MUSTRA_PUBLIC_URL=$(env_get MUSTRA_PUBLIC_URL); edit it there to use $PUBLIC_URL" >&2
  fi
  if [ -n "$PUBLIC_URL" ] && [ -z "$(env_get MUSTRA_OIDC_REDIRECT_URL)" ]; then
    env_add MUSTRA_OIDC_REDIRECT_URL "$PUBLIC_URL/auth/callback"
  fi
  if [ -z "$(env_get MUSTRA_PUBLIC_URL)" ]; then
    echo "note: MUSTRA_PUBLIC_URL is not set. Confirm the console's public URL under Settings -> Agent identity," >&2
    echo "      or re-run with --public-hostname <name>; install and update links are not served until it is." >&2
  fi
else
  # Without a public hostname the console is still reachable for setup over
  # an SSH tunnel (http://localhost:8080 counts as secure to a browser), and
  # the public URL is then entered in Settings.
  cookie_secure=true
  oidc_redirect=""
  if [ -n "$PUBLIC_HOSTNAME" ]; then
    oidc_redirect="https://$PUBLIC_HOSTNAME/auth/callback"
  fi
  # An IPv6 address needs brackets in a URL.
  case "$IP" in *:*) url_host="[$IP]" ;; *) url_host="$IP" ;; esac
  gen_callout
  # A fresh install has no agents holding the old shared password, so it
  # gets none: MUSTRA_NATS_AGENT_PASSWORD stays empty.
  sed \
    -e "s|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=$(secret)|" \
    -e "s|^MUSTRA_NATS_SERVER_PASSWORD=.*|MUSTRA_NATS_SERVER_PASSWORD=$(secret)|" \
    -e "s|^MUSTRA_NATS_SYS_PASSWORD=.*|MUSTRA_NATS_SYS_PASSWORD=$(secret)|" \
    -e "s|^MUSTRA_NATS_AGENT_PASSWORD=.*|MUSTRA_NATS_AGENT_PASSWORD=|" \
    -e "s|^MUSTRA_NATS_CALLOUT_SEED=.*|MUSTRA_NATS_CALLOUT_SEED=$CALLOUT_SEED|" \
    -e "s|^MUSTRA_NATS_CALLOUT_ISSUER=.*|MUSTRA_NATS_CALLOUT_ISSUER=$CALLOUT_ISSUER|" \
    -e "s|^MUSTRA_AGENT_SIGNING_KEY=.*|MUSTRA_AGENT_SIGNING_KEY=$(gen_signing_key)|" \
    -e "s|^MUSTRA_PUBLIC_URL=.*|MUSTRA_PUBLIC_URL=$PUBLIC_URL|" \
    -e "s|^MUSTRA_ALLOW_INSECURE_PUBLIC_URL=.*|MUSTRA_ALLOW_INSECURE_PUBLIC_URL=$ALLOW_HTTP|" \
    -e "s|^MUSTRA_CREDENTIAL_ENCRYPTION_KEY=.*|MUSTRA_CREDENTIAL_ENCRYPTION_KEY=$(openssl rand -hex 32)|" \
    -e "s|^MUSTRA_COOKIE_SECURE=.*|MUSTRA_COOKIE_SECURE=$cookie_secure|" \
    -e "s|^MUSTRA_OIDC_REDIRECT_URL=.*|MUSTRA_OIDC_REDIRECT_URL=$oidc_redirect|" \
    -e "s|^MUSTRA_AGENT_NATS_URL=.*|MUSTRA_AGENT_NATS_URL=tls://$url_host:$NATS_PORT|" \
    .env.example > .env
  # Recorded only when they differ from the defaults, so a later plain
  # `docker compose up` publishes on the same ports this run chose.
  if [ "$CONSOLE_PORT" != 8080 ]; then printf 'MUSTRA_CONSOLE_PORT=%s\n' "$CONSOLE_PORT" >> .env; fi
  if [ "$NATS_PORT" != 4222 ]; then printf 'MUSTRA_NATS_PORT=%s\n' "$NATS_PORT" >> .env; fi
  chmod 600 .env
  echo "wrote .env with generated secrets"
  if [ -z "$PUBLIC_URL" ]; then
    echo "note: no public URL yet. Re-run with --public-hostname <name> (HTTPS in front), or enter it under" >&2
    echo "      Settings -> Agent identity after signing in." >&2
  fi
fi

# The release to pull, apart from the secrets (version.env.example). An
# existing install that pinned a tag in .env keeps it.
if [ ! -f version.env ]; then
  tag=$(env_get MUSTRA_IMAGE_TAG)
  sed "s|^MUSTRA_IMAGE_TAG=.*|MUSTRA_IMAGE_TAG=${tag:-latest}|" version.env.example > version.env
  echo "wrote version.env (MUSTRA_IMAGE_TAG=${tag:-latest})"
fi

if [ -f nats/certs/ca.crt ] && [ -f nats/certs/server.crt ]; then
  echo "NATS certificates already exist; leaving them alone"
else
  # The address agents already use stays in the certificate as well, or a new
  # one issued for another address would cut them off.
  agent_host=$(env_get MUSTRA_AGENT_NATS_URL | sed -e 's|^[a-z]*://||' -e 's|:[0-9]*$||' -e 's|^\[\(.*\)\]$|\1|')
  if [ "$agent_host" = "$IP" ] || [ "$agent_host" = "$PUBLIC_HOSTNAME" ]; then agent_host=""; fi
  ./nats/gen-certs.sh "$IP" ${PUBLIC_HOSTNAME:+"${PUBLIC_HOSTNAME%%:*}"} ${agent_host:+"$agent_host"}
fi

pin_subnets

# No credential is generated here any more. A password written to .env is a
# password somebody has to find and copy before they can log in, and it sits
# in a file afterwards; the console asks for one instead, the first time
# somebody opens it, and nothing has to be rotated because nothing was
# issued. sign_in_note says so wherever this script tells you what is next.
console_url() {
  local u
  u=$(env_get MUSTRA_PUBLIC_URL)
  echo "${u:-http://localhost:$CONSOLE_PORT (through an SSH tunnel: ssh -L $CONSOLE_PORT:localhost:$CONSOLE_PORT <this host>)}"
}
sign_in_note() {
  if [ "$EXISTING_INSTALL" = true ]; then
    # An upgrade: the administrator already exists (possibly only in the
    # database, from the setup page), so there is no setup link to open.
    echo "Existing install: sign in at $(console_url) as before."
  elif grep -qE '^MUSTRA_(BREAKGLASS|BACKDOOR)_PASSWORD=.+' .env 2>/dev/null; then
    echo "Sign in at $(console_url) with the account already set in .env."
  else
    cat <<NOTE
Open the one-time setup link the server prints at first start to create the
first administrator:

  docker compose logs server | grep "FIRST-RUN SETUP"

The link carries a setup token, so reaching the console first is not enough
to claim it. Its host is the console as the server sees it; use
$(console_url) if that differs.
NOTE
  fi
}

next_step() {
  if [ "$EXISTING_INSTALL" = true ]; then
    # Not a plain `docker compose up --build`: a build without versions
    # serves agents that cannot be offered to existing endpoints.
    echo "  ./init.sh --start            # builds this checkout and restarts the stack with it"
  else
    echo "  ./init.sh --start            # or: docker compose up -d --build --wait"
  fi
}

if [ "$START" = false ]; then
  cat <<MSG

Bootstrapped. Next:

$(next_step)

$(sign_in_note)

$(agent_note)
MSG
  exit 0
fi

# Both images are built, never pulled: script-tools has no published image
# for most installs, and `server` must match this checkout anyway. --wait
# returns when the console answers /healthz, so the message below is true
# by the time it prints rather than something to go and verify.
# Stamp the build with what this checkout is, as `make image` does, so the
# console's About page and footer say which version is running rather than
# "dev". A value already in the environment wins.
if git -C .. rev-parse --git-dir >/dev/null 2>&1; then
  : "${MUSTRA_VERSION:=$(git -C .. describe --tags --always --dirty 2>/dev/null | sed 's/^v//')}"
  : "${MUSTRA_COMMIT:=$(git -C .. rev-parse --short HEAD 2>/dev/null)}"
fi
: "${MUSTRA_BUILD_TIME:=$(date -u +%Y-%m-%dT%H:%M:%SZ)}"
export MUSTRA_VERSION MUSTRA_COMMIT MUSTRA_BUILD_TIME

# Agents have a version of their own. Without one the build gives them the
# server's, and every server-only change tells every endpoint it is behind.
# The newest release in the changelog names the agents that belong to this
# checkout; what git describe adds for commits since the tag is kept.
if [ -z "${MUSTRA_AGENT_VERSION:-}" ] && [ -z "$(env_get MUSTRA_AGENT_VERSION)" ]; then
  agent_release=$(awk '/^## [0-9]/ { on = 1 } on && /^Server [0-9.]+ and agents [0-9]+\.[0-9]+\.[0-9]+/ { sub(/\.$/, "", $5); print $5; exit }' ../CHANGELOG.md 2>/dev/null || true)
  if [ -n "$agent_release" ]; then
    MUSTRA_AGENT_VERSION="$agent_release$(printf '%s' "${MUSTRA_VERSION:-}" | sed -n 's/^[0-9]*\.[0-9]*\.[0-9]*\(-.*\)$/\1/p')"
    # An agent refuses a version older than its own. Where an earlier start
    # gave agents the server's number, they only keep getting updates if
    # this one does too.
    if [ "$EXISTING_INSTALL" = true ]; then
      served=$(docker compose exec -T server wget -qO- http://127.0.0.1:8080/downloads/mustra-agent-linux-amd64.sig 2>/dev/null |
        sed -n 's/.*"version": *"\([0-9]*\.[0-9]*\.[0-9]*\).*/\1/p' | head -1 || true)
      if [ -z "$served" ] || [ "$(printf '%s\n' "$served" "$agent_release" | sort -t. -k1,1n -k2,2n -k3,3n | tail -1)" != "$agent_release" ]; then
        MUSTRA_AGENT_VERSION=""
        echo
        if [ -n "$served" ]; then
          echo "note: this server already hands out agents numbered $served, and agents refuse an older number,"
          echo "      so this build numbers them like the server again, not $agent_release."
        else
          echo "note: the server is not running, so which agent version it handed out is unknown. This build numbers"
          echo "      agents like the server, as earlier ones did. If yours run $agent_release or older, start the old"
          echo "      stack and run this again, or set MUSTRA_AGENT_VERSION=$agent_release first."
        fi
      fi
    fi
  fi
  if [ -n "${MUSTRA_AGENT_VERSION:-}" ]; then export MUSTRA_AGENT_VERSION; fi
fi

echo
echo "Building and starting the stack. The first build cross-compiles seven agent"
echo "binaries and packages their Python runtimes, so it takes a few minutes."
echo
# Build first, then start. `up --build` decides which images it must pull
# before a build that can take many minutes, so one removed meanwhile (an
# image prune, say) fails the start with "No such image" instead of being
# pulled again.
if ! { docker compose build && docker compose up -d --wait; }; then
  echo >&2
  echo "The stack did not come up healthy. What each service says:" >&2
  docker compose ps >&2
  echo >&2
  echo "  docker compose logs server    # usually the one with the answer" >&2
  exit 1
fi

# Since this start only: an older line's link no longer works. One means that
# nobody has created the administrator, however long .env has existed.
server_id=$(docker compose ps -q server 2>/dev/null | head -1 || true)
setup_link=$(docker logs --since "$(docker inspect -f '{{.State.StartedAt}}' "$server_id" 2>/dev/null)" "$server_id" 2>&1 | grep "FIRST-RUN SETUP" | tail -1 || true)
if [ -n "$setup_link" ]; then EXISTING_INSTALL=false; fi

cat <<MSG

Up.

$(sign_in_note)
${setup_link:+
$setup_link
}
Then add your first endpoint from Client Management -> Manual Install:
create an enrollment token there, and it hands you the copy-paste installer
per OS with the token in it. The installer refuses to enroll a new
endpoint without one.

$(agent_note)
MSG
