#!/usr/bin/with-contenv bash
# with-contenv: the base image starts this under s6, which hands the
# command an empty environment. The agent needs SUPERVISOR_TOKEN from it.
# Starts the mustra agent inside the Home Assistant add-on and brings it back
# when it exits.
#
# Updates arrive the way they do on every other platform: the agent checks
# the server's signed manifest, downloads the build, verifies its digest and
# size, and leaves it as mustra-agent.verified before exiting (it is told to
# by MUSTRA_UPDATE_BY_RESTART). This loop renames that into place; nothing it
# installs comes from the network.
#
# install.sh from the server runs only to install the agent: when there is
# none yet, or once after the add-on itself was installed, updated or
# rebuilt (a new /addon-build-id), which is how an operator asks for a
# reinstall. It used to run on every start, which made the server's install
# channel, not the signing key, the authority over what ran here.
set -uo pipefail

opts=/data/options.json
server=$(jq -r '.server_url // ""' "$opts")
server=${server%/}
site=$(jq -r '.site // "default"' "$opts")
# The enrollment token install.sh passed through, used until the server has
# answered to it: after that it is spent, and the console serves enrolled
# endpoints a token-free update script. A token that is new here is sent by an
# enrolled agent as well: it is how one whose credential was revoked comes back,
# and an agent whose credential is good ignores it. Inventory-and-patching
# mode always sends it: the installer that was approved by hash is the one the
# token gets, and without it the download never matched.
token=$(jq -r '.enroll_token // ""' "$opts")
# Inventory-and-patching mode. On this one machine the switch is the add-on's
# configuration, which only a Home Assistant administrator can change.
no_remote_code=$(jq -r '.no_remote_code // false' "$opts")
# The installer that was approved, by hash: in this mode nothing else is run.
install_sha256=$(jq -r '.install_sha256 // ""' "$opts")
install_query=""
[ "$no_remote_code" = true ] && install_query="?no_remote_code=1"
log_level=$(jq -r '.log_level // "info"' "$opts")
mkdir -p /data/agent /data/state

agent=/opt/mustra-agent/mustra-agent
build_id=$(cat /addon-build-id 2>/dev/null || echo unknown)
build_marker=/data/addon-build-id
token_marker=/data/enroll-token-sent # a hash, not the token
# Set when a verified build was just installed: if it then fails at once,
# the previous build comes back rather than a crash loop.
just_updated=""

pid=""
trap '[ -n "$pid" ] && kill -TERM "$pid" 2>/dev/null; [ -n "$pid" ] && wait "$pid"; exit 0' TERM INT

while true; do
  auth=()
  token_sum=$(printf '%s' "$token" | sha256sum | cut -d ' ' -f1)
  if [ -n "$token" ] && { [ "$no_remote_code" = true ] || [ ! -s /var/lib/mustra-agent/agent-credential.json ] || [ "$(cat "$token_marker" 2>/dev/null)" != "$token_sum" ]; }; then
    auth=(-H "Authorization: Bearer $token")
  fi
  if [ "$no_remote_code" != true ] && [ -f "$agent.verified" ]; then
    # Verified by the agent against the signed manifest before it exited.
    # Same directory, so the rename is atomic.
    chmod 0755 "$agent.verified"
    [ -f "$agent" ] && mv -f "$agent" "$agent.previous"
    mv -f "$agent.verified" "$agent"
    just_updated=1
    echo "[mustra] installed the agent's verified update"
  elif [ ! -x "$agent" ] || [ ! -f /opt/mustra-agent/service.env ] || [ "$(cat "$build_marker" 2>/dev/null)" != "$build_id" ]; then
    if [ -z "$server" ]; then
      echo "[mustra] set server_url in the add-on's configuration" >&2
    elif code=$(curl -fsSL --retry 3 --retry-all-errors ${auth[@]+"${auth[@]}"} -w '%{http_code}' "$server/install.sh$install_query" -o /tmp/install.sh); then
      # A failed install leaves the previous agent in place (the installer
      # stages and verifies before replacing), so carry on and start it.
      if [ "$no_remote_code" = true ] && [ "$(sha256sum /tmp/install.sh | cut -d ' ' -f1)" != "$install_sha256" ]; then
        echo "[mustra] inventory and patching only: the installer from $server is not the one you approved, so it was not run. Run a new install command from the console." >&2
      elif MUSTRA_NO_SERVICE=1 bash /tmp/install.sh; then
        echo "$build_id" > "$build_marker"
        [ ${#auth[@]} -eq 0 ] || echo "$token_sum" > "$token_marker"
      else
        echo "[mustra] install failed; starting the installed agent" >&2
      fi
    elif [ "${code: -3}" = 401 ] && [ ${#auth[@]} -gt 0 ]; then
      echo "[mustra] the server refused the enrollment token: it has expired, was revoked or is used up" >&2
      if [ "$no_remote_code" != true ] && [ -s /var/lib/mustra-agent/agent-credential.json ]; then
        # An enrolled agent is updated without one.
        echo "$token_sum" > "$token_marker"
        continue
      fi
    else
      echo "[mustra] could not reach $server; starting the installed agent" >&2
    fi
  fi

  if [ ! -x "$agent" ] || [ ! -f /opt/mustra-agent/service.env ]; then
    echo "[mustra] no agent installed yet; retrying in 60s" >&2
    sleep 60 & wait $!
    continue
  fi

  if [ "$no_remote_code" = true ]; then
    touch /opt/mustra-agent/no-remote-code
  else
    rm -f /opt/mustra-agent/no-remote-code
  fi

  set -a
  [ -f /opt/mustra-agent/agent.env ] && . /opt/mustra-agent/agent.env
  . /opt/mustra-agent/service.env
  set +a
  # No Self Service window: nobody signs in to a desktop on this host.
  started=$(date +%s)
  MUSTRA_UPDATE_BY_RESTART=1 "$agent" \
    --site "$site" --log-level "$log_level" --self-service-addr "" &
  pid=$!
  wait "$pid"
  rc=$?
  pid=""
  # A new build that fails within two minutes, other than to update again,
  # is put back to the previous one.
  if [ -n "$just_updated" ] && [ "$rc" != 75 ] && [ "$rc" != 0 ] && [ $(( $(date +%s) - started )) -lt 120 ] && [ -f "$agent.previous" ]; then
    echo "[mustra] the updated agent failed at once (status $rc); restoring the previous build" >&2
    mv -f "$agent.previous" "$agent"
  fi
  just_updated=""
  echo "[mustra] agent exited with status $rc; restarting in 5s"
  sleep 5 & wait $!
done
