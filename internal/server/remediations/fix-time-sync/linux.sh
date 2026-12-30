# Get the configured time service running and synchronise the clock now.
# The configured time servers are not changed.
running() { pgrep -x "$1" >/dev/null 2>&1 || pidof "$1" >/dev/null 2>&1; }
systemd=0
command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ] && systemd=1

start_unit() {
  if [ "$systemd" -eq 0 ]; then
    command -v rc-service >/dev/null 2>&1 || return 1
    for u in "$@"; do
      u=${u%.service}
      rc-service --exists "$u" || continue
      rc-update add "$u" default >/dev/null 2>&1
      rc-service "$u" start >/dev/null 2>&1 && return 0
    done
    return 1
  fi
  for u in "$@"; do
    systemctl cat -- "$u" >/dev/null 2>&1 || continue
    systemctl enable --now -- "$u" >/dev/null 2>&1 && return 0
  done
  return 1
}

# A container has the clock of its host, and is normally not allowed to set
# it: the time services do not even start there.
in_container() {
  if command -v systemd-detect-virt >/dev/null 2>&1; then systemd-detect-virt --container --quiet; return; fi
  [ -f /.dockerenv ] || [ -f /run/.containerenv ] || tr '\0' '\n' </proc/1/environ 2>/dev/null | grep -q '^container='
}
container_clock() {
  if [ "$(timedatectl show -p NTPSynchronized --value 2>/dev/null)" = yes ]; then
    echo "This endpoint is a container and uses the clock of its host, which is synchronised; nothing to do."
    exit 0
  fi
  echo "FAILED: this endpoint is a container and uses the clock of its host, so the time has to be corrected on the host." >&2
  exit 1
}

if command -v chronyc >/dev/null 2>&1; then
  if ! running chronyd && ! start_unit chronyd.service chrony.service; then
    in_container && container_clock
    echo "FAILED: chrony is installed but its daemon will not start." >&2
    exit 1
  fi
  sleep 2
  chronyc -a 'burst 4/4' >/dev/null 2>&1
  sleep 10
  chronyc -a makestep || exit 1
  tracking=$(chronyc tracking)
  echo "$tracking"
  case $tracking in *"Not synchronised"*) echo "Not synchronised yet; chrony keeps trying. Check that its time servers can be reached." ;; esac
  exit 0
fi

if [ "$systemd" -eq 1 ] && systemctl cat systemd-timesyncd.service >/dev/null 2>&1; then
  timedatectl set-ntp true || exit 1
  systemctl restart systemd-timesyncd.service || exit 1
  sleep 5
  if ! systemctl is-active --quiet systemd-timesyncd.service; then
    in_container && container_clock
    echo "FAILED: systemd-timesyncd is not running after its start." >&2
    systemctl status --no-pager -l systemd-timesyncd.service 2>&1 | head -n 20
    exit 1
  fi
  timedatectl timesync-status 2>/dev/null || timedatectl status
  [ "$(timedatectl show -p NTPSynchronized --value 2>/dev/null)" = yes ] || echo "Not synchronised yet; systemd-timesyncd keeps trying. Check again in a few minutes."
  exit 0
fi

if command -v ntpd >/dev/null 2>&1; then
  if [ "$systemd" -eq 1 ]; then
    systemctl restart ntp.service 2>/dev/null || systemctl restart ntpd.service || exit 1
  elif command -v rc-service >/dev/null 2>&1; then
    rc-service ntpd restart || exit 1
  elif command -v service >/dev/null 2>&1; then
    service ntp restart 2>/dev/null || service ntpd restart || exit 1
  fi
  sleep 5
  command -v ntpq >/dev/null 2>&1 && ntpq -pn
  exit 0
fi

echo "FAILED: no time synchronisation service (chrony, systemd-timesyncd, ntpd) is installed on this endpoint." >&2
exit 1
