#!/bin/bash
# Lance l'essai complet sur deux vraies machines Debian ou Ubuntu avec systemd,
# dans des conteneurs jetables.   essai-docker.sh IMAGE ARCHIVE
# Exemple : sudo outils/ci/essai-docker.sh debian:13 dist/nexlog-linux-x86_64.tar.gz
# Nécessite docker, curl, jq, ssh et sshpass.
set -euo pipefail
IMAGE="$1"
ARCHIVE="$2"
ICI="$(cd "$(dirname "$0")" && pwd)"
T="$(mktemp -d)"
nettoyer() {
    docker rm -f nx-serveur nx-poste >/dev/null 2>&1 || true
    docker network rm nx >/dev/null 2>&1 || true
    ip addr del 203.0.113.50/32 dev lo 2>/dev/null || true
    rm -rf "$T"
}
trap nettoyer EXIT
nettoyer
mkdir -p "$T"

cat >"$T/Dockerfile" <<FIN
FROM $IMAGE
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update -q && apt-get install -y -q --no-install-recommends systemd systemd-sysv dbus openssh-server sudo curl ca-certificates cron rsyslog iproute2 procps passwd tzdata
RUN ln -sf /usr/share/zoneinfo/Europe/Paris /etc/localtime; mkdir -p /var/log/journal; rm -f /etc/machine-id; touch /etc/machine-id
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
FIN
docker build -q -t nx-machine "$T" >/dev/null
docker network create --subnet 10.77.0.0/24 nx >/dev/null
for m in serveur poste; do
    ip=10.77.0.11
    [ $m = poste ] && ip=10.77.0.12
    docker run -d --name nx-$m --hostname nx-$m --network nx --ip $ip --privileged --cgroupns=private --tmpfs /run --tmpfs /run/lock nx-machine >/dev/null
done
cat >"$T/dans.sh" <<'FIN'
#!/bin/bash
m="$1"
shift
exec docker exec -i "nx-$m" bash -c "$*"
FIN
chmod +x "$T/dans.sh"
for m in serveur poste; do
    for _ in $(seq 60); do
        e="$("$T/dans.sh" $m 'systemctl is-system-running' 2>/dev/null || true)"
        case "$e" in running | degraded) break ;; esac
        sleep 1
    done
    echo "nx-$m : $("$T/dans.sh" $m '. /etc/os-release; echo "$PRETTY_NAME, $(systemctl --version | head -n 1)"'), $e"
    "$T/dans.sh" $m 'systemctl --failed --no-legend' || true
done
# L'adresse du pirate : hors du réseau local, comme sur Internet.
ip addr add 203.0.113.50/32 dev lo
DANS="$T/dans.sh" IP_SERVEUR=10.77.0.11 IP_POSTE=10.77.0.12 IP_BUREAU=10.77.0.1 IP_PIRATE=203.0.113.50 "$ICI/essai-linux.sh" "$ARCHIVE"
