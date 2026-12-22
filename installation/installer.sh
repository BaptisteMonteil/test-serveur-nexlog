#!/bin/sh
# Installe le serveur Nexlog sur Debian ou Ubuntu.
#
#   sudo ./installer.sh                     depuis l'archive décompressée
#   curl -fsSL …/installer.sh | sudo sh     télécharge d'abord l'archive
#
# Options : --port-web N   --port-agents N   --sans-agent   --desinstaller
set -eu

DEPOT="BaptisteMonteil/test-serveur-nexlog"
PROGRAMME=/usr/local/bin/nexlog-serveur
CONFIG=/etc/nexlog/serveur.toml
SERVICE=/etc/systemd/system/nexlog-serveur.service
PORT_WEB=''
PORT_AGENTS=''
AVEC_AGENT=oui

dire() { printf '%s\n' "$*"; }
titre() { printf '\n\033[1m%s\033[0m\n' "$*"; }
arreter() { printf 'Installation interrompue : %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || arreter "lancez cette commande avec sudo."
command -v systemctl >/dev/null 2>&1 || arreter "systemd est nécessaire."

while [ $# -gt 0 ]; do
    case "$1" in
        --port-web) PORT_WEB="${2:?}"; shift ;;
        --port-agents) PORT_AGENTS="${2:?}"; shift ;;
        --sans-agent) AVEC_AGENT=non ;;
        --desinstaller)
            # L'agent de cette machine part avec le serveur auquel il parlait.
            systemctl disable --now nexlog-agent nexlog-serveur 2>/dev/null || true
            rm -f "$SERVICE" "$PROGRAMME" /etc/systemd/system/nexlog-agent.service /usr/local/bin/nexlog-agent
            rm -rf /usr/share/nexlog /var/lib/nexlog-agent
            systemctl daemon-reload
            userdel nexlog-agent 2>/dev/null || true
            dire "Serveur Nexlog retiré."
            dire "Vos données sont conservées dans /var/lib/nexlog et /etc/nexlog. Pour tout effacer :"
            dire "  sudo rm -rf /var/lib/nexlog /etc/nexlog && sudo userdel nexlog"
            exit 0
            ;;
        *) arreter "option inconnue : $1" ;;
    esac
    shift
done
case "$PORT_WEB$PORT_AGENTS" in *[!0-9]*) arreter "un port est un nombre." ;; esac

# Ports demandés, sinon ceux de la configuration en place, sinon ceux d'usage.
lire_port() { [ -f "$CONFIG" ] && sed -n "/^\[$1\]/,/^\[/ s/^ecoute *= *\".*:\([0-9]*\)\".*/\1/p" "$CONFIG" | head -n 1; }
CHANGER="$PORT_WEB$PORT_AGENTS"
ANCIEN_PORT="$(lire_port agents || true)"
PORT_WEB="${PORT_WEB:-$(lire_port web || true)}"
PORT_AGENTS="${PORT_AGENTS:-$(lire_port agents || true)}"
PORT_WEB="${PORT_WEB:-443}"
PORT_AGENTS="${PORT_AGENTS:-8443}"
libre() { # libre PORT OPTION
    command -v ss >/dev/null 2>&1 || return 0
    OCCUPANT="$(ss -Hltnp "sport = :$1" 2>/dev/null | grep -v nexlog-serveur | sed 's/.*users:(("\([^"]*\)".*/\1/' | head -n 1)"
    [ -z "$OCCUPANT" ] || arreter "le port $1 est déjà utilisé par « $OCCUPANT ». Choisissez-en un autre, par exemple : $2 $(($1 + 1000))"
}
libre "$PORT_WEB" --port-web
libre "$PORT_AGENTS" --port-agents

case "$(uname -m)" in
    x86_64 | amd64) ARCHI=x86_64 ;;
    aarch64 | arm64) ARCHI=aarch64 ;;
    *) arreter "processeur $(uname -m) non pris en charge." ;;
esac

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
ICI="$(cd "$(dirname "$0")" 2>/dev/null && pwd || echo /)"
if [ ! -f "$ICI/nexlog-serveur" ]; then
    titre "Téléchargement de Nexlog"
    command -v curl >/dev/null 2>&1 || arreter "curl est nécessaire : sudo apt install curl"
    BASE="https://github.com/$DEPOT/releases/latest/download"
    ARCHIVE="nexlog-linux-$ARCHI.tar.gz"
    curl -fL --progress-bar -o "$TMP/$ARCHIVE" "$BASE/$ARCHIVE" || arreter "téléchargement impossible."
    curl -fsSL -o "$TMP/SHA256SUMS" "$BASE/SHA256SUMS" || arreter "empreintes introuvables."
    (cd "$TMP" && grep " $ARCHIVE\$" SHA256SUMS | sha256sum -c --quiet -) || arreter "l'archive est abîmée."
    tar -xzf "$TMP/$ARCHIVE" -C "$TMP"
    ICI="$TMP/nexlog"
fi

titre "1/4  Programmes"
# Posé à côté de l'ancien : en cas d'échec, rien n'a changé.
install -d -m 0755 "$(dirname "$PROGRAMME")"
trap 'rm -rf "$TMP" "$PROGRAMME.nouveau"' EXIT
install -o root -g root -m 0755 "$ICI/nexlog-serveur" "$PROGRAMME.nouveau"
"$PROGRAMME.nouveau" version || arreter "le programme ne se lance pas sur ce système (glibc 2.28 ou plus récente requise)."
mv -f "$PROGRAMME.nouveau" "$PROGRAMME"
install -d -m 0755 /usr/share/nexlog/agents
for f in "$ICI"/agents/*; do
    [ -f "$f" ] && install -o root -g root -m 0644 "$f" /usr/share/nexlog/agents/
done

titre "2/4  Compte et configuration"
if ! id nexlog >/dev/null 2>&1; then
    NOLOGIN="$(command -v nologin || echo /usr/sbin/nologin)"
    useradd --system --no-create-home --home-dir /var/lib/nexlog --shell "$NOLOGIN" --comment "Serveur Nexlog" nexlog
fi
install -d -o root -g nexlog -m 0750 /etc/nexlog /etc/nexlog/regles
install -d -o nexlog -g nexlog -m 0700 /var/lib/nexlog
REDIRECTION='0.0.0.0:80'
[ "$PORT_WEB" = 443 ] || REDIRECTION=''
if [ -f "$CONFIG" ]; then
    if [ -n "$CHANGER" ]; then
        sed -i -e "/^\[web\]/,/^\[/ { s/^ecoute *=.*/ecoute = \"0.0.0.0:$PORT_WEB\"/; s/^redirection *=.*/redirection = \"$REDIRECTION\"/ }" \
            -e "/^\[agents\]/,/^\[/ s/^ecoute *=.*/ecoute = \"0.0.0.0:$PORT_AGENTS\"/" "$CONFIG"
        dire "Ports modifiés dans $CONFIG, le reste est conservé."
        [ "$PORT_AGENTS" = "$ANCIEN_PORT" ] || dire "Sur chaque machine déjà surveillée, relancez la commande d'installation : le port des agents a changé."
    else
        dire "Configuration existante conservée : $CONFIG"
    fi
else
    cat >"$CONFIG" <<FIN
# Configuration du serveur Nexlog. Tout le reste se règle dans l'interface.

# Autres noms ou adresses sous lesquels ce serveur est joignable :
# noms = ["nexlog.entreprise.local"]

[web]
ecoute = "0.0.0.0:$PORT_WEB"
redirection = "$REDIRECTION"
# Certificat de l'entreprise, pour supprimer l'avertissement du navigateur :
# certificat = "/etc/nexlog/certificat.pem"
# cle = "/etc/nexlog/certificat.cle"

[agents]
ecoute = "0.0.0.0:$PORT_AGENTS"
FIN
    chown root:nexlog "$CONFIG"
    chmod 0640 "$CONFIG"
fi
install -o root -g root -m 0644 "$ICI/nexlog-serveur.service" "$SERVICE"
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "^Status: active\|^État : actif"; then
    dire "Pare-feu ufw actif : ouverture des ports $PORT_WEB et $PORT_AGENTS"
    ufw allow "$PORT_WEB/tcp" >/dev/null
    ufw allow "$PORT_AGENTS/tcp" >/dev/null
fi

titre "3/4  Démarrage"
systemctl daemon-reload
systemctl enable --quiet nexlog-serveur
systemctl restart nexlog-serveur || {
    journalctl -u nexlog-serveur -n 20 --no-pager || true
    systemctl stop nexlog-serveur || true
    arreter "le serveur n'a pas démarré."
}
dire "Le serveur fonctionne."

titre "4/4  Surveillance de ce serveur"
AGENT="/usr/share/nexlog/agents/nexlog-agent-linux-$ARCHI"
if [ "$AVEC_AGENT" = oui ] && [ -f "$AGENT" ]; then
    id nexlog-agent >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /var/lib/nexlog-agent --shell "$(command -v nologin || echo /usr/sbin/nologin)" --comment "Agent Nexlog" nexlog-agent
    install -o root -g root -m 0755 "$AGENT" /usr/local/bin/nexlog-agent.nouveau
    mv -f /usr/local/bin/nexlog-agent.nouveau /usr/local/bin/nexlog-agent
    install -o root -g root -m 0644 "$ICI/nexlog-agent.service" /etc/systemd/system/nexlog-agent.service
    install -d -o nexlog-agent -g nexlog-agent -m 0700 /var/lib/nexlog-agent
    if [ ! -f /var/lib/nexlog-agent/identite.pem ]; then
        /usr/local/bin/nexlog-agent enroler --serveur "127.0.0.1:$PORT_AGENTS" --empreinte "$("$PROGRAMME" empreinte)" --jeton "$("$PROGRAMME" jeton 1 1)"
        chown -R nexlog-agent:nexlog-agent /var/lib/nexlog-agent
    else
        sed -i "s/^serveur = \"127\.0\.0\.1:[0-9]*\"/serveur = \"127.0.0.1:$PORT_AGENTS\"/" /var/lib/nexlog-agent/agent.toml
    fi
    systemctl daemon-reload
    systemctl enable --quiet nexlog-agent
    systemctl restart nexlog-agent
    dire "Ce serveur se surveille lui-même."
else
    dire "Étape ignorée."
fi

titre "Nexlog est installé"
"$PROGRAMME" code
dire "Le navigateur affichera un avertissement : le certificat est propre à votre installation."
