#!/bin/sh
# Installe l'agent Nexlog @VERSION@ sur une machine Linux avec systemd.
# Ce script est fourni par votre serveur Nexlog, avec son adresse et ses empreintes.
#
#   … | sudo sh -s -- JETON            installer (ou réinstaller)
#   … | sudo sh -s -- --mettre-a-jour  remplacer seulement le programme
#   … | sudo sh -s -- --desinstaller   tout retirer
set -eu

WEB='@WEB@'
AGENTS='@AGENTS@'
AUTORITE='@AUTORITE@'
CLE_WEB='@CLE_WEB@'
PROGRAMME=/usr/local/bin/nexlog-agent
DONNEES=/var/lib/nexlog-agent
SERVICE=/etc/systemd/system/nexlog-agent.service

dire() { printf '%s\n' "$*"; }
arreter() { printf 'Installation interrompue : %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || arreter "lancez cette commande avec sudo."
command -v systemctl >/dev/null 2>&1 || arreter "cette machine n'utilise pas systemd."

ACTION="${1:-}"
if [ "$ACTION" = "--desinstaller" ]; then
    systemctl disable --now nexlog-agent 2>/dev/null || true
    rm -f "$SERVICE" "$PROGRAMME"
    rm -rf "$DONNEES"
    systemctl daemon-reload
    userdel nexlog-agent 2>/dev/null || true
    dire "Agent Nexlog retiré. Pensez à retirer aussi la machine dans la page Machines."
    exit 0
fi
[ -n "$ACTION" ] || arreter "il manque le jeton. Copiez la commande complète depuis la page Machines."

case "$(uname -m)" in
    x86_64 | amd64) ARCHI=x86_64 ;;
    aarch64 | arm64) ARCHI=aarch64 ;;
    *) arreter "processeur $(uname -m) non pris en charge." ;;
esac

# Le nouveau programme est posé à côté de l'ancien, qui tourne jusqu'au bout : si
# quelque chose échoue, la machine reste surveillée comme avant.
NOUVEAU="$PROGRAMME.nouveau"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP" "$NOUVEAU"' EXIT
recuperer() {
    curl -fsSk --connect-timeout 15 --pinnedpubkey "sha256//$CLE_WEB" -o "$2" "$WEB/installation/$1" ||
        arreter "téléchargement de $1 impossible depuis $WEB."
}

dire "1/4  Téléchargement de l'agent"
mkdir -p "$(dirname "$PROGRAMME")"
recuperer "paquets/nexlog-agent-linux-$ARCHI" "$NOUVEAU"
recuperer "nexlog-agent.service" "$TMP/nexlog-agent.service"
chown root:root "$NOUVEAU"
chmod 0755 "$NOUVEAU"
"$NOUVEAU" version >/dev/null 2>&1 || arreter "le programme ne se lance pas sur ce système (glibc 2.28 ou plus récente requise)."

dire "2/4  Préparation du compte de service"
if ! id nexlog-agent >/dev/null 2>&1; then
    NOLOGIN="$(command -v nologin || echo /usr/sbin/nologin)"
    useradd --system --no-create-home --home-dir "$DONNEES" --shell "$NOLOGIN" --comment "Agent Nexlog" nexlog-agent
fi
install -d -o nexlog-agent -g nexlog-agent -m 0700 "$DONNEES"

if [ "$ACTION" != "--mettre-a-jour" ]; then
    dire "3/4  Enregistrement auprès de Nexlog"
    "$NOUVEAU" enroler --serveur "$AGENTS" --empreinte "$AUTORITE" --jeton "$ACTION" || exit 1
    chown -R nexlog-agent:nexlog-agent "$DONNEES"
fi

dire "4/4  Démarrage"
mv -f "$NOUVEAU" "$PROGRAMME"
install -o root -g root -m 0644 "$TMP/nexlog-agent.service" "$SERVICE"
systemctl daemon-reload
systemctl enable --quiet nexlog-agent
systemctl restart nexlog-agent
sleep 2
systemctl is-active --quiet nexlog-agent || {
    journalctl -u nexlog-agent -n 15 --no-pager || true
    arreter "l'agent n'a pas démarré."
}
dire "C'est terminé : cette machine apparaît dans la page Machines de Nexlog."
