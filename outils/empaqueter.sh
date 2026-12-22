#!/bin/bash
# Fabrique les archives à installer : dist/nexlog-linux-{x86_64,aarch64}.tar.gz
#
#   outils/empaqueter.sh [AGENT_WINDOWS.exe]
#
# Nécessite cargo-zigbuild (pip install ziglang cargo-zigbuild) : les programmes
# fonctionnent alors sur toute distribution depuis glibc 2.28 (Debian 10, RHEL 8).
# Sans AGENT_WINDOWS.exe, l'agent Windows est compilé ici avec mingw-w64.
set -euo pipefail
cd "$(dirname "$0")/.."
GLIBC=2.28
AGENT_WINDOWS="${1:-}"
CIBLES="${CIBLES:-x86_64 aarch64}"

for a in $CIBLES; do
    cargo zigbuild --locked --release --target "$a-unknown-linux-gnu.$GLIBC" -p nexlog-serveur -p nexlog-agent ${CARGO_OPTIONS:-}
done
if [ -z "$AGENT_WINDOWS" ]; then
    cargo build --locked --release --target x86_64-pc-windows-gnu -p nexlog-agent ${CARGO_OPTIONS:-}
    AGENT_WINDOWS=target/x86_64-pc-windows-gnu/release/nexlog-agent.exe
fi

rm -rf dist
mkdir -p dist/agents
for a in $CIBLES; do cp "target/$a-unknown-linux-gnu/release/nexlog-agent" "dist/agents/nexlog-agent-linux-$a"; done
cp "$AGENT_WINDOWS" dist/agents/nexlog-agent-windows-x86_64.exe
for a in $CIBLES; do
    d="dist/$a/nexlog"
    mkdir -p "$d"
    cp -R dist/agents "$d/agents"
    cp "target/$a-unknown-linux-gnu/release/nexlog-serveur" installation/installer.sh installation/nexlog-serveur.service installation/nexlog-agent.service LICENSE "$d/"
    chmod 0755 "$d/nexlog-serveur" "$d/installer.sh" "$d"/agents/*
    tar --sort=name --owner=0 --group=0 --numeric-owner -C "dist/$a" -czf "dist/nexlog-linux-$a.tar.gz" nexlog
    rm -rf "dist/$a"
done
(cd dist && sha256sum ./*.tar.gz agents/* | sed 's# \./# #; s# agents/# #' >SHA256SUMS && cat SHA256SUMS && ls -lh ./*.tar.gz agents/*)
