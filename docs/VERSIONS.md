# Versions

## 0.2.0

Première version complète du serveur et de l'agent, écrits en Rust.

- Serveur : réception chiffrée, 49 règles, corrélation, base intégrée, archives chaînées, e-mails, interface web.
- Agent : Windows 10, 11 et Server 2016 ou plus récent (essayé sur Windows Server 2025) ; Linux avec systemd,
  x86_64 et ARM 64 bits (essayé sur Debian 12, Debian 13, Ubuntu 24.04 et 26.04 en x86_64).
- Installation par une commande, mise à jour et désinstallation comprises.
- Mode démonstration avec une entreprise fictive et 13 attaques jouables en direct.

L'agent de cette version ne parle pas le même protocole que l'agent 0.1 écrit en Go.
