<p align="center"><img src="web/images/logo.svg" alt="Nexlog" width="280"></p>

Nexlog lit les journaux de sécurité des ordinateurs d'une petite entreprise, relie les faits entre
eux, écarte ce qui est normal, et prévient en français simple quand quelque chose mérite un regard.

Ce dépôt contient le serveur, l'agent (Windows et Linux), les règles de détection et l'interface web.
Le tout est écrit en Rust : un programme pour le serveur, un pour l'agent, rien d'autre à installer.

![Page d'accueil de Nexlog](docs/images/accueil.png)

## Essayer sans rien installer

Sur une machine Linux, avec une entreprise fictive et cinq semaines d'activité :

```bash
curl -fsSLO https://github.com/BaptisteMonteil/test-serveur-nexlog/releases/latest/download/nexlog-linux-x86_64.tar.gz
tar -xzf nexlog-linux-x86_64.tar.gz
./nexlog/nexlog-serveur demo
```

Le terminal affiche l'adresse, l'identifiant et le mot de passe. Tapez ensuite un numéro de 1 à 13 :
une attaque se déroule en direct dans l'interface.

## Installer

Sur le serveur (Debian 12 ou 13, Ubuntu 24.04) :

```bash
curl -fsSL https://github.com/BaptisteMonteil/test-serveur-nexlog/releases/latest/download/installer.sh | sudo sh
```

L'installation affiche une adresse et un code. Ouvrez l'adresse, entrez le code, répondez à trois
questions. La page **Machines** donne ensuite la commande à coller sur chaque ordinateur à surveiller.

Le détail, les ports, les e-mails, la sauvegarde et le dépannage : [docs/INSTALLATION.md](docs/INSTALLATION.md).

## Documentation

| Document | Pour quoi faire |
|---|---|
| [INSTALLATION](docs/INSTALLATION.md) | Installer, régler, mettre à jour, sauvegarder, dépanner |
| [DETECTION](docs/DETECTION.md) | Comprendre un score, écrire une règle, éviter les fausses alertes |
| [REGLES](docs/REGLES.md) | La liste des 49 règles, avec MITRE ATT&CK et ISO 27001 |
| [ARCHITECTURE](docs/ARCHITECTURE.md) | Le trajet d'un événement, la base, le protocole, les choix techniques |
| [SECURITE](docs/SECURITE.md) | Ce qui protège Nexlog, ce qui est conservé, les limites connues |
| [TESTS](docs/TESTS.md) | Ce qui a été vérifié, les mesures, et comment tout rejouer |
| [VERSIONS](docs/VERSIONS.md) | Ce qui change d'une version à l'autre |

## Contenu du dépôt

```
crates/serveur      réception, moteur de détection, base, e-mails, interface
crates/agent        lecture des journaux Windows et Linux, envoi chiffré
crates/commun       protocole partagé par le serveur et l'agent
crates/simulateur   fausse entreprise et 13 attaques, pour les essais et la démonstration
regles              les règles, au format Sigma, avec leur fiche en français
web                 l'interface : HTML, CSS et JavaScript sans dépendance
installation        scripts d'installation et services systemd
outils              fabrication des archives, essais complets
```

## Compiler

```bash
cargo build --release                      # serveur et agent de cette machine
cargo test                                 # essais, dont les mesures de fausses alertes
outils/empaqueter.sh                       # archives à installer (Linux x86_64 et ARM, agent Windows)
```

Publier une version : changer `version` dans `Cargo.toml`, décrire la version dans `docs/VERSIONS.md`,
puis, sur GitHub, **Actions > Publication > Run workflow**. Toutes les vérifications repassent avant la publication.

Projet tutoré du BUT Réseaux et Télécommunications, parcours Cybersécurité. Licence MIT.
