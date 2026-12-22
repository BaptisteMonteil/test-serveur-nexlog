# Installer Nexlog

Comptez dix minutes pour le serveur et la première machine.

## 1. Ce qu'il faut

**Un serveur** sous Debian 12, Debian 13 ou Ubuntu 24.04 : une machine virtuelle avec 1 processeur,
512 Mo de mémoire et 10 Go de disque suffit largement pour une petite entreprise. Tout système Linux
avec systemd et glibc 2.28 ou plus récente devrait convenir ; seuls ces trois-là ont été essayés.

**Des machines à surveiller** : Windows 10, 11, Server 2016 ou plus récent (64 bits), ou Linux avec systemd.

**Trois ports** ouverts vers le serveur. Rien à ouvrir sur les machines surveillées.

| Port | Qui s'y connecte | Pour quoi faire |
|---|---|---|
| 443 | votre navigateur, et les machines pendant l'installation de l'agent | interface web |
| 80 | votre navigateur | renvoi vers 443 |
| 8443 | les agents | envoi chiffré des événements |

Le serveur doit pouvoir joindre votre messagerie (port 587 ou 465) pour envoyer les alertes.

## 2. Installer le serveur

```bash
curl -fsSL https://github.com/BaptisteMonteil/test-serveur-nexlog/releases/latest/download/installer.sh | sudo sh
```

Sans accès à Internet : copiez `nexlog-linux-x86_64.tar.gz` sur le serveur, puis

```bash
tar -xzf nexlog-linux-x86_64.tar.gz
sudo ./nexlog/installer.sh
```

| Option | Effet |
|---|---|
| `--port-web 8444` | l'interface écoute sur un autre port |
| `--port-agents 9443` | les agents utilisent un autre port |
| `--sans-agent` | ne pas surveiller le serveur lui-même |
| `--desinstaller` | retirer le serveur (les données restent) |

Avec la première commande, les options se placent à la fin : `… | sudo sh -s -- --port-web 8444`.

L'installateur crée le compte système `nexlog`, le service `nexlog-serveur`, et installe aussi un agent :
le serveur se surveille lui-même. Si le pare-feu `ufw` est actif, il ouvre les deux ports.

## 3. Première connexion

À la fin, l'installateur affiche une adresse et un code :

```
Ouvrez https://192.168.1.10 puis saisissez ce code : FRZSF7-6RVBBS
```

1. Ouvrez cette adresse. Le navigateur affiche un avertissement : le certificat est fabriqué par votre
   propre serveur, donc inconnu de lui. Choisissez « Paramètres avancés », puis « Continuer ».
   Le point 8 explique comment supprimer cet avertissement.
2. Entrez le code. Il prouve que vous avez accès au serveur. Pour le relire : `sudo nexlog-serveur code`.
3. Indiquez le nom de l'entreprise, ses horaires, qui prévenir, puis créez votre compte.

## 4. Ajouter des machines

Page **Machines**, bouton **Ajouter une machine**. Nexlog prépare une commande, valable 24 heures et pour
une machine. Vous pouvez en demander une pour plusieurs machines.

**Windows** : clic droit sur le bouton Démarrer, « Terminal (administrateur) », collez, Entrée.
Il faut Windows PowerShell, celui livré avec Windows, et non PowerShell 7.

**Linux** : ouvrez un terminal, collez, Entrée.

La machine apparaît dans la page en quelques secondes. L'agent fonctionne sous son propre compte, sans
droits d'administrateur. Sous Windows, l'installation règle aussi la politique d'audit pour que Windows
note les connexions, les comptes créés et les programmes lancés ; l'ancienne politique est sauvegardée et
remise en place à la désinstallation.

**Vérifier un agent** :

```bash
sudo nexlog-agent verifier                                        # Linux
& 'C:\Program Files\Nexlog\nexlog-agent.exe' verifier             # Windows, en administrateur
```

**Parc Windows géré par une stratégie de groupe** : demandez une commande pour le nombre de machines voulu,
puis placez-la dans un script de démarrage qui ne l'exécute qu'une fois :

```powershell
if (-not (Get-Service NexlogAgent -ErrorAction SilentlyContinue)) {
    # la commande copiée depuis Nexlog
}
```

Installez l'agent **après** avoir cloné une machine virtuelle, jamais avant : deux copies qui partagent le même
certificat se feraient passer l'une pour l'autre.

## 5. Régler les e-mails

**Réglages > E-mails** : choisissez votre messagerie dans la liste (OVH, Gmail, Microsoft 365, Orange, Free,
IONOS, Gandi, Infomaniak), ou indiquez son serveur. Entrez l'identifiant et le mot de passe, enregistrez, puis
envoyez-vous un e-mail d'essai. Gmail et Microsoft demandent souvent un « mot de passe d'application ».

Deux adresses comptent, dans **Réglages > Entreprise** :

- l'entreprise reçoit les questions simples et les alertes urgentes ;
- le prestataire reçoit les dossiers techniques : alertes urgentes, réponses « Non, je ne sais pas », et
  questions restées sans réponse après 4 heures.

Les liens des e-mails ouvrent le serveur Nexlog : ils fonctionnent depuis le réseau de l'entreprise, ou à
travers un VPN. N'exposez pas l'interface sur Internet pour cela.

## 6. Vérifier que tout fonctionne

**Réglages > E-mails > Tester mon installation** crée une fausse question, qui suit tout le trajet jusqu'à votre
boîte. Répondez-y comme à une vraie. Pour aller plus loin, [TESTS.md](TESTS.md) propose un plan d'essai avec de vraies actions.

## 7. Les réglages qui comptent

- **Horaires de travail** : une connexion à 3 heures du matin n'a pas le même sens qu'à 10 heures.
- **Machines importantes** : marquez la comptabilité, les serveurs de fichiers, les sauvegardes.
- **« Je vais intervenir »** : à activer avant une grosse opération. Nexlog note tout mais ne vous dérange pas,
  sauf pour les signes d'attaque les plus graves.
- **Première semaine** : Nexlog apprend les habitudes de chaque machine. Ce qui est seulement nouveau pèse
  moins ; les vrais signes d'attaque sont signalés dès la première minute.
- **Double authentification** : dans **Réglages > Mon compte**. Activez-la pour les administrateurs.

## 8. Supprimer l'avertissement du navigateur

Au choix :

- **Avec un certificat de l'entreprise** : placez-le dans `/etc/nexlog/`, lisible par le groupe `nexlog`, puis

  ```toml
  # /etc/nexlog/serveur.toml
  [web]
  certificat = "/etc/nexlog/certificat.pem"
  cle = "/etc/nexlog/certificat.cle"
  ```

  et `sudo systemctl restart nexlog-serveur`.
- **Avec l'autorité de Nexlog** : ouvrez `https://<serveur>/autorite.pem` sur chaque poste qui consulte
  l'interface, et installez ce certificat parmi les « autorités de certification racines de confiance ».

Si le serveur porte un nom, ajoutez-le : `noms = ["nexlog.entreprise.local"]`, en haut du même fichier.

## 9. Mettre à jour

Serveur : relancez la commande d'installation. Configuration et données sont conservées.

Agents : ils continuent de fonctionner avec un serveur plus récent. Pour les mettre à jour,

```bash
# Linux : la commande d'installation de la page Machines, avec cette fin à la place du jeton
… | sudo sh -s -- --mettre-a-jour
```

```powershell
# Windows, en administrateur
powershell -ExecutionPolicy Bypass -File 'C:\Program Files\Nexlog\agent.ps1' -MettreAJour
```

## 10. Sauvegarder et restaurer

```bash
sudo systemctl stop nexlog-serveur
sudo tar -czf nexlog-sauvegarde.tar.gz /var/lib/nexlog /etc/nexlog
sudo systemctl start nexlog-serveur
```

L'arrêt dure quelques secondes. Rien n'est perdu : les agents gardent leurs événements et les renvoient.
Cette archive contient les certificats et le mot de passe de la messagerie : rangez-la en lieu sûr.

Pour restaurer, installez Nexlog sur le nouveau serveur, arrêtez-le, décompressez l'archive à la racine
(`sudo tar -xzf nexlog-sauvegarde.tar.gz -C /`), puis démarrez-le. Si l'adresse du serveur reste la même, les
agents se reconnectent seuls.

## 11. Désinstaller

- Serveur : `sudo ./nexlog/installer.sh --desinstaller`
- Agent Linux : la commande de la page Machines, terminée par `--desinstaller`
- Agent Windows : Paramètres > Applications > Agent Nexlog

## 12. En cas de problème

| Ce que vous voyez | Ce qu'il faut regarder |
|---|---|
| Le serveur ne démarre pas | `sudo journalctl -u nexlog-serveur -n 30`. Le plus souvent : un port déjà pris |
| « le port 443 est déjà utilisé » | relancer l'installateur avec `--port-web 8444` |
| Mot de passe oublié | `sudo nexlog-serveur mot-de-passe IDENTIFIANT` |
| La commande dit « jeton inconnu, expiré ou déjà utilisé » | en demander une nouvelle dans la page Machines |
| Une machine reste « silencieuse » | `nexlog-agent verifier` sur cette machine : il teste la liaison et chaque journal |
| Journal de l'agent | Linux : `journalctl -u nexlog-agent` ; Windows : `C:\ProgramData\Nexlog\Agent\agent.log` |
| Aucun e-mail | Réglages > E-mails, carte « Vérifier » : l'erreur s'affiche en clair |
| « Pourquoi n'ai-je pas été prévenu ? » | Détection > Ce qui a été écarté : chaque signal écarté y figure avec sa raison |

## 13. Fichiers et réglages avancés

| Emplacement sur le serveur | Contenu |
|---|---|
| `/etc/nexlog/serveur.toml` | ports, noms, certificat ; le reste se règle dans l'interface |
| `/etc/nexlog/regles/` | vos propres règles, voir [DETECTION.md](DETECTION.md) |
| `/var/lib/nexlog/nexlog.db` | la base de données |
| `/var/lib/nexlog/archives/` | une archive compressée par jour |
| `/var/lib/nexlog/certificats/` | l'autorité de certification et les clés |
| `/usr/share/nexlog/agents/` | les agents proposés au téléchargement |

Sur une machine surveillée, `agent.toml` (dans `/var/lib/nexlog-agent` ou `C:\ProgramData\Nexlog\Agent`) accepte :

```toml
serveur = "192.168.1.10:8443"
integrite = true                          # contrôle des fichiers sensibles
programmes = ["monlogiciel"]              # Linux : programmes de plus à suivre dans le journal système
fichiers = ["/var/log/monlogiciel.log"]   # Linux : fichiers texte de plus à suivre
```
