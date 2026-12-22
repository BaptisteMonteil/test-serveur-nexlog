# Sécurité

Un outil qui rassemble les journaux de toute une entreprise est une cible. Voici ce qui le protège, et ce qu'il ne
prétend pas faire.

## Ce qui protège Nexlog

| Menace | Réponse |
|---|---|
| Fausse machine qui envoie des événements | certificat propre à chaque machine, obtenu contre un jeton à usage unique et limité dans le temps ; retrait immédiat depuis l'interface |
| Faux serveur Nexlog | l'agent n'accepte que l'autorité dont l'empreinte figure dans la commande d'installation |
| Écoute du réseau | TLS 1.3 pour les agents, TLS 1.2 ou 1.3 pour l'interface |
| Mot de passe deviné | 12 caractères au moins, 10 essais par adresse en 10 minutes, double authentification ; ces essais déclenchent eux-mêmes une alerte |
| Vol de la base | mots de passe hachés (Argon2id), sessions et jetons stockés sous forme d'empreinte |
| Ligne de journal piégée | tout texte venu d'un journal est affiché comme du texte ; la politique de sécurité du navigateur interdit les scripts extérieurs |
| E-mail piégé | adresses web du pirate rendues inactives, textes raccourcis, caractères de contrôle retirés |
| Lien d'e-mail volé | valable pour une seule alerte et pendant 14 jours ; ne peut pas fermer une alerte urgente |
| Requête venue d'un autre site | cookie `SameSite=Strict`, en-tête obligatoire sur chaque action |
| Saturation | nombre de connexions borné, au total et par adresse ; taille et durée des requêtes limitées ; mémoire plafonnée par systemd |
| Archive modifiée | empreintes chaînées, vérifiables dans Réglages > Conservation ou avec `nexlog-serveur archives` |
| Agent arrêté par le pirate | dernier contrôle des fichiers sensibles et dernier envoi au moment de l'arrêt, puis alerte si l'agent ne revient pas |

Les services tournent sous leurs propres comptes, sans droits d'administrateur, dans un bac à sable systemd
(`systemd-analyze security` : 1,5 pour le serveur, 1,8 pour l'agent, sur une échelle où 10 est le pire). L'agent garde
un seul privilège, celui de lire. Sur un contrôleur de domaine Windows, il doit fonctionner avec le compte système.

## Ce qui est conservé

Nexlog garde les événements de sécurité utiles : noms de comptes, adresses, noms de machines, commandes lancées. Ce sont
des données personnelles au sens du RGPD. Pour votre registre :

- **finalité** : détecter les incidents de sécurité ;
- **durée** : 30 jours dans la base, 180 jours en archives, réglables dans l'interface ;
- **destinataires** : l'entreprise et son prestataire informatique ;
- **information** : les salariés doivent être prévenus de cette surveillance, et le CSE consulté s'il existe.

Nexlog ne lit ni les fichiers, ni les e-mails, ni la navigation. Rien n'est envoyé hors du serveur, sauf les e-mails
que vous avez réglés.

## Conformité

Chaque règle indique les mesures ISO/IEC 27001:2022 (annexe A) qu'elle sert, et le rapport mensuel peut servir de preuve
de surveillance. Nexlog aide une démarche ISO 27001 ou NIS2 ; il ne rend pas conforme à lui seul.

## Ce que Nexlog ne fait pas

- Il ne voit que ce que Windows et Linux notent. Une attaque qui ne laisse aucune trace dans les journaux lui échappe.
- Un pirate administrateur d'une machine peut arrêter son agent. L'arrêt est signalé, mais la suite n'est plus vue.
- Il ne remplace ni un antivirus, ni les sauvegardes, ni les mises à jour.
- Le mot de passe de la messagerie est enregistré en clair dans la base, car il faut le transmettre au serveur d'envoi.
  Utilisez un compte ou un « mot de passe d'application » réservé à Nexlog.
- L'installation télécharge les archives depuis GitHub et vérifie leur empreinte, publiée au même endroit. Elles ne sont
  pas signées par une clé séparée.

## Avant une mise en service réelle

- [ ] Double authentification activée pour les administrateurs
- [ ] Ports 443 et 8443 fermés depuis Internet
- [ ] Sauvegarde de `/var/lib/nexlog` et `/etc/nexlog`, rangée ailleurs que sur le serveur
- [ ] Salariés informés
- [ ] Mises à jour automatiques de sécurité actives sur le serveur

## Signaler une faille

Écrivez directement à l'équipe du projet, sans ouvrir de ticket public.
