# Architecture

## Vue d'ensemble

```
 Machines surveillées                       Serveur Nexlog
┌───────────────────────┐                 ┌────────────────────────────────────────────────┐
│ journaux Windows      │   8443, TLS 1.3 │  réception ──► moteur ──► base SQLite          │
│ journal système Linux │ ───────────────►│   (réseau)    (1 fil)     + archives .jsonl.gz │
│ fichiers sensibles    │  certificat     │                  │                             │
│        agent          │  par machine    │                  ▼                             │
└───────────────────────┘                 │            e-mails ──► entreprise, prestataire │
                                          │                                                │
 Navigateur ──────────── 443, HTTPS ─────►│  interface web et API                          │
                                          └────────────────────────────────────────────────┘
```

Un seul programme pour le serveur, un seul pour l'agent. Aucun service annexe : ni base à administrer, ni file de
messages, ni serveur web, ni Java, ni Python.

## Le trajet d'un événement

1. **Lecture.** Sous Linux, l'agent lit le journal système avec `libsystemd` ; sous Windows, il s'abonne aux canaux avec
   l'API officielle. Il surveille aussi quelques dizaines de fichiers sensibles : le noyau Linux le prévient au moindre
   changement (inotify), et Windows est vérifié toutes les 30 secondes.
2. **Tri.** Ce qui ne sert à aucune règle reste sur la machine.
3. **Envoi.** Les événements partent par petits lots compressés, au plus tard 1,5 seconde après le premier.
4. **Accusé de réception.** Le serveur répond une fois le lot écrit sur le disque. L'agent n'avance sa position de
   lecture qu'à ce moment. Une coupure, un redémarrage : il reprend où il en était.
5. **Dédoublonnage.** Chaque événement porte une source, une époque et un numéro. Un lot reçu deux fois n'est compté
   qu'une fois. Chaque événement est donc traité exactement une fois.
6. **Traduction, règles, contexte, corrélation** : voir [DETECTION.md](DETECTION.md).
7. **Conservation.** 30 jours dans la base, consultables dans la page Journaux. Chaque jour est aussi rangé dans une
   archive compressée, gardée 180 jours. L'empreinte de chaque archive dépend de la précédente : en modifier une casse la
   chaîne. Les événements qui prouvent une alerte restent dans la base.

## Les fils d'exécution du serveur

| Fil | Rôle |
|---|---|
| réseau | connexions, chiffrement, interface (tokio, un seul fil) |
| moteur | seul à écrire les événements et les alertes : pas de verrou, un ordre unique |
| courrier | envoi des e-mails, nouvelles tentatives |
| entretien | archives, purge, renouvellement du certificat |

La base est en mode WAL : l'interface lit pendant que le moteur écrit.

## Le protocole des agents

HTTP/1.1 sur TLS 1.3, JSON compressé. Trois appels, décrits dans `crates/commun/src/lib.rs` :

| Appel | Pour quoi faire |
|---|---|
| `POST /agent/v1/enrolement` | échange un jeton à usage unique contre un certificat |
| `POST /agent/v1/lot` | envoie des événements, et l'état de la machine toutes les 5 minutes |
| `POST /agent/v1/renouvellement` | remplace un certificat avant son expiration |

L'agent vérifie l'empreinte de l'autorité de certification reçue avec la commande d'installation : il ne peut pas être
détourné vers un autre serveur. Le certificat dure un an et se renouvelle seul quatre mois avant la fin.

## La base

SQLite, un fichier : `/var/lib/nexlog/nexlog.db`. Le schéma commenté est dans `crates/serveur/src/base.rs`.

| Tables | Contenu |
|---|---|
| `agents`, `positions`, `jetons` | les machines et l'avancement de leur lecture |
| `evenements` | les événements, avec leur texte d'origine |
| `signaux`, `preuves`, `alertes`, `suivi` | ce que les règles ont vu, les preuves, l'alerte, qui a fait quoi |
| `habitudes`, `exceptions`, `regles_reglages` | ce qui est normal ici |
| `utilisateurs`, `sessions`, `activite` | les accès à la console et leur historique |
| `courriels`, `liens` | les messages et leurs liens de réponse |
| `archives` | la chaîne d'empreintes |

## Pourquoi ces choix

**Rust.** Pas de ramasse-miettes ni de machine virtuelle : le serveur occupe une dizaine de mégaoctets au
démarrage, l'agent un à trois mégaoctets de mémoire propre. Le langage empêche aussi la plupart des erreurs de mémoire,
une cause fréquente de failles dans les programmes qui lisent des données hostiles. Un agent de sécurité ne doit pas devenir
la porte d'entrée.

**SQLite plutôt que PostgreSQL.** Un seul programme écrit, sur une seule machine : c'est exactement le cas prévu par SQLite.
La base suit plus de 30 000 événements par seconde en écriture, là où une PME en produit quelques-uns par minute. En
échange : rien à installer, à mettre à jour ni à sauvegarder séparément. PostgreSQL redeviendrait utile pour plusieurs serveurs ou plusieurs dizaines de clients sur une même console.

**Un moteur Sigma maison.** Les règles gardent le format ouvert Sigma, lisible par toute la profession. Les convertisseurs
existants produisent des requêtes pour d'autres SIEM ; Nexlog évalue les règles au passage, sans base à interroger, et y
ajoute ce que Sigma ne prévoit pas : le contexte, les habitudes et la fiche en français.

**Une interface sans bibliothèque.** HTML, CSS et JavaScript écrits à la main, intégrés au serveur : 120 Ko à charger, polices comprises, aucune
dépendance à mettre à jour, et une politique de sécurité qui interdit tout script venu d'ailleurs.

## Limites de cette version

- Une seule entreprise par serveur. La console du prestataire, qui suivrait plusieurs clients, reste à faire.
- E-mails seulement : ni SMS, ni appel, ni messagerie instantanée.
- Nexlog observe et prévient. Il ne bloque rien, n'isole aucune machine.
- Pas d'équipements réseau (pare-feu, NAS, bornes Wi-Fi) : seuls Windows et Linux ont un agent. Un serveur Linux qui reçoit
  leur syslog peut les transmettre avec l'option `fichiers` de l'agent, mais aucune règle livrée ne les interprète.
