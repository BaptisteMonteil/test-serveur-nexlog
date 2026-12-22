# Comment Nexlog décide

L'objectif : prévenir pour les vraies attaques, se taire le reste du temps. Une petite entreprise n'a personne pour
trier cinquante alertes par jour ; à la dixième fausse alerte, plus personne ne les lit.

## Du journal à l'alerte

1. **L'agent choisit à la source.** Il ne transmet que ce qui sert à la sécurité : une cinquantaine de types d'événements
   dans neuf journaux Windows, et une trentaine de programmes Linux. Le reste ne quitte pas la machine.
2. **Le serveur traduit.** Windows, SSH, sudo ou Defender décrivent les mêmes faits de façons différentes. Nexlog les
   ramène à une cinquantaine d'actions : `connexion_echec`, `compte_cree`, `antivirus_desactive`…
3. **Les règles repèrent.** 49 règles au format Sigma. Certaines comptent (« 10 échecs en 5 minutes »), d'autres
   suivent un ordre (« 5 échecs, puis une réussite »).
4. **Le contexte pèse.** Chaque règle a une gravité de départ sur 100. L'heure, la machine, le compte, l'adresse, les
   habitudes l'augmentent ou la diminuent.
5. **La corrélation relie.** Les signaux qui appartiennent à la même histoire rejoignent la même alerte.
6. **Le niveau décide qui est prévenu.**

| Score | Niveau | Qui est prévenu |
|---|---|---|
| moins de 15 | écarté | personne ; visible dans « Ce qui a été écarté » |
| 15 à 39 | information | personne ; visible dans les alertes, « Pour information » |
| 40 à 69 | question | l'entreprise, une minute plus tard, avec une question simple |
| 70 à 100 | urgent | l'entreprise et le prestataire, tout de suite |

Une question sans réponse après 4 heures part au prestataire. « Non, je ne sais pas » l'envoie immédiatement.

## Ce qui évite les fausses alertes

| Mécanisme | Exemple |
|---|---|
| **Seuils** | une faute de frappe dans un mot de passe ne compte pas ; dix en cinq minutes, oui |
| **Contexte** | un compte créé hors des horaires pèse 14 points de plus ; créé par l'administrateur habituel, 14 de moins |
| **Habitudes** | un compte qui se connecte chaque nuit pour la sauvegarde devient normal après trois jours différents |
| **Apprentissage** | la première semaine, ce qui est seulement nouveau pèse 20 points de moins |
| **Annulation** | un antivirus coupé puis réactivé dans les cinq minutes (mise à jour) est écarté |
| **Regroupement** | mille essais du même robot font une seule alerte, avec un compteur |
| **Mises à jour** | un fichier système modifié est excusé s'il appartient au paquet qu'on vient d'installer |
| **Réponses** | après « Oui, c'est nous », la même question n'est plus posée pendant 30 jours |
| **Intervention** | « Je vais intervenir » met en sourdine ce qui est normal pendant des travaux |
| **Exceptions** | par règle, machine, compte, adresse ou contenu, avec une date de fin |

Chacun a une limite, pour ne pas devenir une cachette :

- Un signal écarté n'impose jamais le silence au suivant. Une surveillance relancée ce matin peut être arrêtée ce soir.
- Une réponse ne vaut que pour ce qui était affiché. Une autre adresse, un autre compte : nouvelle question.
- Certaines règles sont marquées `toujours` : ni intervention, ni exception générale ne les masque. C'est le cas de la
  suppression des sauvegardes ou du vol de mots de passe.
- Rien n'est effacé : chaque signal écarté garde sa raison, consultable.

## La corrélation

Un signal rejoint une alerte ouverte s'il partage la même adresse, ou le même compte sur la même machine, ou s'il suit
de près un autre fait sérieux sur la même machine. Deux scénarios transforment alors plusieurs faits en alerte urgente :

- **NX-COR-01, attaque en plusieurs étapes** : trois étapes différentes d'une attaque sur la même machine, ou une entrée
  suivie d'une installation durable, d'une prise de droits, d'une dissimulation ou de dégâts.
- **NX-COR-02, propagation** : le même compte ou la même adresse en cause sur trois machines.

De simples essais de mots de passe n'aspirent pas le reste : un serveur exposé à Internet en reçoit toute l'année.

## Le score et la « grille IERA »

Les documents du projet mentionnent une grille IERA, sans la définir. Nexlog utilise donc sa propre échelle de 0 à 100,
expliquée ci-dessus et visible dans chaque alerte (« Pourquoi ce niveau ? »). Si l'équipe précise cette grille, les
points se règlent à deux endroits : `nexlog.score` et `nexlog.facteurs` dans chaque règle, et les seuils 40 et 70 dans
`crates/serveur/src/moteur/mod.rs`.

## Les phrases

Aucun texte n'est inventé par une intelligence artificielle. Chaque règle porte sa fiche : un titre, une question, ce
qui s'est passé, pourquoi c'est important, que faire, quand appeler un expert. Nexlog y place les noms, dates et adresses
réels. La même alerte donne donc toujours le même texte, et ces textes se relisent et se corrigent comme du code.

## Écrire une règle

Placez un fichier `.yml` dans `/etc/nexlog/regles/`, vérifiez-le, puis redémarrez :

```bash
sudo nexlog-serveur regles          # vérifie toutes les règles, livrées et ajoutées
sudo systemctl restart nexlog-serveur
```

Un fichier qui porte l'identifiant d'une règle livrée la remplace. Une règle Sigma publique fonctionne aussi telle
quelle, avec une fiche générique, si elle porte sur des événements que l'agent transmet.

```yaml
title: Compte de sauvegarde utilisé à la main
id: PERSO-01
status: test
description: Le compte de sauvegarde ouvre une session, alors qu'il ne sert qu'à une tâche automatique.
tags: [attack.initial_access, attack.t1078]
logsource: {product: nexlog}
detection:
  session:
    action: connexion_ok
    compte: svc-sauvegarde
    mode: [distance, clavier]
  condition: session
level: high
nexlog:
  score: 60
  facteurs: {ip_externe: 20, hors_horaires: 10}
  regrouper: [machine, compte]
  silence: 12h
  iso27001: ["5.15", "8.2"]
  fiche:
    titre: "Le compte de sauvegarde a servi à se connecter à {machine}"
    question: "Quelqu'un a-t-il utilisé le compte {compte} sur {machine} ?"
    passe: "Le {date}, le compte « {compte} » a ouvert une session sur {machine}[[ depuis {origine}]]."
    pourquoi: "Ce compte ne sert qu'à la sauvegarde automatique. Personne ne devrait s'en servir à la main."
    gestes:
      - "Demandez à votre prestataire s'il l'a utilisé."
      - "Sinon, changez le mot de passe de ce compte."
    expert: "Aujourd'hui si personne ne reconnaît cette connexion."
```

Un passage entre `[[` et `]]` disparaît si l'information manque.

| Élément | Valeurs |
|---|---|
| Champs d'un événement | `action`, `machine`, `compte`, `cible`, `ip`, `reseau` (`internet`, `local`), `mode`, `processus`, `commande`, `parent`, `fichier`, `service`, `groupe`, `horaire` (`ouvert`, `ferme`), `role`, `code`, `origine`, `message`, ou le nom d'un champ Windows (`TargetUserName`…) |
| Modificateurs | `contains`, `startswith`, `endswith`, `re`, `cidr`, `gt`, `gte`, `lt`, `lte`, `exists`, `all` |
| Condition | `and`, `or`, `not`, parenthèses, `1 of selection*`, `all of them` |
| Corrélation | `event_count`, `value_count`, `temporal_ordered` avec `group-by`, `timespan` et un seuil |
| Actions | liste complète dans `crates/serveur/src/moteur/evenement.rs` |
| Facteurs | liste complète, avec leurs points, dans `crates/serveur/src/moteur/facteurs.rs` |

Les règles livrées, dans `regles/`, sont les meilleurs exemples. Les essais automatiques refusent une règle sans fiche
complète ou sans mesure ISO 27001.
