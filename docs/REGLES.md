# Les 49 règles livrées

Page écrite par `outils/documenter-regles.py` à partir du dossier `regles/`. Ne pas la modifier à la main.

« Départ » est la gravité de base, sur 100. Le contexte l'augmente ou la diminue ensuite :
voir [DETECTION.md](DETECTION.md). Sous 40, l'alerte reste une information ; de 40 à 69, Nexlog
pose une question ; à partir de 70, il prévient tout de suite.

## Connexions

| Règle | Ce qu'elle repère | Départ | MITRE ATT&CK | ISO 27001 |
|---|---|---|---|---|
| NX-CON-01 | **Mots de passe essayés en série depuis le réseau.** Au moins 10 échecs de connexion depuis la même adresse interne (ou sur place) en 5 minutes. | 44 (question) | T1110.001 | 8.5, 8.15, 8.16 |
| NX-CON-02 | **Plusieurs comptes essayés depuis un même appareil.** Au moins 6 comptes différents essayés sans succès depuis la même adresse interne en 10 minutes. | 62 (question) | T1110.003 | 8.5, 8.15, 8.16 |
| NX-CON-03 | **Connexion réussie après de nombreux échecs.** Au moins 5 échecs puis une connexion réussie sur le même compte en 15 minutes. | 62 (question) | T1110, T1078 | 5.17, 8.5, 8.16 |
| NX-CON-04 | **Compte verrouillé.** Un compte a été verrouillé après trop d'erreurs de mot de passe (Windows 4740). | 30 (information) | T1110 | 5.17, 8.16 |
| NX-CON-05 | **Connexion en dehors des horaires habituels.** Une personne ouvre une session en dehors des horaires de l'entreprise, à une heure où on ne la voit jamais. | 44 (question) | T1078 | 5.15, 8.16 |
| NX-CON-06 | **Première connexion depuis un nouvel endroit sur Internet.** Un compte se connecte pour la première fois depuis cette plage d'adresses Internet. | 47 (question) | T1078, T1133 | 5.15, 8.5, 8.16 |
| NX-CON-07 | **Utilisation d'un compte désactivé.** Au moins 3 essais de connexion avec un compte désactivé ou expiré en 10 minutes. | 38 (information) | T1078 | 5.16, 5.18, 8.16 |
| NX-CON-08 | **Mots de passe essayés depuis Internet.** Au moins 15 échecs de connexion venus d'Internet en 10 minutes, toutes adresses confondues. | 46 (question) | T1110 | 8.5, 8.16, 8.20 |

## Comptes

| Règle | Ce qu'elle repère | Départ | MITRE ATT&CK | ISO 27001 |
|---|---|---|---|---|
| NX-CPT-01 | **Nouveau compte créé.** Création d'un compte utilisateur (Windows 4720, useradd). | 45 (question) | T1136 | 5.16, 8.16 |
| NX-CPT-02 | **Compte ajouté à un groupe d'administrateurs.** Un compte rejoint un groupe qui donne la maîtrise de la machine ou du domaine. | 58 (question) | T1098.007 | 5.18, 8.2, 8.16 |
| NX-CPT-03 | **Compte caché avec les pleins pouvoirs.** Un compte autre que root possède l'identifiant 0 sur une machine Linux. | 92 (urgent) | T1136.001, T1098 | 5.16, 8.2, 8.16 |
| NX-CPT-04 | **Clé d'accès à distance ajoutée.** Une clé SSH a été ajoutée à un fichier authorized_keys. | 52 (question) | T1098.004 | 5.17, 8.2, 8.16 |
| NX-CPT-05 | **Mot de passe réinitialisé par un tiers.** Le mot de passe d'un compte a été remplacé par quelqu'un d'autre (Windows 4724). | 26 (information) | T1098 | 5.17, 8.16 |
| NX-CPT-06 | **Compte créé puis supprimé peu après.** Un compte apparaît et disparaît en moins de 4 heures. | 56 (question) | T1136, T1070 | 5.16, 8.16 |

## Droits d'administrateur

| Règle | Ce qu'elle repère | Départ | MITRE ATT&CK | ISO 27001 |
|---|---|---|---|---|
| NX-DRO-01 | **Échecs répétés pour obtenir les droits d'administrateur.** Au moins 3 mots de passe incorrects avec sudo ou su en 5 minutes, sans réussite dans les 2 minutes. | 43 (question) | T1548.003 | 8.2, 8.16 |
| NX-DRO-02 | **Droits d'administrateur demandés sans autorisation.** Un compte absent de sudoers essaie d'exécuter une commande en tant qu'administrateur. | 46 (question) | T1548.003 | 8.2, 8.16 |
| NX-DRO-03 | **Première utilisation des droits d'administrateur.** Un compte utilise sudo ou su pour la première fois sur cette machine. | 29 (information) | T1548.003 | 8.2, 8.16 |
| NX-DRO-04 | **Commande d'administration dangereuse.** Commande lancée avec les droits d'administrateur et typique d'une prise de contrôle à distance ou d'un vol de mots de passe. | 78 (urgent) | T1059.004, T1003.008 | 8.2, 8.16, 8.18 |

## Programmes

| Règle | Ce qu'elle repère | Départ | MITRE ATT&CK | ISO 27001 |
|---|---|---|---|---|
| NX-PRG-01 | **Service suspect installé.** Un service Windows est créé avec une commande ou un emplacement qu'aucun logiciel sérieux n'utilise. | 76 (urgent) | T1543.003, T1569.002 | 8.7, 8.16, 8.19 |
| NX-PRG-02 | **Nouveau service installé.** Un service jamais vu dans l'entreprise vient d'être créé. Information, utile à la corrélation. | 24 (information) | T1543.003 | 8.16, 8.19 |
| NX-PRG-03 | **Tâche automatique suspecte.** Une tâche planifiée est créée avec une commande typique d'un logiciel malveillant. | 71 (urgent) | T1053.005 | 8.7, 8.16, 8.19 |
| NX-PRG-04 | **Nouvelle tâche automatique.** Une tâche planifiée jamais vue vient d'être créée. Information, utile à la corrélation. | 21 (information) | T1053 | 8.16, 8.19 |
| NX-PRG-05 | **Script PowerShell caché.** PowerShell est lancé avec une commande dissimulée, un téléchargement direct ou une technique de contournement connue. | 74 (urgent) | T1059.001, T1027 | 8.7, 8.16 |
| NX-PRG-06 | **Document qui lance un programme.** Word, Excel, Outlook ou un lecteur PDF démarre un interpréteur de commandes. | 86 (urgent) | T1204.002, T1566.001 | 8.7, 8.16 |
| NX-PRG-07 | **Outil de Windows détourné.** Un programme de Windows sert à télécharger ou à exécuter du code, un usage presque toujours malveillant. | 73 (urgent) | T1218, T1105 | 8.7, 8.16, 8.18 |
| NX-PRG-08 | **Programme suspect au démarrage.** Un programme lancé à chaque démarrage se trouve dans un dossier inhabituel ou passe par un interpréteur. | 66 (question) | T1547.001 | 8.7, 8.16 |
| NX-PRG-09 | **Nouveau programme au démarrage.** Un programme jamais vu se lancera à chaque démarrage. Information, utile à la corrélation. | 21 (information) | T1547.001 | 8.16, 8.19 |
| NX-PRG-10 | **Vol de mots de passe.** Un programme tente d'extraire les mots de passe de la mémoire ou du registre de Windows. | 93 (urgent) | T1003.001, T1003.002 | 5.17, 8.7, 8.16 |
| NX-PRG-11 | **Repérage du réseau.** Au moins 4 commandes de repérage différentes lancées par le même compte en 5 minutes. | 43 (question) | T1087, T1033, T1016 | 8.16 |
| NX-PRG-12 | **Prise en main à distance par un autre ordinateur.** Un programme a été lancé à distance avec PsExec, ou par un service d'administration à distance de Windows. | 52 (question) | T1021.002, T1569.002, T1047 | 8.16, 8.18 |

## Protection de la machine

| Règle | Ce qu'elle repère | Départ | MITRE ATT&CK | ISO 27001 |
|---|---|---|---|---|
| NX-PRO-01 | **Journal de sécurité effacé.** Le journal Sécurité ou Système de Windows est vidé, ou les journaux Linux sont supprimés à la main. | 82 (urgent) | T1070.001, T1070.002 | 8.15, 8.16 |
| NX-PRO-02 | **Antivirus désactivé.** La protection en temps réel de Microsoft Defender est coupée et n'est pas revenue en 5 minutes. | 61 (question) | T1562.001 | 8.7, 8.16 |
| NX-PRO-03 | **Virus détecté et non neutralisé.** L'antivirus signale une menace, sans confirmer son nettoyage dans les 10 minutes. | 72 (urgent) | T1204 | 8.7, 8.16 |
| NX-PRO-04 | **Virus neutralisé.** L'antivirus a bloqué une menace. Information. | 32 (information) | T1204 | 8.7, 8.16 |
| NX-PRO-05 | **Pare-feu désactivé.** Le pare-feu de la machine est coupé et n'est pas revenu en 5 minutes. | 55 (question) | T1562.004 | 8.16, 8.20 |
| NX-PRO-06 | **Surveillance de Windows réduite.** La stratégie d'audit a été modifiée pour enregistrer moins d'événements. | 56 (question) | T1562.002 | 8.15, 8.16 |
| NX-PRO-07 | **Protection arrêtée.** Un service de sécurité s'arrête ou est désactivé, sans redémarrer dans les 3 minutes. | 52 (question) | T1562.001 | 8.7, 8.16 |
| NX-PRO-08 | **Agent Nexlog arrêté à la main.** Le service de l'agent a été arrêté alors que la machine reste allumée. | 54 (question) | T1562.001 | 8.15, 8.16 |
| NX-PRO-09 | **Machine muette.** Un serveur ne donne plus de nouvelles, ou un poste se tait alors qu'une alerte le concerne. | 47 (question) | T1562.001 | 8.15, 8.16 |
| NX-PRO-10 | **Préparation d'un rançongiciel.** Une commande supprime les sauvegardes locales ou empêche la réparation de Windows. | 96 (urgent) | T1490 | 8.7, 8.13, 8.16 |
| NX-PRO-11 | **Échec du nettoyage par l'antivirus.** L'antivirus indique qu'il n'a pas réussi à supprimer une menace. | 78 (urgent) | T1204 | 8.7, 8.16 |
| NX-PRO-12 | **Virus bloqués à répétition.** L'antivirus neutralise au moins 3 menaces sur la même machine en 24 heures. | 48 (question) | T1204 | 8.7, 8.16 |

## Réglages et matériel

| Règle | Ce qu'elle repère | Départ | MITRE ATT&CK | ISO 27001 |
|---|---|---|---|---|
| NX-SYS-01 | **Réglage sensible modifié.** Un fichier Linux qui règle les accès ou les tâches automatiques a changé en dehors d'une mise à jour. | 43 (question) | T1053.003, T1543.002, T1556.003 | 8.9, 8.16, 8.32 |
| NX-SYS-02 | **Détournement des programmes du système.** Le fichier /etc/ld.so.preload a été créé ou modifié. | 85 (urgent) | T1574.006 | 8.7, 8.16 |
| NX-SYS-03 | **Support USB inconnu.** Une clé ou un disque USB est branché pour la première fois dans l'entreprise. | 30 (information) | T1091 | 7.10, 8.16 |
| NX-SYS-04 | **Horloge de la machine modifiée.** L'heure a été changée de plus de 5 minutes par un utilisateur. | 32 (information) | T1070.006 | 8.17 |

## Scénarios d'attaque

| Règle | Ce qu'elle repère | Départ | MITRE ATT&CK | ISO 27001 |
|---|---|---|---|---|
| NX-COR-01 | **Attaque en plusieurs étapes.** Plusieurs étapes différentes d'une attaque touchent la même machine en quelques heures. | 88 (urgent) | – | 5.25, 5.26, 8.16 |
| NX-COR-02 | **Attaque qui se propage.** Le même compte ou la même adresse déclenche des signaux sur au moins 3 machines. | 82 (urgent) | – | 5.25, 5.26, 8.16 |

## Nexlog lui-même

| Règle | Ce qu'elle repère | Départ | MITRE ATT&CK | ISO 27001 |
|---|---|---|---|---|
| NX-NEX-01 | **Mots de passe essayés sur la console Nexlog.** Au moins 8 échecs de connexion à la console en 10 minutes depuis la même adresse. | 57 (question) | T1110 | 8.5, 8.15, 8.16 |
