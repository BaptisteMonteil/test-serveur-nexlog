//! Base de données SQLite : un seul fichier, aucun service à administrer.

use rusqlite::{Connection, OptionalExtension};
use std::path::Path;

/// Migrations appliquées dans l'ordre. Ne jamais modifier une entrée publiée :
/// en ajouter une nouvelle à la fin.
const MIGRATIONS: &[&str] = &[r#"
CREATE TABLE agents(
  id INTEGER PRIMARY KEY,
  machine TEXT NOT NULL,            -- identifiant matériel, pour reconnaître une réinstallation
  nom TEXT NOT NULL,
  surnom TEXT NOT NULL DEFAULT '',  -- nom choisi dans l'interface (« PC de Léa »)
  os TEXT NOT NULL, systeme TEXT NOT NULL, arch TEXT NOT NULL,
  role TEXT NOT NULL,               -- serveur | poste
  importante INTEGER NOT NULL DEFAULT 0,
  version TEXT NOT NULL,
  ip TEXT NOT NULL DEFAULT '',
  empreinte TEXT NOT NULL UNIQUE,   -- SHA-256 du certificat en cours
  cert_expire INTEGER NOT NULL,
  suivante TEXT NOT NULL DEFAULT '',-- certificat renouvelé, pas encore utilisé par l'agent
  suivante_expire INTEGER NOT NULL DEFAULT 0,
  cree INTEGER NOT NULL,
  installe INTEGER NOT NULL DEFAULT 0, -- dernière installation ou mise à jour de l'agent
  vu INTEGER NOT NULL,
  derive_ms INTEGER NOT NULL DEFAULT 0,
  arret TEXT NOT NULL DEFAULT '',   -- '' | machine | service
  muet INTEGER NOT NULL DEFAULT 0,  -- alerte de silence déjà levée
  memoire_ko INTEGER NOT NULL DEFAULT 0,
  cpu_ms INTEGER NOT NULL DEFAULT 0,
  demarre INTEGER NOT NULL DEFAULT 0,
  sources TEXT NOT NULL DEFAULT '[]',
  admins TEXT NOT NULL DEFAULT '[]',
  retire INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE positions(
  agent INTEGER NOT NULL, source INTEGER NOT NULL, epoque TEXT NOT NULL, position INTEGER NOT NULL, maj INTEGER NOT NULL,
  PRIMARY KEY(agent, source, epoque)
) WITHOUT ROWID;
CREATE TABLE jetons(
  empreinte TEXT PRIMARY KEY, cree INTEGER NOT NULL, expire INTEGER NOT NULL,
  restants INTEGER NOT NULL, auteur TEXT NOT NULL, note TEXT NOT NULL DEFAULT ''
) WITHOUT ROWID;

CREATE TABLE evenements(
  id INTEGER PRIMARY KEY,
  ts INTEGER NOT NULL, agent INTEGER NOT NULL, source INTEGER NOT NULL, action INTEGER NOT NULL,
  code INTEGER NOT NULL, origine TEXT NOT NULL,
  compte TEXT, ip TEXT,             -- NULL si absents : les index restent petits
  brut TEXT NOT NULL,               -- message Linux, ou champs Windows en JSON
  garde INTEGER NOT NULL DEFAULT 0  -- 1 : preuve d'une alerte, conservée après la purge
);
CREATE INDEX ev_ts ON evenements(ts);
CREATE INDEX ev_compte ON evenements(compte, ts) WHERE compte IS NOT NULL;
CREATE INDEX ev_ip ON evenements(ip, ts) WHERE ip IS NOT NULL;

CREATE TABLE alertes(
  id INTEGER PRIMARY KEY,
  cree INTEGER NOT NULL, maj INTEGER NOT NULL,
  premier INTEGER NOT NULL, dernier INTEGER NOT NULL,
  niveau INTEGER NOT NULL,          -- 0 vert, 1 orange, 2 rouge
  score INTEGER NOT NULL,
  statut TEXT NOT NULL,             -- info | nouvelle | en_cours | resolue | faux_positif
  regle TEXT NOT NULL,              -- règle qui donne son texte à l'alerte
  signal INTEGER NOT NULL DEFAULT 0,
  tactiques INTEGER NOT NULL DEFAULT 0,
  titre TEXT NOT NULL,
  machines TEXT NOT NULL,           -- JSON : identifiants
  comptes TEXT NOT NULL, ips TEXT NOT NULL,
  reponse TEXT NOT NULL DEFAULT '', -- oui | non : réponse de l'entreprise
  assigne TEXT NOT NULL DEFAULT '',
  prise INTEGER, close INTEGER, cloture_par TEXT NOT NULL DEFAULT '',
  escalade INTEGER                  -- envoi du dossier au prestataire
);
CREATE INDEX al_maj ON alertes(maj);
CREATE INDEX al_statut ON alertes(statut, niveau, maj);
CREATE TABLE signaux(
  id INTEGER PRIMARY KEY,
  alerte INTEGER,                   -- NULL : écarté
  cree INTEGER NOT NULL,
  regle TEXT NOT NULL, cle INTEGER NOT NULL,
  agent INTEGER NOT NULL, compte TEXT NOT NULL, ip TEXT NOT NULL,
  premier INTEGER NOT NULL, dernier INTEGER NOT NULL, nombre INTEGER NOT NULL,
  score INTEGER NOT NULL,
  facteurs TEXT NOT NULL,           -- JSON : [[clé, points], …]
  valeurs TEXT NOT NULL,            -- JSON : ce qui remplit les textes ({commande}, {service}…)
  motif TEXT NOT NULL DEFAULT ''    -- pourquoi le signal a été écarté
);
CREATE INDEX sig_alerte ON signaux(alerte) WHERE alerte IS NOT NULL;
CREATE INDEX sig_cree ON signaux(cree);
CREATE TABLE preuves(signal INTEGER NOT NULL, evenement INTEGER NOT NULL, PRIMARY KEY(signal, evenement)) WITHOUT ROWID;
CREATE TABLE suivi(
  id INTEGER PRIMARY KEY, alerte INTEGER NOT NULL, ts INTEGER NOT NULL,
  auteur TEXT NOT NULL, genre TEXT NOT NULL, texte TEXT NOT NULL
);
CREATE INDEX suivi_alerte ON suivi(alerte);

CREATE TABLE exceptions(
  id INTEGER PRIMARY KEY,
  regle TEXT, agent INTEGER, compte TEXT, ip TEXT, contient TEXT,
  motif TEXT NOT NULL, auteur TEXT NOT NULL, cree INTEGER NOT NULL, expire INTEGER,
  genre TEXT NOT NULL DEFAULT 'exception',  -- exception | intervention | reponse
  utilisations INTEGER NOT NULL DEFAULT 0, derniere INTEGER
);
CREATE TABLE habitudes(
  cle INTEGER PRIMARY KEY, genre TEXT NOT NULL, agent INTEGER NOT NULL, libelle TEXT NOT NULL,
  premier INTEGER NOT NULL, dernier INTEGER NOT NULL, jours INTEGER NOT NULL, confirmee INTEGER NOT NULL
);
CREATE TABLE regles_reglages(id TEXT PRIMARY KEY, active INTEGER NOT NULL, decalage INTEGER NOT NULL DEFAULT 0) WITHOUT ROWID;

CREATE TABLE stats(
  heure INTEGER NOT NULL, agent INTEGER NOT NULL,
  recus INTEGER NOT NULL, utiles INTEGER NOT NULL, signaux INTEGER NOT NULL, ecartes INTEGER NOT NULL, alertes INTEGER NOT NULL,
  PRIMARY KEY(heure, agent)
) WITHOUT ROWID;

CREATE TABLE courriels(
  id INTEGER PRIMARY KEY, alerte INTEGER, genre TEXT NOT NULL,   -- question | consigne | dossier | resume | test
  destinataire TEXT NOT NULL, pas_avant INTEGER NOT NULL, cree INTEGER NOT NULL,
  envoye INTEGER, essais INTEGER NOT NULL DEFAULT 0, erreur TEXT NOT NULL DEFAULT '', sujet TEXT NOT NULL DEFAULT ''
);
CREATE INDEX courriels_attente ON courriels(pas_avant) WHERE envoye IS NULL;
CREATE TABLE liens(
  empreinte TEXT PRIMARY KEY, alerte INTEGER NOT NULL, expire INTEGER NOT NULL
) WITHOUT ROWID;

CREATE TABLE utilisateurs(
  id INTEGER PRIMARY KEY, identifiant TEXT NOT NULL UNIQUE COLLATE NOCASE, nom TEXT NOT NULL,
  role TEXT NOT NULL,               -- admin | prestataire | lecteur
  mdp TEXT NOT NULL, totp TEXT NOT NULL DEFAULT '', totp_pas INTEGER NOT NULL DEFAULT 0,
  cree INTEGER NOT NULL, vu INTEGER
);
CREATE TABLE sessions(
  empreinte TEXT PRIMARY KEY, utilisateur INTEGER NOT NULL, cree INTEGER NOT NULL, vu INTEGER NOT NULL, ip TEXT NOT NULL
) WITHOUT ROWID;
CREATE TABLE activite(
  id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, auteur TEXT NOT NULL, ip TEXT NOT NULL, action TEXT NOT NULL, detail TEXT NOT NULL
);
CREATE TABLE reglages(cle TEXT PRIMARY KEY, valeur TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE archives(
  ordre INTEGER PRIMARY KEY, jour TEXT NOT NULL UNIQUE, fichier TEXT NOT NULL,
  evenements INTEGER NOT NULL, dernier_id INTEGER NOT NULL, octets INTEGER NOT NULL,
  sha256 TEXT NOT NULL, precedent TEXT NOT NULL, chaine TEXT NOT NULL, cree INTEGER NOT NULL, supprimee INTEGER
);
"#];

/// Usage prévu d'une connexion : règle la mémoire et la durabilité.
pub enum Usage {
    /// Le moteur : chaque lot confirmé à l'agent est réellement sur le disque.
    Moteur,
    /// L'interface et les tâches de fond.
    Lecture,
}

pub fn ouvrir(chemin: &Path, usage: Usage) -> rusqlite::Result<Connection> {
    let c = Connection::open(chemin)?;
    c.busy_timeout(std::time::Duration::from_secs(10))?;
    let (synchro, cache) = match usage {
        Usage::Moteur => ("FULL", -8000),
        Usage::Lecture => ("NORMAL", -1500),
    };
    c.execute_batch(&format!(
        "PRAGMA auto_vacuum=INCREMENTAL; PRAGMA journal_mode=WAL; PRAGMA synchronous={synchro};
         PRAGMA cache_size={cache}; PRAGMA temp_store=MEMORY; PRAGMA foreign_keys=OFF; PRAGMA journal_size_limit=33554432;"
    ))?;
    c.set_prepared_statement_cache_capacity(48);
    Ok(c)
}

pub fn migrer(c: &mut Connection) -> rusqlite::Result<()> {
    let version: usize = c.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))? as usize;
    for (i, sql) in MIGRATIONS.iter().enumerate().skip(version) {
        let t = c.transaction()?;
        t.execute_batch(sql)?;
        t.execute_batch(&format!("PRAGMA user_version={}", i + 1))?;
        t.commit()?;
    }
    Ok(())
}

pub fn lire_reglage(c: &Connection, cle: &str) -> Option<String> {
    c.prepare_cached("SELECT valeur FROM reglages WHERE cle=?1")
        .and_then(|mut r| r.query_row([cle], |l| l.get(0)).optional())
        .ok()
        .flatten()
}

pub fn ecrire_reglage(c: &Connection, cle: &str, valeur: &str) -> rusqlite::Result<()> {
    c.execute("INSERT INTO reglages(cle,valeur) VALUES(?1,?2) ON CONFLICT(cle) DO UPDATE SET valeur=excluded.valeur", [cle, valeur])?;
    Ok(())
}

pub fn journaliser(c: &Connection, auteur: &str, ip: &str, action: &str, detail: &str) {
    let _ = c.execute(
        "INSERT INTO activite(ts,auteur,ip,action,detail) VALUES(?1,?2,?3,?4,?5)",
        rusqlite::params![nexlog_commun::maintenant_ms(), auteur, ip, action, detail],
    );
}
