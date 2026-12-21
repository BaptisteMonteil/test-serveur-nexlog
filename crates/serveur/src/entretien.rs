//! Tâches de fond : archives quotidiennes, purge, résumé hebdomadaire.
//!
//! Les événements restent consultables quelques semaines dans la base, puis
//! vivent dans des archives compressées. Chaque archive est chaînée à la
//! précédente par son empreinte : en modifier une se voit immédiatement.

use crate::base::{ouvrir, Usage};
use crate::etat::Etat;
use crate::horloge;
use crate::moteur::evenement::Evenement;
use crate::moteur::{normaliser, relire_brut};
use crate::reseau::Certificat;
use crate::traduction;
use crate::web::alertes::noms_machines;
use crate::web::reglages::nombre;
use nexlog_commun::{hexa, maintenant_ms, sha256};
use ring::digest::{Context, SHA256};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::json;
use std::io::{Read, Write};
use std::path::Path;
use std::sync::mpsc::Receiver;
use std::sync::Arc;
use std::time::Duration;

const JOUR: i64 = 86_400_000;
/// Attendre deux jours : un portable rallumé le lundi envoie ses journaux du vendredi.
const DELAI_ARCHIVE: i64 = 2 * JOUR;

pub fn tourner(e: Arc<Etat>, cert: Option<Arc<Certificat>>, arret: Receiver<()>) {
    let Ok(mut c) = ouvrir(&e.config.base(), Usage::Lecture) else { return };
    // Laisser le serveur démarrer tranquillement.
    let mut attente = Duration::from_secs(90);
    loop {
        match arret.recv_timeout(attente) {
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            _ => return,
        }
        attente = Duration::from_secs(600);
        if let Err(x) = passage(&mut c, &e.config.donnees.join("archives"), maintenant_ms()) {
            eprintln!("<4>entretien : {x}");
        }
        if let Err(x) = crate::courrier::prevoir_resume(&c) {
            eprintln!("<4>résumé : {x}");
        }
        let _ = e.courrier.try_send(());
        // Certificat du serveur renouvelé et remplacé sans interruption.
        if let Some(cert) = &cert {
            let r = e.pki.certificat_serveur(&e.config.donnees.join("certificats"), &e.config).and_then(|p| cert.remplacer(p));
            if let Err(x) = r {
                eprintln!("<4>certificat : {x}");
            }
        }
    }
}

pub fn passage(c: &mut Connection, dossier: &Path, t: i64) -> rusqlite::Result<()> {
    archiver_en_retard(c, dossier, t)?;
    purger(c, dossier, t)
}

struct Compteur<W: Write> {
    w: W,
    h: Context,
    n: u64,
}
impl<W: Write> Write for Compteur<W> {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        let n = self.w.write(b)?;
        self.h.update(&b[..n]);
        self.n += n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.w.flush()
    }
}

fn disque(e: std::io::Error) -> rusqlite::Error {
    rusqlite::Error::ToSqlConversionFailure(Box::new(e))
}

/// Écrit dans un fichier compressé les événements d'un jour dont l'identifiant
/// dépasse `depuis`. Renvoie le nombre d'événements archivés.
fn archiver(c: &mut Connection, dossier: &Path, jour: &str, depuis: i64, t: i64) -> rusqlite::Result<i64> {
    let (Some(debut), Some(fin)) = (horloge::debut_jour(jour), horloge::jour_suivant(jour).and_then(|j| horloge::debut_jour(&j))) else { return Ok(0) };
    let machines = noms_machines(c)?;
    // Une seconde archive pour le même jour contient les retardataires.
    let deja: i64 = c.query_row("SELECT COUNT(*) FROM archives WHERE jour=?1 OR jour LIKE ?1||'+%'", [jour], |l| l.get(0))?;
    let cle = if deja == 0 { jour.to_string() } else { format!("{jour}+{deja}") };
    std::fs::create_dir_all(dossier).map_err(disque)?;
    let nom = format!("nexlog-{cle}.jsonl.gz");
    let provisoire = dossier.join(format!("{nom}.partiel"));
    let f = std::fs::File::create(&provisoire).map_err(disque)?;
    let compteur = Compteur { w: std::io::BufWriter::new(f), h: Context::new(&SHA256), n: 0 };
    let mut gz = flate2::write::GzEncoder::new(compteur, flate2::Compression::new(6));
    let (mut n, mut dernier_id) = (0i64, depuis);
    {
        let mut r = c.prepare("SELECT id,ts,agent,source,code,origine,brut FROM evenements WHERE ts>=?1 AND ts<?2 AND id>?3 ORDER BY ts, id")?;
        let mut l = r.query([debut, fin, depuis])?;
        while let Some(x) = l.next()? {
            let (ts, agent, code): (i64, i64, u32) = (x.get(1)?, x.get(2)?, x.get(4)?);
            let (origine, brut): (String, String) = (x.get(5)?, x.get(6)?);
            let machine = machines.get(&agent).map(|s| s.as_str()).unwrap_or("machine retirée");
            let b = relire_brut(ts, x.get(3)?, code, &origine, &brut);
            let s = b.source;
            let mut e = Evenement::depuis(b, agent, machine);
            normaliser::normaliser(&mut e, s);
            let ligne = json!({
                "id": x.get::<_, i64>(0)?, "date": horloge::local(ts).to_rfc3339(), "machine": machine, "action": e.action.nom(),
                "compte": e.compte, "ip": e.ip, "phrase": traduction::evenement(&e), "origine": origine, "code": code,
                "brut": serde_json::from_str::<serde_json::Value>(&brut).ok().filter(|v| v.is_object()).unwrap_or(serde_json::Value::String(brut.clone())),
            });
            writeln!(gz, "{ligne}").map_err(disque)?;
            n += 1;
            dernier_id = dernier_id.max(x.get(0)?);
        }
    }
    let mut compteur = gz.finish().map_err(disque)?;
    compteur.flush().map_err(disque)?;
    compteur.w.get_ref().sync_all().map_err(disque)?;
    let (octets, sha) = (compteur.n as i64, hexa(compteur.h.finish().as_ref()));
    std::fs::rename(&provisoire, dossier.join(&nom)).map_err(disque)?;

    let tr = c.transaction()?;
    let precedent = derniere_chaine(&tr)?;
    let chaine = maillon(&precedent, &cle, n, &sha);
    tr.execute(
        "INSERT INTO archives(jour,fichier,evenements,dernier_id,octets,sha256,precedent,chaine,cree) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
        params![cle, nom, n, dernier_id, octets, sha, precedent, chaine, t],
    )?;
    tr.commit()?;
    // Copie lisible des empreintes, à côté des fichiers.
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(dossier.join("EMPREINTES.txt")) {
        let _ = writeln!(f, "{sha}  {nom}  chaine={chaine}");
    }
    Ok(n)
}

fn derniere_chaine(c: &Connection) -> rusqlite::Result<String> {
    Ok(c.query_row("SELECT chaine FROM archives ORDER BY ordre DESC LIMIT 1", [], |l| l.get(0)).optional()?.unwrap_or_else(|| "origine".into()))
}

fn maillon(precedent: &str, jour: &str, n: i64, sha: &str) -> String {
    hexa(&sha256(format!("{precedent}|{jour}|{n}|{sha}").as_bytes()))
}

fn archiver_en_retard(c: &mut Connection, dossier: &Path, t: i64) -> rusqlite::Result<()> {
    let Some(premier): Option<i64> = c.query_row("SELECT MIN(ts) FROM evenements WHERE garde=0", [], |l| l.get(0))? else { return Ok(()) };
    let derniere: Option<String> = c.query_row("SELECT MAX(substr(jour,1,10)) FROM archives", [], |l| l.get(0))?;
    let mut j = match derniere {
        Some(d) => horloge::jour_suivant(&d).unwrap_or(d),
        None => horloge::jour(premier),
    };
    // Rattrape au plus 40 jours par passage (serveur longtemps éteint).
    for _ in 0..40 {
        let Some(fin) = horloge::jour_suivant(&j).and_then(|s| horloge::debut_jour(&s)) else { return Ok(()) };
        if fin + DELAI_ARCHIVE > t {
            return Ok(());
        }
        let debut = horloge::debut_jour(&j).unwrap_or(0);
        let n: i64 = c.query_row("SELECT EXISTS(SELECT 1 FROM evenements WHERE ts>=?1 AND ts<?2)", [debut, fin], |l| l.get(0))?;
        if n > 0 {
            archiver(c, dossier, &j, 0, t)?;
        }
        j = horloge::jour_suivant(&j).unwrap_or(j);
    }
    Ok(())
}

fn purger(c: &mut Connection, dossier: &Path, t: i64) -> rusqlite::Result<()> {
    let limite_jour = horloge::jour(t - nombre(c, "retention_jours").max(3) * JOUR);
    let limite = horloge::debut_jour(&limite_jour).unwrap_or(0);
    // Événements arrivés après l'archivage de leur jour : les archiver avant de les effacer.
    if let Some(p) = c.query_row::<Option<i64>, _, _>("SELECT MIN(ts) FROM evenements WHERE ts<?1 AND garde=0", [limite], |l| l.get(0))? {
        let mut j = horloge::jour(p);
        while horloge::debut_jour(&j).map(|d| d < limite).unwrap_or(false) {
            let dernier: Option<i64> = c.query_row("SELECT MAX(dernier_id) FROM archives WHERE jour=?1 OR jour LIKE ?1||'+%'", [&j], |l| l.get(0))?;
            let (d, f) = (horloge::debut_jour(&j).unwrap_or(0), horloge::jour_suivant(&j).and_then(|s| horloge::debut_jour(&s)).unwrap_or(0));
            let reste: i64 = c.query_row("SELECT EXISTS(SELECT 1 FROM evenements WHERE ts>=?1 AND ts<?2 AND id>?3)", [d, f, dernier.unwrap_or(0)], |l| l.get(0))?;
            if reste > 0 {
                archiver(c, dossier, &j, dernier.unwrap_or(0), t)?;
            }
            let Some(s) = horloge::jour_suivant(&j) else { break };
            j = s;
        }
        // Par petits paquets, pour ne jamais bloquer la réception.
        loop {
            let n = c.execute("DELETE FROM evenements WHERE id IN (SELECT id FROM evenements WHERE ts<?1 AND garde=0 LIMIT 4000)", [limite])?;
            if n == 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        c.execute_batch("PRAGMA incremental_vacuum(4000);")?;
    }

    // Archives trop anciennes : le fichier disparaît, son maillon reste.
    let vieille = horloge::jour(t - nombre(c, "archives_jours").max(7) * JOUR);
    let l: Vec<(String, String)> = {
        let mut r = c.prepare("SELECT jour,fichier FROM archives WHERE supprimee IS NULL AND substr(jour,1,10)<?1")?;
        let v = r.query_map([vieille], |l| Ok((l.get(0)?, l.get(1)?)))?.collect::<Result<_, _>>()?;
        v
    };
    for (j, f) in l {
        let _ = std::fs::remove_file(dossier.join(f));
        c.execute("UPDATE archives SET supprimee=?2 WHERE jour=?1", params![j, t])?;
    }

    // Preuves et alertes : même durée que les archives.
    let ancien = t - nombre(c, "archives_jours").max(30) * JOUR;
    c.execute("DELETE FROM signaux WHERE alerte IS NULL AND cree<?1", [t - 90 * JOUR])?;
    c.execute("DELETE FROM signaux WHERE alerte IN (SELECT id FROM alertes WHERE maj<?1 AND statut NOT IN ('nouvelle','en_cours'))", [ancien])?;
    c.execute("DELETE FROM suivi WHERE alerte IN (SELECT id FROM alertes WHERE maj<?1 AND statut NOT IN ('nouvelle','en_cours'))", [ancien])?;
    c.execute("DELETE FROM alertes WHERE maj<?1 AND statut NOT IN ('nouvelle','en_cours')", [ancien])?;
    c.execute("DELETE FROM preuves WHERE signal NOT IN (SELECT id FROM signaux)", [])?;
    c.execute("UPDATE evenements SET garde=0 WHERE garde=1 AND ts<?1 AND id NOT IN (SELECT evenement FROM preuves)", [limite])?;
    c.execute("DELETE FROM stats WHERE heure<?1", [(t - 400 * JOUR) / 3_600_000])?;
    c.execute("DELETE FROM courriels WHERE cree<?1", [t - 90 * JOUR])?;
    c.execute("DELETE FROM activite WHERE ts<?1", [t - 400 * JOUR])?;
    c.execute("DELETE FROM habitudes WHERE dernier<?1", [t - 180 * JOUR])?;
    c.execute("DELETE FROM exceptions WHERE expire<?1", [t - 90 * JOUR])?;
    c.execute("DELETE FROM positions WHERE maj<?1", [t - 120 * JOUR])?;
    c.execute_batch("PRAGMA optimize;")?;
    Ok(())
}

/// Recalcule toutes les empreintes. Renvoie (nombre de fichiers vérifiés, problèmes).
pub fn verifier(c: &Connection, dossier: &Path) -> rusqlite::Result<(i64, Vec<String>)> {
    let mut problemes = vec![];
    let mut precedent = "origine".to_string();
    let mut n = 0;
    let mut r = c.prepare("SELECT jour,fichier,evenements,sha256,precedent,chaine,supprimee IS NOT NULL FROM archives ORDER BY ordre")?;
    let mut l = r.query([])?;
    while let Some(x) = l.next()? {
        let (jour, fichier, evts, sha, prec, chaine, supprimee): (String, String, i64, String, String, String, bool) =
            (x.get(0)?, x.get(1)?, x.get(2)?, x.get(3)?, x.get(4)?, x.get(5)?, x.get(6)?);
        if prec != precedent || maillon(&prec, &jour, evts, &sha) != chaine {
            problemes.push(format!("{jour} : la chaîne d'empreintes est rompue."));
        }
        precedent = chaine;
        if supprimee {
            continue;
        }
        match std::fs::File::open(dossier.join(&fichier)) {
            Err(_) => problemes.push(format!("{jour} : le fichier {fichier} a disparu.")),
            Ok(mut f) => {
                let mut h = Context::new(&SHA256);
                let mut t = vec![0u8; 128 * 1024];
                loop {
                    match f.read(&mut t) {
                        Ok(0) => break,
                        Ok(k) => h.update(&t[..k]),
                        Err(_) => {
                            problemes.push(format!("{jour} : lecture impossible."));
                            break;
                        }
                    }
                }
                if hexa(h.finish().as_ref()) != sha {
                    problemes.push(format!("{jour} : le contenu de {fichier} a été modifié."));
                }
                n += 1;
            }
        }
    }
    Ok((n, problemes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::base;

    #[test]
    fn archives_chainees_et_purge() {
        let d = std::env::temp_dir().join(format!("nexlog-arch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let mut c = Connection::open_in_memory().unwrap();
        base::migrer(&mut c).unwrap();
        c.execute("INSERT INTO agents(machine,nom,os,systeme,arch,role,version,empreinte,cert_expire,cree,vu) VALUES('m','SRV','linux','','','serveur','','e',0,0,0)", []).unwrap();
        let t = maintenant_ms();
        let ajouter = |c: &Connection, jours: i64, n: i64, garde: i64| {
            for k in 0..n {
                c.execute(
                    "INSERT INTO evenements(ts,agent,source,action,code,origine,brut,garde) VALUES(?1,1,1,1,0,'sshd','Accepted password for lea from 10.0.0.2 port 1 ssh2',?2)",
                    [t - jours * JOUR + k, garde],
                )
                .unwrap();
            }
        };
        ajouter(&c, 40, 50, 0);
        ajouter(&c, 40, 1, 1); // preuve d'une alerte
        ajouter(&c, 10, 30, 0);
        ajouter(&c, 0, 5, 0);
        c.execute("INSERT INTO preuves(signal,evenement) VALUES(1,51)", []).unwrap();
        c.execute("INSERT INTO signaux(id,alerte,cree,regle,cle,agent,compte,ip,premier,dernier,nombre,score,facteurs,valeurs) VALUES(1,1,?1,'x',1,1,'','',0,0,1,50,'[]','{}')", [t]).unwrap();
        c.execute("INSERT INTO alertes(id,cree,maj,premier,dernier,niveau,score,statut,regle,titre,machines,comptes,ips) VALUES(1,?1,?1,0,0,1,50,'nouvelle','x','','[1]','[]','[]')", [t]).unwrap();
        passage(&mut c, &d, t).unwrap();
        let n = |c: &Connection, q: &str| -> i64 { c.query_row(q, [], |l| l.get(0)).unwrap() };
        assert_eq!(n(&c, "SELECT COUNT(*) FROM archives"), 2);
        assert_eq!(n(&c, "SELECT SUM(evenements) FROM archives"), 81);
        assert_eq!(n(&c, "SELECT COUNT(*) FROM evenements"), 36, "la preuve est conservée après la purge");
        assert_eq!(verifier(&c, &d).unwrap(), (2, vec![]));
        // Un portable absent depuis longtemps envoie de vieux événements.
        ajouter(&c, 39, 3, 0);
        passage(&mut c, &d, t + 1).unwrap();
        assert_eq!(n(&c, "SELECT COUNT(*) FROM archives"), 3);
        ajouter(&c, 40, 4, 0);
        passage(&mut c, &d, t + 2).unwrap();
        assert_eq!(n(&c, "SELECT COUNT(*) FROM archives WHERE jour LIKE '%+1'"), 1, "archive complémentaire");
        assert_eq!(verifier(&c, &d).unwrap().1, Vec::<String>::new());
        // Toute retouche se voit.
        let f: String = c.query_row("SELECT fichier FROM archives ORDER BY jour LIMIT 1", [], |l| l.get(0)).unwrap();
        let mut o = std::fs::read(d.join(&f)).unwrap();
        let k = o.len() / 2;
        o[k] ^= 1;
        std::fs::write(d.join(&f), o).unwrap();
        assert_eq!(verifier(&c, &d).unwrap().1.len(), 1);
        let _ = std::fs::remove_dir_all(&d);
    }
}
