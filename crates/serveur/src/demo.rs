//! « Atelier Martin » : une entreprise fictive jouée devant le vrai moteur, en
//! temps accéléré. Sert à deux choses : montrer Nexlog sans installer une seule
//! machine (`nexlog-serveur demo`), et mesurer ce qu'il détecte et ce qui le trompe.

use crate::base::{ecrire_reglage, migrer};
use crate::config::Config;
use crate::etat::{Etat, Message};
use crate::horloge;
use crate::moteur::{enregistrer_agent, regles, Moteur};
use nexlog_commun::{compresser, maintenant_ms, EvenementBrut, Lot, PROTOCOLE};
use nexlog_simulateur::{attaques, etat, journee, win, Alea, Fait, ATTAQUES, JOUR, MINUTE, PARC};
use rusqlite::{params, Connection};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

const PAS: i64 = 2 * MINUTE;
const PRESTATAIRE: &str = "Nora (Info Proximité)";

pub struct Theatre {
    pub m: Moteur,
    pub agents: Vec<i64>,
    /// Heure du dernier démarrage, 0 si la machine est éteinte.
    allumees: Vec<i64>,
    position: u64,
    alea: Alea,
    premier_jour: i32,
}

impl Theatre {
    pub fn nouveau(mut base: Connection, jour: &str, graine: u64) -> Result<Theatre, String> {
        let e = |e: rusqlite::Error| e.to_string();
        let t = horloge::debut_jour(jour).ok_or("jour invalide")?;
        migrer(&mut base).map_err(e)?;
        for (cle, v) in [
            ("entreprise", "Atelier Martin"),
            ("horaires", r#"{"debut":"07:30","fin":"19:30","jours":[0,1,2,3,4]}"#),
            ("courriel_entreprise", "p.martin@atelier-martin.example"),
            ("courriel_prestataire", "support@info-proximite.example"),
            ("prestataire_nom", "Info Proximité"),
            ("prestataire_telephone", "01 99 00 12 34"),
        ] {
            ecrire_reglage(&base, cle, v).map_err(e)?;
        }
        let mut agents = vec![];
        for (i, m) in PARC.iter().enumerate() {
            let id = enregistrer_agent(&base, &format!("demo-{i}"), &etat(m, t, t), m.ip, &format!("demo-{i}"), t + 365 * JOUR, t).map_err(e)?;
            base.execute("UPDATE agents SET importante=?2 WHERE id=?1", params![id, m.importante]).map_err(e)?;
            agents.push(id);
        }
        let m = Moteur::nouveau(base, regles::charger(None)).map_err(e)?;
        let allumees = PARC.iter().map(|m| if m.role == "serveur" { t } else { 0 }).collect();
        Ok(Theatre { m, agents, allumees, position: 0, alea: Alea::nouveau(graine), premier_jour: horloge::numero_jour(t) })
    }

    /// Événements ordinaires de la journée.
    pub fn quotidien(&mut self, jour: &str) -> Vec<Fait> {
        let t = horloge::debut_jour(jour).unwrap_or(0);
        journee(&mut self.alea, t, horloge::dans_la_semaine(t + 12 * 3_600_000).0 as u32, (horloge::numero_jour(t + 3_600_000) - self.premier_jour) as u32)
    }

    /// Une attaque à l'heure dite. Les postes visés sont allumés pour l'occasion.
    pub fn attaque(&mut self, a: &attaques::Attaque, t: i64) -> Vec<Fait> {
        let mut v = (a.jouer)(&mut self.alea, t);
        for m in 2..PARC.len() {
            let bornes = v.iter().filter(|f| f.0 == m).map(|f| f.1.ts).fold(None, |b: Option<(i64, i64)>, x| Some(b.map_or((x, x), |(i, s)| (i.min(x), s.max(x)))));
            let Some((debut, fin)) = bornes else { continue };
            let (jour, minutes) = horloge::dans_la_semaine(t);
            if jour >= 5 || !(9 * 60..17 * 60).contains(&minutes) {
                v.push((m, win(debut - 3 * MINUTE, "System", 6005, &[])));
                v.push((m, win(fin + 25 * MINUTE, "System", 6006, &[])));
            }
        }
        v.sort_by_key(|f| f.1.ts);
        v
    }

    fn lot(&mut self, m: usize, t: i64, ev: Vec<EvenementBrut<'static>>, arret: bool) -> rusqlite::Result<()> {
        let mut e = etat(&PARC[m], self.allumees[m], t);
        e.arret = arret.then(|| "machine".into());
        self.m.traiter(self.agents[m], PARC[m].ip, Lot { v: PROTOCOLE, envoye: t, etat: Some(e), ev }, t).map(|_| ())
    }

    /// Un événement, à son heure.
    fn fait(&mut self, (m, mut e): Fait) -> rusqlite::Result<()> {
        self.position += 1;
        e.epoque = "demo".into();
        e.position = self.position;
        let t = e.ts;
        let extinction = e.origine == "System" && e.code == 6006;
        if e.origine == "System" && e.code == 6005 || self.allumees[m] == 0 {
            self.allumees[m] = t;
        }
        self.lot(m, t, vec![e], extinction)?;
        if extinction && PARC[m].role != "serveur" {
            self.allumees[m] = 0;
        }
        Ok(())
    }

    /// Fait passer le temps jusqu'à `fin`, en jouant les événements dans l'ordre.
    pub fn jouer(&mut self, debut: i64, fin: i64, faits: Vec<Fait>) -> rusqlite::Result<()> {
        self.m.base.execute_batch("BEGIN")?;
        let mut file = faits.into_iter().peekable();
        let mut t = debut;
        while t < fin {
            t = (t + PAS).min(fin);
            while let Some(f) = file.next_if(|f| f.1.ts <= t) {
                self.fait(f)?;
            }
            for m in 0..PARC.len() {
                if self.allumees[m] > 0 {
                    self.lot(m, t, vec![], false)?;
                }
            }
            self.m.tic(t)?;
        }
        self.m.base.execute_batch("COMMIT")
    }

    /// Alertes ouvertes : (n°, niveau, règle, titre, date).
    pub fn ouvertes(&self) -> rusqlite::Result<Vec<(i64, i64, String, String, i64)>> {
        let mut r = self.m.base.prepare("SELECT id,niveau,regle,titre,cree FROM alertes WHERE niveau>0 AND statut IN ('nouvelle','en_cours') ORDER BY id")?;
        let v = r.query_map([], |l| Ok((l.get(0)?, l.get(1)?, l.get(2)?, l.get(3)?, l.get(4)?)))?.collect();
        v
    }

    fn classer(&mut self, id: i64, t: i64, texte: &str) -> rusqlite::Result<()> {
        let c = &self.m.base;
        c.execute("UPDATE alertes SET statut='resolue', prise=?2, close=?3, maj=?3, assigne=?4, cloture_par=?4 WHERE id=?1", params![id, t - 26 * MINUTE, t, PRESTATAIRE])?;
        c.execute("INSERT INTO suivi(alerte,ts,auteur,genre,texte) VALUES(?1,?2,?3,'statut',?4)", params![id, t - 26 * MINUTE, PRESTATAIRE, format!("{PRESTATAIRE} a pris l'alerte en charge.")])?;
        c.execute("INSERT INTO suivi(alerte,ts,auteur,genre,texte) VALUES(?1,?2,?3,'statut',?4)", params![id, t, PRESTATAIRE, format!("{PRESTATAIRE} a marqué l'alerte comme résolue : {texte}")])?;
        self.m.recharger(t)
    }

    fn repondre_oui(&mut self, id: i64, t: i64) -> rusqlite::Result<()> {
        if crate::web::alertes::enregistrer_reponse(&mut self.m.base, &self.m.paquet, id, true, None, "Pierre Martin", t).is_ok() {
            self.m.confirmer_habitudes(id)?;
        }
        self.m.recharger(t)
    }
}

/// Prépare cinq semaines d'histoire puis renvoie de quoi continuer en direct.
fn raconter(base: Connection, maintenant: i64) -> Result<(Vec<i64>, Vec<Fait>), String> {
    let e = |e: rusqlite::Error| format!("démonstration : {e}");
    let jours = 35;
    let premier = horloge::jour(maintenant - jours * JOUR);
    let mut th = Theatre::nouveau(base, &premier, 2026)?;
    let auj = horloge::jour(maintenant);
    let mut j = premier;
    let mut suite = vec![];
    for n in (0..=jours).rev() {
        let debut = horloge::debut_jour(&j).ok_or("calendrier")?;
        let suivant = horloge::jour_suivant(&j).ok_or("calendrier")?;
        let fin = horloge::debut_jour(&suivant).ok_or("calendrier")?;
        let mut faits = th.quotidien(&j);
        let h = |h: i64, m: i64| debut + (h * 60 + m) * MINUTE;
        let (cle, quand) = match n {
            23 => ("telechargement", h(14, 37)),
            16 => ("compte-cache", h(11, 5)),
            9 => ("cle-ssh", h(16, 48)),
            5 => ("mot-de-passe", h(22, 14)),
            0 => ("nuit", h(3, 2)),
            _ => ("", 0),
        };
        if let Some(a) = attaques::trouver(cle) {
            faits.extend(th.attaque(a, quand));
        }
        faits.sort_by_key(|f| f.1.ts);
        if j == auj {
            let coupe = faits.partition_point(|f| f.1.ts <= maintenant);
            suite = faits.split_off(coupe);
            th.jouer(debut, maintenant, faits).map_err(e)?;
            break;
        }
        th.jouer(debut, fin, faits).map_err(e)?;
        // La vie de l'entreprise : on répond, le prestataire traite.
        for (id, niveau, _, _, cree) in th.ouvertes().map_err(e)? {
            // Les gestes ordinaires sont confirmés, les attaques traitées.
            if cle.is_empty() || cle == "compte-cache" {
                th.repondre_oui(id, cree + 47 * MINUTE).map_err(e)?;
            } else if niveau == 2 {
                th.classer(id, cree + 72 * MINUTE, "machine isolée, mots de passe changés, aucune autre trace trouvée.").map_err(e)?;
            } else {
                th.classer(id, cree + 5 * 60 * MINUTE, "vérifié avec la personne concernée, accès retiré.").map_err(e)?;
            }
        }
        j = suivant;
    }
    th.m.vider_ajouts().and_then(|_| th.m.vider_stats()).map_err(e)?;
    // Les e-mails de cette histoire ne doivent partir nulle part.
    th.m.base.execute("DELETE FROM courriels", []).map_err(e)?;
    let agents = th.agents.clone();
    Ok((agents, suite))
}

/// Configuration de la démonstration : ses propres ports et son propre dossier.
pub fn configurer(dossier: Option<&String>, port: u16) -> Result<Config, String> {
    let d = dossier.map(PathBuf::from).unwrap_or_else(|| std::env::temp_dir().join("nexlog-demo"));
    let marque = d.join("demonstration");
    if d.exists() && !marque.exists() && std::fs::read_dir(&d).map(|mut l| l.next().is_some()).unwrap_or(true) {
        return Err(format!("{} n'est pas vide : choisissez un autre dossier", d.display()));
    }
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).and_then(|_| std::fs::write(&marque, "Dossier créé par « nexlog-serveur demo », effacé à chaque lancement.\n")).map_err(|e| format!("{} : {e}", d.display()))?;
    let mut c = Config { donnees: d, ..Config::default() };
    c.web.ecoute = format!("0.0.0.0:{port}");
    c.web.redirection = String::new();
    c.agents.ecoute = format!("127.0.0.1:{}", port + 1);
    Ok(c)
}

pub struct Suite {
    agents: Vec<i64>,
    faits: Vec<Fait>,
}

pub fn preparer(config: &Config, c: Connection, mot_de_passe: &str) -> Result<Suite, String> {
    println!("Préparation de cinq semaines d'activité pour « Atelier Martin »…");
    let debut = std::time::Instant::now();
    let (agents, faits) = raconter(c, maintenant_ms())?;
    let c = crate::base::ouvrir(&config.base(), crate::base::Usage::Lecture).map_err(|e| e.to_string())?;
    let h = crate::web::session::hacher(mot_de_passe).map_err(|e| e.1)?;
    c.execute("INSERT INTO utilisateurs(identifiant,nom,role,mdp,cree) VALUES('demo','Baptiste','admin',?1,?2)", params![h, maintenant_ms()]).map_err(|e| e.to_string())?;
    println!("Prêt en {:.1} s.", debut.elapsed().as_secs_f32());
    Ok(Suite { agents, faits })
}

/// Pendant la démonstration : la journée continue, et une attaque se lance au clavier.
pub fn animer(e: Arc<Etat>, mut s: Suite) {
    println!("\nPour jouer une attaque en direct, tapez son numéro puis Entrée :");
    for (i, a) in ATTAQUES.iter().enumerate() {
        println!("  {:2}  {}", i + 1, a.titre);
    }
    let (tx, rx) = std::sync::mpsc::channel::<usize>();
    let _ = std::thread::Builder::new().name("clavier".into()).spawn(move || {
        for l in std::io::stdin().lines().map_while(Result::ok) {
            match l.trim().parse::<usize>() {
                Ok(n) if (1..=ATTAQUES.len()).contains(&n) => {
                    println!("{}\n  {}", ATTAQUES[n - 1].titre, ATTAQUES[n - 1].recit);
                    if tx.send(n - 1).is_err() {
                        return;
                    }
                }
                _ if l.trim().is_empty() => {}
                _ => println!("Un numéro entre 1 et {} est attendu.", ATTAQUES.len()),
            }
        }
    });
    let demarre = maintenant_ms();
    let mut position = demarre as u64 * 1000;
    let mut alea = Alea::nouveau(demarre as u64);
    let mut tour = 0u64;
    loop {
        let t = maintenant_ms();
        let mut lots: Vec<Vec<EvenementBrut>> = vec![vec![]; PARC.len()];
        if let Ok(n) = rx.recv_timeout(Duration::from_secs(if tour == 0 { 0 } else { 12 })) {
            let t = maintenant_ms();
            let f = (ATTAQUES[n].jouer)(&mut alea, 0);
            let fin = f.iter().map(|x| x.1.ts).max().unwrap_or(0);
            for (m, mut ev) in f {
                ev.ts += t - fin;
                lots[m].push(ev);
            }
        }
        let coupe = s.faits.partition_point(|f| f.1.ts <= t);
        for (m, ev) in s.faits.drain(..coupe) {
            lots[m].push(ev);
        }
        for (m, ev) in lots.into_iter().enumerate() {
            let ev: Vec<_> = ev
                .into_iter()
                .map(|e| {
                    position += 1;
                    e.position("demo-direct", position)
                })
                .collect();
            let t = maintenant_ms();
            let lot = Lot { v: PROTOCOLE, envoye: t, etat: (tour % 4 == 0).then(|| etat(&PARC[m], demarre - 3 * 3_600_000, t)), ev };
            let corps = compresser(&serde_json::to_vec(&lot).unwrap_or_default());
            let (rep, _r) = tokio::sync::oneshot::channel();
            if e.moteur.send(Message::Lot { agent: s.agents[m], ip: PARC[m].ip.into(), corps, rep }).is_err() {
                return;
            }
        }
        tour += 1;
    }
}

#[cfg(test)]
mod mesures {
    use super::*;
    use std::collections::BTreeMap;

    fn theatre(graine: u64) -> Theatre {
        Theatre::nouveau(Connection::open_in_memory().unwrap(), "2026-09-07", graine).unwrap()
    }
    /// `n` jours ordinaires. Chaque soir, on répond « Oui, c'est nous » aux questions,
    /// sauf si `repondre` est faux. Renvoie les alertes apparues.
    fn vivre(th: &mut Theatre, jour: &mut String, n: usize, repondre: bool) -> Vec<(i64, i64, String, String, i64)> {
        let mut vues = vec![];
        for _ in 0..n {
            let f = th.quotidien(jour);
            let suivant = horloge::jour_suivant(jour).unwrap();
            let fin = horloge::debut_jour(&suivant).unwrap();
            th.jouer(horloge::debut_jour(jour).unwrap(), fin, f).unwrap();
            if repondre {
                for a in th.ouvertes().unwrap() {
                    th.repondre_oui(a.0, fin).unwrap();
                    vues.push(a);
                }
            }
            *jour = suivant;
        }
        vues
    }

    /// Quatre-vingt-dix jours sans la moindre attaque. Chaque alerte est donc une
    /// fausse alerte, sauf les gestes d'administration qu'il est normal de confirmer.
    #[test]
    fn fausses_alertes_en_temps_normal() {
        let (mut total, mut jours_total) = (0, 0);
        let mut par_regle: BTreeMap<String, usize> = BTreeMap::new();
        let (mut recus, mut signaux) = (0i64, 0i64);
        for graine in 1..=3 {
            let mut th = theatre(graine);
            let mut j = "2026-09-07".to_string();
            let v = vivre(&mut th, &mut j, 90, true);
            jours_total += 90;
            for (_, niveau, regle, titre, cree) in &v {
                println!("graine {graine} : {} {} {} {titre}", horloge::date_heure(*cree), ["", "orange", "ROUGE"][*niveau as usize], regle);
                *par_regle.entry(regle.clone()).or_default() += 1;
            }
            total += v.len();
            let (r, s): (i64, i64) = th.m.base.query_row("SELECT SUM(recus),SUM(signaux) FROM stats", [], |l| Ok((l.get(0)?, l.get(1)?))).unwrap();
            recus += r;
            signaux += s;
            assert!(v.iter().all(|x| x.1 < 2), "aucune fausse urgence");
        }
        println!("{jours_total} jours, {recus} événements transmis, {signaux} signaux, {total} questions posées : {par_regle:?}");
        println!("soit une question tous les {:.0} jours pour 7 machines", jours_total as f64 / total.max(1) as f64);
        assert!(total * 15 <= jours_total, "au plus une question inutile tous les quinze jours : {total}");
    }

    /// Joue une attaque après seize jours de vie ordinaire. Renvoie le niveau atteint,
    /// les règles déclenchées et le titre de l'alerte.
    fn attaquer(a: &attaques::Attaque, graine: u64, repondre: bool) -> (i64, Vec<String>, Vec<String>, usize) {
        let mut th = theatre(graine);
        let mut j = "2026-09-07".to_string();
        vivre(&mut th, &mut j, 16, repondre);
        let debut = horloge::debut_jour(&j).unwrap();
        let heure = match a.cle {
            "nuit" => 3 * 60 + 2,
            "compte-cache" => 2 * 60 + 40,
            "cle-ssh" => 23 * 60,
            _ => 14 * 60 + 20,
        };
        let t = debut + heure * MINUTE;
        let mut f = th.quotidien(&j);
        f.extend(th.attaque(a, t));
        f.sort_by_key(|x| x.1.ts);
        th.jouer(debut, t - 5 * MINUTE, f.iter().filter(|x| x.1.ts <= t - 5 * MINUTE).cloned().collect()).unwrap();
        th.m.base.execute("DELETE FROM courriels", []).unwrap();
        th.jouer(t - 5 * MINUTE, t + 2 * 3_600_000, f.into_iter().filter(|x| x.1.ts > t - 5 * MINUTE && x.1.ts <= t + 2 * 3_600_000).collect()).unwrap();
        let lire = |sql: &str| -> Vec<(i64, String)> {
            let mut r = th.m.base.prepare(sql).unwrap();
            let v = r.query_map([t - 5 * MINUTE], |l| Ok((l.get(0)?, l.get(1)?))).unwrap().collect::<Result<_, _>>().unwrap();
            v
        };
        let alertes = lire("SELECT niveau,titre FROM alertes WHERE niveau>0 AND id IN (SELECT alerte FROM signaux WHERE cree>=?1) ORDER BY niveau DESC");
        let regles = lire("SELECT 0,regle FROM signaux WHERE cree>=?1 AND alerte IS NOT NULL UNION SELECT 0,regle FROM alertes WHERE maj>=?1").into_iter().map(|x| x.1).collect();
        // Reconnaître ne suffit pas : quelqu'un doit avoir été prévenu.
        let prevenus = lire("SELECT id,genre FROM courriels WHERE cree>=?1").len();
        (alertes.iter().map(|x| x.0).max().unwrap_or(0), regles, alertes.into_iter().map(|x| x.1).collect(), prevenus)
    }

    /// Chaque attaque, au milieu de la vie ordinaire, avec trois hasards différents,
    /// que l'on ait répondu aux questions précédentes ou qu'on les ait ignorées.
    #[test]
    fn attaques_reconnues() {
        let mut ratees = vec![];
        for a in &ATTAQUES {
            for (graine, repondre) in [(7, true), (8, false), (9, true)] {
                let (niveau, regles, titres, prevenus) = attaquer(a, graine, repondre);
                let bon = niveau >= a.niveau && regles.iter().any(|r| a.regles.contains(&r.as_str())) && prevenus > 0;
                if graine == 7 || !bon {
                    println!("{:18} {:6} {} e-mail(s), {} alerte(s) « {} » : {}", a.cle, ["rien", "orange", "ROUGE"][niveau as usize], prevenus, titres.len(), titres.join(" » « "), regles.join(" "));
                }
                if !bon {
                    ratees.push((a.cle, graine));
                }
            }
        }
        println!("{} essais, {} manqué(s)", ATTAQUES.len() * 3, ratees.len());
        assert!(ratees.is_empty(), "attaques manquées ou sous-estimées : {ratees:?}");
    }
}
