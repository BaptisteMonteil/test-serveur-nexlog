//! Ce que Nexlog sait du quotidien de l'entreprise : qui se connecte où, à
//! quelles heures, avec quelles clés USB… Un comportement connu n'alerte plus.
//!
//! Un nouveau comportement n'est retenu que s'il a été vu trois jours différents
//! sans alerte ouverte, ou si quelqu'un l'a confirmé. Un pirate ne peut donc pas
//! devenir « habituel » simplement en revenant.

use super::evenement::{est_compte_systeme, plage, Action, Evenement, Mode};
use super::regles::Habitude;
use crate::horloge;
use nexlog_commun::Hache;
use rusqlite::{params, Connection};
use std::collections::HashMap;

const JOURS_POUR_CONFIRMER: u16 = 3;

#[derive(Clone, Copy)]
struct Connue {
    jours: u16,
    dernier_jour: i32,
    confirmee: bool,
}

#[derive(Default)]
pub struct Habitudes {
    connues: HashMap<u64, Connue>,
}

/// Efface ce qui change d'une version à l'autre : « Update-1.3.36 » → « Update-#.#.# ».
fn sans_chiffres(s: &str) -> String {
    let mut r = String::with_capacity(s.len());
    let mut dans = false;
    for c in s.chars() {
        if c.is_ascii_digit() {
            if !dans {
                r.push('#');
            }
            dans = true;
        } else {
            dans = false;
            r.push(c);
        }
    }
    r
}

/// Tranches de deux heures, semaine et week-end séparés.
fn creneau(ts: i64) -> (usize, bool) {
    let (j, m) = horloge::dans_la_semaine(ts);
    (m as usize / 120, j >= 5)
}

pub fn cle(h: Habitude, e: &Evenement) -> Option<(u64, String)> {
    let base = Hache::default().ajouter(h.cle());
    let humain = !e.compte.is_empty() && !est_compte_systeme(&e.compte);
    Some(match h {
        Habitude::Connexion if humain => {
            let lieu = if e.ip.is_empty() { "sur place".to_string() } else { plage(&e.ip) };
            (
                base.nombre(e.agent).ajouter(&e.compte).ajouter(&lieu).fin(),
                if e.ip.is_empty() {
                    format!("{} utilise {} sur place", e.compte, e.machine)
                } else {
                    format!("{} se connecte à {} depuis {}", e.compte, e.machine, lieu)
                },
            )
        }
        Habitude::Horaire if humain => {
            let (c, fin_semaine) = creneau(e.ts);
            (
                base.ajouter(&e.compte).nombre(c as i64).nombre(fin_semaine as i64).fin(),
                format!("{} travaille entre {} h et {} h {}", e.compte, c * 2, c * 2 + 2, if fin_semaine { "le week-end" } else { "en semaine" }),
            )
        }
        Habitude::Elevation if humain => (
            base.nombre(e.agent).ajouter(&e.compte).fin(),
            format!("{} utilise les droits d'administrateur sur {}", e.compte, e.machine),
        ),
        Habitude::Service if !e.service.is_empty() => {
            let (s, f) = (sans_chiffres(&e.service), sans_chiffres(&e.fichier));
            (base.ajouter(&s).ajouter(&f).fin(), format!("Service « {} »", e.service))
        }
        Habitude::Tache if !e.service.is_empty() => {
            (base.ajouter(&sans_chiffres(&e.service)).fin(), format!("Tâche planifiée « {} »", e.service))
        }
        Habitude::Appareil if !e.appareil.is_empty() => {
            let serie = e.donnees.get("SerialNumber").or_else(|| e.donnees.get("serie")).unwrap_or("");
            (base.ajouter(&e.appareil).ajouter(serie).fin(), format!("Clé ou disque USB « {} »", e.appareil))
        }
        Habitude::Demarrage if !e.service.is_empty() => (
            base.ajouter(&sans_chiffres(&e.service)).ajouter(&sans_chiffres(&e.commande)).fin(),
            format!("« {} » se lance au démarrage", e.service),
        ),
        Habitude::Administration if humain => (base.ajouter(&e.compte).fin(), format!("{} administre les machines", e.compte)),
        _ => return None,
    })
}

/// Ce qu'un événement apprend à Nexlog.
pub fn a_apprendre(e: &Evenement) -> &'static [Habitude] {
    match e.action {
        Action::ConnexionOk => match e.mode {
            Mode::Clavier | Mode::Distance | Mode::Deverrouillage => &[Habitude::Connexion, Habitude::Horaire],
            _ => &[Habitude::Connexion],
        },
        Action::ElevationOk => &[Habitude::Elevation],
        Action::ServiceCree => &[Habitude::Service],
        Action::TacheCreee => &[Habitude::Tache],
        Action::UsbBranche => &[Habitude::Appareil],
        Action::DemarrageAuto => &[Habitude::Demarrage],
        Action::CompteCree | Action::GroupeAjout | Action::MdpReinitialise | Action::CompteDesactive | Action::CompteSupprime => {
            &[Habitude::Administration]
        }
        _ => &[],
    }
}

impl Habitudes {
    pub fn charger(c: &Connection) -> rusqlite::Result<Habitudes> {
        let mut connues = HashMap::new();
        let mut r = c.prepare("SELECT cle, jours, dernier, confirmee FROM habitudes")?;
        let mut l = r.query([])?;
        while let Some(x) = l.next()? {
            connues.insert(
                x.get::<_, i64>(0)? as u64,
                Connue { jours: x.get::<_, i64>(1)? as u16, dernier_jour: horloge::numero_jour(x.get(2)?), confirmee: x.get(3)? },
            );
        }
        Ok(Habitudes { connues })
    }

    pub fn taille(&self) -> usize {
        self.connues.len()
    }

    pub fn connue(&self, h: Habitude, e: &Evenement) -> bool {
        cle(h, e).map(|(k, _)| self.connues.get(&k).map(|c| c.confirmee).unwrap_or(false)).unwrap_or(false)
    }

    /// `d_office` : période d'apprentissage ou confirmation humaine.
    /// `suspect` : une alerte ouverte concerne ce compte ou cette adresse.
    pub fn apprendre(&mut self, c: &Connection, e: &Evenement, d_office: bool, suspect: bool) -> rusqlite::Result<()> {
        for h in a_apprendre(e) {
            self.apprendre_une(c, *h, e, d_office, suspect)?;
        }
        Ok(())
    }

    fn apprendre_une(&mut self, c: &Connection, h: Habitude, e: &Evenement, d_office: bool, suspect: bool) -> rusqlite::Result<()> {
        let Some((k, libelle)) = cle(h, e) else { return Ok(()) };
        let jour = horloge::numero_jour(e.ts);
        match self.connues.get_mut(&k) {
            None => {
                let confirmee = d_office && !suspect;
                self.connues.insert(k, Connue { jours: 1, dernier_jour: jour, confirmee });
                c.prepare_cached("INSERT OR IGNORE INTO habitudes(cle,genre,agent,libelle,premier,dernier,jours,confirmee) VALUES(?1,?2,?3,?4,?5,?5,1,?6)")?
                    .execute(params![k as i64, h.cle(), e.agent, libelle, e.ts, confirmee])?;
            }
            Some(x) => {
                let nouveau_jour = jour > x.dernier_jour;
                if nouveau_jour {
                    x.jours = x.jours.saturating_add(1);
                    x.dernier_jour = jour;
                }
                let confirmer = !x.confirmee && !suspect && (d_office || x.jours >= JOURS_POUR_CONFIRMER);
                x.confirmee |= confirmer;
                // Une écriture par jour et par habitude, pas une par événement.
                if nouveau_jour || confirmer {
                    c.prepare_cached("UPDATE habitudes SET dernier=?2, jours=?3, confirmee=?4 WHERE cle=?1")?
                        .execute(params![k as i64, e.ts, x.jours, x.confirmee])?;
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn versions_ignorees() {
        assert_eq!(sans_chiffres("Update-1.3.36"), sans_chiffres("Update-12.4.7"));
        assert_ne!(sans_chiffres("ServiceA"), sans_chiffres("ServiceB"));
    }
}
