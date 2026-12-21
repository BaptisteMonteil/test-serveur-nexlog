//! Accueil et rapport mensuel.

use super::machines::etat_machine;
use super::session::Utilisateur;
use super::Rep;
use crate::base::lire_reglage;
use crate::etat::{Echec, Etat, MACHINE_CONSOLE};
use crate::horloge;
use axum::extract::{Query, State};
use axum::Json;
use nexlog_commun::maintenant_ms;
use rusqlite::{params, Connection};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

const HEURE: i64 = 3_600_000;
const JOUR: i64 = 86_400_000;

fn entonnoir(c: &Connection, de: i64, a: i64) -> rusqlite::Result<Value> {
    c.prepare_cached("SELECT COALESCE(SUM(recus),0),COALESCE(SUM(utiles),0),COALESCE(SUM(signaux),0),COALESCE(SUM(ecartes),0),COALESCE(SUM(alertes),0) FROM stats WHERE heure>=?1 AND heure<?2")?
        .query_row([de.div_euclid(HEURE), a.div_euclid(HEURE)], |l| {
            Ok(json!({ "recus": l.get::<_, i64>(0)?, "utiles": l.get::<_, i64>(1)?, "signaux": l.get::<_, i64>(2)?, "ecartes": l.get::<_, i64>(3)?, "alertes": l.get::<_, i64>(4)? }))
        })
}

/// Espace libre et total du disque des données, en octets.
pub fn disque(chemin: &std::path::Path) -> Option<(u64, u64)> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(chemin.as_os_str().as_bytes()).ok()?;
    // SAFETY : `s` est initialisée par statvfs, dont on vérifie le retour.
    unsafe {
        let mut s: libc::statvfs = std::mem::zeroed();
        (libc::statvfs(c.as_ptr(), &mut s) == 0).then(|| (s.f_bavail as u64 * s.f_frsize as u64, s.f_blocks as u64 * s.f_frsize as u64))
    }
}

pub fn memoire_ko() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|t| t.lines().find(|l| l.starts_with("VmRSS:")).and_then(|l| l.split_whitespace().nth(1)?.parse().ok()))
        .unwrap_or(0)
}

pub async fn synthese(State(e): State<Arc<Etat>>, _u: Utilisateur) -> Rep {
    let e2 = e.clone();
    e.base(move |c| {
        let t = maintenant_ms();
        let noms = super::alertes::noms_machines(c)?;
        let n = |sql: &str| -> rusqlite::Result<i64> { c.query_row(sql, [], |l| l.get(0)) };
        let rouges = n("SELECT COUNT(*) FROM alertes WHERE statut IN ('nouvelle','en_cours') AND niveau=2")?;
        let oranges = n("SELECT COUNT(*) FROM alertes WHERE statut IN ('nouvelle','en_cours') AND niveau=1")?;
        let mut r = c.prepare(
            "SELECT id,niveau,statut,titre,dernier,machines,reponse,assigne FROM alertes WHERE statut IN ('nouvelle','en_cours') ORDER BY niveau DESC, dernier DESC LIMIT 4",
        )?;
        let premieres: Vec<Value> = r
            .query_map([], |l| {
                let ids: Vec<i64> = serde_json::from_str(&l.get::<_, String>(5)?).unwrap_or_default();
                Ok(json!({
                    "id": l.get::<_, i64>(0)?, "niveau": l.get::<_, i64>(1)?, "statut": l.get::<_, String>(2)?, "titre": l.get::<_, String>(3)?, "dernier": l.get::<_, i64>(4)?,
                    "machines": ids.iter().filter_map(|i| noms.get(i)).collect::<Vec<_>>(), "reponse": l.get::<_, String>(6)?, "assigne": l.get::<_, String>(7)?,
                }))
            })?
            .collect::<Result<_, _>>()?;

        // 14 derniers jours, en jours locaux.
        let mut jours = vec![];
        let mut j = horloge::jour(t - 13 * JOUR);
        while let Some(debut) = horloge::debut_jour(&j).filter(|d| *d <= t) {
            let Some(suivant) = horloge::jour_suivant(&j) else { break };
            let fin = horloge::debut_jour(&suivant).unwrap_or(debut + JOUR);
            let mut x = entonnoir(c, debut, fin)?;
            x["jour"] = json!(j);
            jours.push(x);
            j = suivant;
        }

        let mut parc = json!({ "total": 0, "active": 0, "eteinte": 0, "absente": 0, "muette": 0, "arretee": 0 });
        let mut plus_recente = 0;
        let mut r = c.prepare("SELECT role,vu,arret,muet,cree FROM agents WHERE retire=0 AND machine<>?1")?;
        let mut l = r.query([MACHINE_CONSOLE])?;
        while let Some(x) = l.next()? {
            let (role, arret): (String, String) = (x.get(0)?, x.get(2)?);
            let (cle, _) = etat_machine(&role, x.get(1)?, &arret, x.get(3)?, t);
            parc[cle] = json!(parc[cle].as_i64().unwrap_or(0) + 1);
            parc["total"] = json!(parc["total"].as_i64().unwrap_or(0) + 1);
            plus_recente = plus_recente.max(x.get(4)?);
        }
        let apprentissage = lire_reglage(c, "apprentissage_jours").and_then(|v| v.parse::<i64>().ok()).unwrap_or(7) * JOUR;
        let fin_apprentissage = plus_recente + apprentissage;
        let base_octets = std::fs::metadata(e2.config.base()).map(|m| m.len()).unwrap_or(0);
        let (libre, total) = disque(&e2.config.donnees).unwrap_or((0, 0));
        let courriel_ok = !lire_reglage(c, "smtp_serveur").unwrap_or_default().is_empty();
        let intervention: Option<(String, i64)> = c
            .query_row("SELECT motif,expire FROM exceptions WHERE genre='intervention' AND expire>?1 ORDER BY expire DESC LIMIT 1", [t], |l| Ok((l.get(0)?, l.get(1)?)))
            .ok();
        Ok(Json(json!({
            "situation": if rouges > 0 { "urgent" } else if oranges > 0 { "question" } else { "calme" },
            "rouges": rouges, "oranges": oranges, "alertes": premieres,
            "entonnoir": { "jour": entonnoir(c, t - 24 * HEURE, t + HEURE)?, "semaine": entonnoir(c, t - 7 * JOUR, t + HEURE)? },
            "jours": jours, "machines": parc,
            "apprentissage": if plus_recente > 0 && fin_apprentissage > t { json!(fin_apprentissage) } else { Value::Null },
            "intervention": intervention.map(|(m, x)| json!({ "motif": m, "expire": x })),
            "systeme": {
                "memoire_ko": memoire_ko(), "base_octets": base_octets, "disque_libre": libre, "disque_total": total, "courriel": courriel_ok,
                "erreurs_courriel": n("SELECT COUNT(*) FROM courriels WHERE envoye IS NULL AND essais>=3")?,
            },
        })))
    })
    .await
}

#[derive(Deserialize)]
pub struct Mois {
    #[serde(default)]
    mois: String,
}

/// Données du rapport d'une page destiné au dirigeant.
pub async fn rapport(State(e): State<Arc<Etat>>, _u: Utilisateur, Query(q): Query<Mois>) -> Rep {
    e.base(move |c| {
        let t = maintenant_ms();
        let mois = if q.mois.is_empty() { horloge::jour(t)[..7].to_string() } else { q.mois };
        let nom = horloge::mois(&mois).ok_or_else(|| Echec::refus("Mois invalide."))?;
        let debut = horloge::debut_jour(&format!("{mois}-01")).ok_or_else(|| Echec::refus("Mois invalide."))?;
        let mut suivant = format!("{mois}-28");
        while suivant.starts_with(&mois) {
            suivant = horloge::jour_suivant(&suivant).ok_or_else(Echec::interne)?;
        }
        let fin = horloge::debut_jour(&suivant).unwrap_or(debut + 31 * JOUR).min(t + HEURE);
        let n = |sql: &str| -> rusqlite::Result<i64> { c.query_row(sql, params![debut, fin], |l| l.get(0)) };

        let rouges = n("SELECT COUNT(*) FROM alertes WHERE niveau=2 AND cree>=?1 AND cree<?2 AND regle<>'NX-NEX-99'")?;
        let oranges = n("SELECT COUNT(*) FROM alertes WHERE niveau=1 AND cree>=?1 AND cree<?2 AND regle<>'NX-NEX-99'")?;
        let normales = n("SELECT COUNT(*) FROM alertes WHERE niveau>0 AND (statut='faux_positif' OR reponse='oui') AND cree>=?1 AND cree<?2 AND regle<>'NX-NEX-99'")?;
        let closes = n("SELECT COUNT(*) FROM alertes WHERE niveau>0 AND statut IN ('resolue','faux_positif') AND cree>=?1 AND cree<?2 AND regle<>'NX-NEX-99'")?;
        let prise: Option<f64> = c.query_row("SELECT AVG(COALESCE(prise,close)-cree) FROM alertes WHERE niveau>0 AND COALESCE(prise,close) IS NOT NULL AND cree>=?1 AND cree<?2", params![debut, fin], |l| l.get(0))?;
        let resolution: Option<f64> = c.query_row("SELECT AVG(close-cree) FROM alertes WHERE niveau>0 AND close IS NOT NULL AND cree>=?1 AND cree<?2", params![debut, fin], |l| l.get(0))?;

        // Un score qui s'explique : chaque point perdu correspond à une action possible.
        let ouvertes_rouges: i64 = c.query_row("SELECT COUNT(*) FROM alertes WHERE niveau=2 AND statut IN ('nouvelle','en_cours')", [], |l| l.get(0))?;
        let vieilles: i64 = c.query_row("SELECT COUNT(*) FROM alertes WHERE niveau=1 AND statut IN ('nouvelle','en_cours') AND cree<?1", [t - 2 * JOUR], |l| l.get(0))?;
        let perdues: i64 = c.query_row("SELECT COUNT(*) FROM agents WHERE retire=0 AND machine<>?1 AND vu<?2", params![MACHINE_CONSOLE, t - 14 * JOUR], |l| l.get(0))?;
        let decalees: i64 = c.query_row("SELECT COUNT(*) FROM agents WHERE retire=0 AND machine<>?1 AND ABS(derive_ms)>300000", params![MACHINE_CONSOLE], |l| l.get(0))?;
        let machines: i64 = c.query_row("SELECT COUNT(*) FROM agents WHERE retire=0 AND machine<>?1", params![MACHINE_CONSOLE], |l| l.get(0))?;
        let sans_courriel = lire_reglage(c, "smtp_serveur").unwrap_or_default().is_empty();
        let p = |n: i64, un: &str, plusieurs: &str| if n > 1 { format!("{n} {plusieurs}") } else { format!("{n} {un}") };
        let mut points: Vec<(i64, String, &str)> = vec![];
        if ouvertes_rouges > 0 {
            points.push((-(20 * ouvertes_rouges).min(40), p(ouvertes_rouges, "alerte urgente n'est pas encore résolue", "alertes urgentes ne sont pas encore résolues"), "Voyez avec votre prestataire où en est leur traitement."));
        }
        if vieilles > 0 {
            points.push((-(5 * vieilles).min(20), p(vieilles, "question attend une réponse depuis plus de deux jours", "questions attendent une réponse depuis plus de deux jours"), "Répondez-y dans la page Alertes : quelques secondes suffisent."));
        }
        if perdues > 0 {
            points.push((-(3 * perdues).min(9), p(perdues, "machine n'a pas donné de nouvelles depuis 14 jours", "machines n'ont pas donné de nouvelles depuis 14 jours"), "Rallumez-les, ou retirez-les de la surveillance."));
        }
        if decalees > 0 {
            points.push((-(2 * decalees).min(4), p(decalees, "machine n'est pas à l'heure", "machines ne sont pas à l'heure"), "Activez le réglage automatique de l'heure."));
        }
        if resolution.unwrap_or(0.0) > (3 * JOUR) as f64 {
            points.push((-5, "Les alertes mettent plus de trois jours à être classées".into(), "Fixez avec votre prestataire un délai de traitement."));
        }
        if sans_courriel {
            points.push((-5, "Nexlog ne peut pas encore vous écrire".into(), "Réglez l'envoi des e-mails dans la page Réglages."));
        }
        if machines == 0 {
            points.push((-50, "Aucune machine n'est surveillée".into(), "Ajoutez une première machine dans la page Machines."));
        }
        points.sort_by_key(|x| x.0);
        let score = (100 + points.iter().map(|x| x.0).sum::<i64>()).max(0);

        let mut r = c.prepare("SELECT id,titre,niveau,statut,cree,close FROM alertes WHERE niveau>0 AND cree>=?1 AND cree<?2 AND regle<>'NX-NEX-99' ORDER BY niveau DESC, score DESC, cree DESC LIMIT 6")?;
        let faits: Vec<Value> = r
            .query_map(params![debut, fin], |l| Ok(json!({ "id": l.get::<_, i64>(0)?, "titre": l.get::<_, String>(1)?, "niveau": l.get::<_, i64>(2)?, "statut": l.get::<_, String>(3)?, "cree": l.get::<_, i64>(4)?, "close": l.get::<_, Option<i64>>(5)? })))?
            .collect::<Result<_, _>>()?;
        Ok(Json(json!({
            "mois": mois, "nom": nom, "entreprise": lire_reglage(c, "entreprise").unwrap_or_default(), "prestataire": lire_reglage(c, "prestataire_nom").unwrap_or_default(),
            "score": score, "points": points.iter().map(|x| json!({ "points": x.0, "texte": x.1, "action": x.2 })).collect::<Vec<_>>(),
            "entonnoir": entonnoir(c, debut, fin)?, "rouges": rouges, "oranges": oranges, "normales": normales, "closes": closes,
            "prise_ms": prise, "resolution_ms": resolution, "machines": machines, "faits": faits, "genere": t,
        })))
    })
    .await
}
