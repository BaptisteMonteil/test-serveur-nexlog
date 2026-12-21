//! Machines surveillées et ajout de nouvelles machines.

use super::session::Utilisateur;
use super::Rep;
use crate::base::journaliser;
use crate::etat::{Echec, Etat, MACHINE_CONSOLE};
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap};
use axum::Json;
use nexlog_commun::{hexa, maintenant_ms, sha256};
use rusqlite::params;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

const MINUTE: i64 = 60_000;
const JOUR: i64 = 86_400_000;

/// État lisible d'une machine : (clé, phrase).
pub fn etat_machine(role: &str, vu: i64, arret: &str, muet: bool, maintenant: i64) -> (&'static str, String) {
    let age = maintenant - vu;
    if arret == "service" {
        ("arretee", format!("Surveillance arrêtée depuis {}", crate::horloge::duree(age)))
    } else if arret == "machine" {
        ("eteinte", format!("Éteinte depuis {}", crate::horloge::duree(age)))
    } else if age < 4 * MINUTE {
        ("active", "Surveillée en ce moment".into())
    } else if role == "serveur" || muet {
        ("muette", format!("Ne répond plus depuis {}", crate::horloge::duree(age)))
    } else {
        ("absente", format!("Pas vue depuis {} (éteinte, en veille ou hors du réseau)", crate::horloge::duree(age)))
    }
}

pub async fn liste(State(e): State<Arc<Etat>>, _u: Utilisateur) -> Rep {
    e.base(|c| {
        let t = maintenant_ms();
        let mut r = c.prepare(
            "SELECT a.id,a.nom,a.surnom,a.os,a.systeme,a.arch,a.role,a.importante,a.version,a.ip,a.cree,a.vu,a.derive_ms,a.arret,a.muet,a.memoire_ko,a.cpu_ms,
             a.demarre,a.sources,a.admins,a.cert_expire,
             (SELECT COALESCE(SUM(recus),0) FROM stats s WHERE s.agent=a.id AND s.heure>=?2),
             (SELECT COUNT(*) FROM alertes x, json_each(x.machines) j WHERE j.value=a.id AND x.statut IN ('nouvelle','en_cours'))
             FROM agents a WHERE a.retire=0 AND a.machine<>?1 ORDER BY a.role DESC, LOWER(CASE WHEN a.surnom<>'' THEN a.surnom ELSE a.nom END)",
        )?;
        let l: Vec<Value> = r
            .query_map(params![MACHINE_CONSOLE, t / 3_600_000 - 24], |l| {
                let (role, vu, arret, muet, demarre): (String, i64, String, bool, i64) = (l.get(6)?, l.get(11)?, l.get(13)?, l.get(14)?, l.get(17)?);
                let (etat, phrase) = etat_machine(&role, vu, &arret, muet, t);
                let duree = (vu - demarre).max(1);
                let cpu: i64 = l.get(16)?;
                Ok(json!({
                    "id": l.get::<_, i64>(0)?, "nom": l.get::<_, String>(1)?, "surnom": l.get::<_, String>(2)?, "os": l.get::<_, String>(3)?,
                    "systeme": l.get::<_, String>(4)?, "arch": l.get::<_, String>(5)?, "role": role, "importante": l.get::<_, bool>(7)?,
                    "version": l.get::<_, String>(8)?, "ip": l.get::<_, String>(9)?, "cree": l.get::<_, i64>(10)?, "vu": vu,
                    "derive_ms": l.get::<_, i64>(12)?, "etat": etat, "phrase": phrase, "memoire_ko": l.get::<_, i64>(15)?,
                    "cpu_pourcent": if demarre > 0 { (cpu as f64 * 10000.0 / duree as f64).round() / 100.0 } else { 0.0 },
                    "sources": serde_json::from_str::<Value>(&l.get::<_, String>(18)?).unwrap_or_default(),
                    "admins": serde_json::from_str::<Value>(&l.get::<_, String>(19)?).unwrap_or_default(),
                    "cert_expire": l.get::<_, i64>(20)?, "evenements_24h": l.get::<_, i64>(21)?, "alertes": l.get::<_, i64>(22)?,
                }))
            })?
            .collect::<Result<_, _>>()?;
        Ok(Json(json!({ "machines": l })))
    })
    .await
}

#[derive(Deserialize)]
pub struct Modification {
    surnom: Option<String>,
    role: Option<String>,
    importante: Option<bool>,
}

pub async fn modifier(State(e): State<Arc<Etat>>, u: Utilisateur, Path(id): Path<i64>, Json(d): Json<Modification>) -> Rep {
    u.technicien()?;
    e.base(move |c| {
        let nom: String = c.query_row("SELECT nom FROM agents WHERE id=?1 AND machine<>?2", params![id, MACHINE_CONSOLE], |l| l.get(0))?;
        if let Some(s) = d.surnom {
            let s: String = s.trim().chars().filter(|c| !c.is_control()).take(60).collect();
            c.execute("UPDATE agents SET surnom=?2 WHERE id=?1", params![id, s])?;
        }
        if let Some(r) = d.role {
            if !matches!(r.as_str(), "serveur" | "poste") {
                return Err(Echec::refus("Rôle inconnu."));
            }
            c.execute("UPDATE agents SET role=?2 WHERE id=?1", params![id, r])?;
        }
        if let Some(i) = d.importante {
            c.execute("UPDATE agents SET importante=?2 WHERE id=?1", params![id, i])?;
        }
        journaliser(c, &u.identifiant, &u.ip, "Machine modifiée", &nom);
        Ok(())
    })
    .await?;
    e.recharger().await;
    Ok(Json(json!({ "ok": true })))
}

pub async fn retirer(State(e): State<Arc<Etat>>, u: Utilisateur, Path(id): Path<i64>) -> Rep {
    u.technicien()?;
    let e2 = e.clone();
    e.base(move |c| {
        let nom: String = c.query_row("SELECT nom FROM agents WHERE id=?1 AND machine<>?2 AND retire=0", params![id, MACHINE_CONSOLE], |l| l.get(0))?;
        // Le certificat cesse d'être accepté dès maintenant ; l'historique reste.
        c.execute("UPDATE agents SET retire=1 WHERE id=?1", [id])?;
        journaliser(c, &u.identifiant, &u.ip, "Machine retirée", &nom);
        e2.relire_agents(c)?;
        Ok(())
    })
    .await?;
    e.recharger().await;
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
pub struct DemandeJeton {
    #[serde(default)]
    heures: i64,
    #[serde(default)]
    machines: i64,
}

pub fn nouveau_jeton() -> Result<String, Echec> {
    // Sans 0/o, 1/l/i : le jeton peut être recopié à la main. 24 signes ≈ 118 bits.
    const A: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";
    let mut o = [0u8; 24];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut o).map_err(|_| Echec::interne())?;
    let t: String = o.iter().map(|x| A[*x as usize % A.len()] as char).collect();
    Ok(format!("{}-{}-{}-{}", &t[..6], &t[6..12], &t[12..18], &t[18..]))
}

pub fn enregistrer_jeton(c: &rusqlite::Connection, jeton: &str, heures: i64, machines: i64, auteur: &str) -> rusqlite::Result<i64> {
    let t = maintenant_ms();
    let expire = t + heures.clamp(1, 720) * 3_600_000;
    c.execute("DELETE FROM jetons WHERE expire<?1", [t - 7 * JOUR])?;
    c.execute(
        "INSERT INTO jetons(empreinte,cree,expire,restants,auteur) VALUES(?1,?2,?3,?4,?5)",
        params![hexa(&sha256(jeton.as_bytes())), t, expire, machines.clamp(1, 500), auteur],
    )?;
    Ok(expire)
}

/// Prépare un jeton et les commandes prêtes à copier.
pub async fn jeton(State(e): State<Arc<Etat>>, u: Utilisateur, h: HeaderMap, Json(d): Json<DemandeJeton>) -> Rep {
    u.technicien()?;
    let heures = if d.heures == 0 { 24 } else { d.heures };
    let machines = if d.machines == 0 { 1 } else { d.machines };
    let j = nouveau_jeton()?;
    // L'adresse par laquelle l'administrateur joint la console est la plus sûre
    // de fonctionner aussi pour les machines.
    let hote = h
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .filter(|v| v.chars().all(|c| c.is_ascii_alphanumeric() || "-._[]:".contains(c)))
        .unwrap_or("")
        .to_string();
    let (linux, windows) = super::installation::commandes(&e, &hote, &j)?;
    let j2 = j.clone();
    let expire = e
        .base(move |c| {
            let x = enregistrer_jeton(c, &j2, heures, machines, &u.identifiant)?;
            journaliser(c, &u.identifiant, &u.ip, "Jeton d'installation créé", &format!("{machines} machine(s), {heures} h"));
            Ok(x)
        })
        .await?;
    Ok(Json(json!({ "jeton": j, "expire": expire, "machines": machines, "linux": linux, "windows": windows, "paquets": super::installation::disponibles(&e) })))
}
