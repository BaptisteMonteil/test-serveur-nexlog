//! Réglages, règles, exceptions, utilisateurs et première installation.

use super::alertes::{noms_machines, paquet};
use super::session::{hacher, mdp_acceptable, reponse_connectee, Utilisateur};
use super::Rep;
use crate::base::{ecrire_reglage, journaliser, lire_reglage};
use crate::etat::{Echec, Etat};
use crate::horloge::Horaires;
use crate::reseau::Pair;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::{Extension, Json};
use nexlog_commun::maintenant_ms;
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;

const JOUR: i64 = 86_400_000;

pub fn courriel_valide(s: &str) -> bool {
    let s = s.trim();
    s.len() <= 200 && !s.chars().any(|c| c.is_whitespace() || c.is_control() || "<>,;\"".contains(c)) && matches!(s.split_once('@'), Some((a, b)) if !a.is_empty() && b.contains('.') && !b.contains('@'))
}

fn nettoyer(s: &str, max: usize) -> String {
    s.trim().chars().filter(|c| !c.is_control()).take(max).collect()
}

fn lire_horaires(v: &Value) -> Result<String, Echec> {
    let h = |c: &str| v.get(c).and_then(|x| x.as_str()).filter(|x| Horaires::lire_heure(x).is_some()).map(String::from);
    let (Some(d), Some(f)) = (h("debut"), h("fin")) else { return Err(Echec::refus("Indiquez des heures d'ouverture valides, par exemple 08:00 et 19:00.")) };
    let j: Vec<u64> = v.get("jours").and_then(|j| j.as_array()).map(|a| a.iter().filter_map(|x| x.as_u64()).filter(|x| *x < 7).collect()).unwrap_or_default();
    Ok(json!({ "debut": d, "fin": f, "jours": j }).to_string())
}

// ───────────────────────────── Première installation ─────────────────────────────

pub fn chemin_code(e: &Etat) -> std::path::PathBuf {
    e.config.donnees.join("code-installation")
}

#[derive(Deserialize)]
pub struct Initialisation {
    code: String,
    entreprise: String,
    horaires: Value,
    #[serde(default)]
    courriel_entreprise: String,
    #[serde(default)]
    prestataire_nom: String,
    #[serde(default)]
    prestataire_telephone: String,
    #[serde(default)]
    courriel_prestataire: String,
    nom: String,
    identifiant: String,
    mot_de_passe: String,
}

pub async fn initialiser(State(e): State<Arc<Etat>>, Extension(p): Extension<Pair>, Json(d): Json<Initialisation>) -> Result<Response, Echec> {
    let ip = p.ip.to_string();
    let cle = format!("initialisation {ip}");
    if e.trop_d_essais(&cle, 10, 600_000) {
        return Err(Echec(StatusCode::TOO_MANY_REQUESTS, "Trop d'essais. Patientez 10 minutes.".into()));
    }
    // Le code n'est affiché que sur le serveur : personne d'autre sur le réseau ne
    // peut s'approprier une installation toute neuve.
    let attendu = std::fs::read_to_string(chemin_code(&e)).unwrap_or_default();
    let nu = |s: &str| s.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>().to_uppercase();
    if attendu.trim().is_empty() || nu(&attendu) != nu(&d.code) {
        e.noter_essai(&cle);
        return Err(Echec::refus("Ce code n'est pas le bon. Il est affiché à la fin de l'installation du serveur (commande : sudo nexlog-serveur code)."));
    }
    let identifiant = nettoyer(&d.identifiant, 60);
    if identifiant.len() < 2 || identifiant.contains(' ') {
        return Err(Echec::refus("Choisissez un identifiant sans espace, d'au moins 2 caractères."));
    }
    mdp_acceptable(&d.mot_de_passe, &identifiant)?;
    for m in [&d.courriel_entreprise, &d.courriel_prestataire] {
        if !m.trim().is_empty() && !courriel_valide(m) {
            return Err(Echec::refus(format!("L'adresse « {} » n'est pas valable.", nettoyer(m, 80))));
        }
    }
    let horaires = lire_horaires(&d.horaires)?;
    let code = chemin_code(&e);
    let r = e
        .base(move |c| {
            let h = hacher(&d.mot_de_passe)?;
            let tr = c.transaction()?;
            let n: i64 = tr.query_row("SELECT COUNT(*) FROM utilisateurs", [], |l| l.get(0))?;
            if n > 0 {
                return Err(Echec::refus("Nexlog est déjà installé. Connectez-vous."));
            }
            for (cle, v) in [
                ("entreprise", nettoyer(&d.entreprise, 100)),
                ("horaires", horaires),
                ("courriel_entreprise", nettoyer(&d.courriel_entreprise, 200)),
                ("courriel_prestataire", nettoyer(&d.courriel_prestataire, 200)),
                ("prestataire_nom", nettoyer(&d.prestataire_nom, 100)),
                ("prestataire_telephone", nettoyer(&d.prestataire_telephone, 30)),
            ] {
                ecrire_reglage(&tr, cle, &v)?;
            }
            let nom = nettoyer(&d.nom, 80);
            tr.execute(
                "INSERT INTO utilisateurs(identifiant,nom,role,mdp,cree) VALUES(?1,?2,'admin',?3,?4)",
                params![identifiant, if nom.is_empty() { identifiant.clone() } else { nom }, h, maintenant_ms()],
            )?;
            let id = tr.last_insert_rowid();
            journaliser(&tr, &identifiant, &ip, "Nexlog installé", "");
            tr.commit()?;
            let _ = std::fs::remove_file(code);
            reponse_connectee(c, id, &ip)
        })
        .await?;
    e.recharger().await;
    Ok(r)
}

// ───────────────────────────── Réglages ─────────────────────────────

const TEXTES: &[(&str, usize)] = &[
    ("entreprise", 100),
    ("prestataire_nom", 100),
    ("prestataire_telephone", 30),
    ("smtp_serveur", 200),
    ("smtp_identifiant", 200),
    ("adresse_publique", 200),
];
const COURRIELS: &[&str] = &["courriel_entreprise", "courriel_prestataire", "smtp_expediteur"];
const NOMBRES: &[(&str, i64, i64, i64)] = &[
    // clé, valeur par défaut, minimum, maximum
    ("apprentissage_jours", 7, 0, 60),
    ("sensibilite", 0, -10, 10),
    ("escalade_heures", 4, 1, 72),
    ("silence_minutes", 10, 3, 1440),
    ("smtp_port", 587, 1, 65535),
    ("retention_jours", 30, 3, 400),
    ("archives_jours", 180, 7, 3650),
];

pub fn nombre(c: &Connection, cle: &str) -> i64 {
    let defaut = NOMBRES.iter().find(|n| n.0 == cle).map(|n| n.1).unwrap_or(0);
    lire_reglage(c, cle).and_then(|v| v.parse().ok()).unwrap_or(defaut)
}

pub async fn lire(State(e): State<Arc<Etat>>, u: Utilisateur) -> Rep {
    u.technicien()?;
    let noms: Vec<String> = crate::systeme::adresses_locales().iter().take(2).map(|a| a.to_string()).collect();
    let empreinte = e.pki.empreinte.clone();
    e.base(move |c| {
        let mut m = serde_json::Map::new();
        for (cle, _) in TEXTES {
            m.insert(cle.to_string(), json!(lire_reglage(c, cle).unwrap_or_default()));
        }
        for cle in COURRIELS {
            m.insert(cle.to_string(), json!(lire_reglage(c, cle).unwrap_or_default()));
        }
        for (cle, ..) in NOMBRES {
            m.insert(cle.to_string(), json!(nombre(c, cle)));
        }
        let h = lire_reglage(c, "horaires").and_then(|h| serde_json::from_str::<Value>(&h).ok()).unwrap_or(json!({ "debut": "07:00", "fin": "20:00", "jours": [0, 1, 2, 3, 4] }));
        m.insert("horaires".into(), h);
        m.insert("smtp_securite".into(), json!(lire_reglage(c, "smtp_securite").unwrap_or("starttls".into())));
        m.insert("resume_hebdo".into(), json!(lire_reglage(c, "resume_hebdo").unwrap_or("oui".into()) == "oui"));
        // Le mot de passe d'envoi ne ressort jamais de la base.
        m.insert("smtp_mdp_present".into(), json!(!lire_reglage(c, "smtp_mdp").unwrap_or_default().is_empty()));
        m.insert("adresses".into(), json!(noms));
        m.insert("empreinte".into(), json!(empreinte));
        Ok(Json(Value::Object(m)))
    })
    .await
}

pub async fn ecrire(State(e): State<Arc<Etat>>, u: Utilisateur, Json(d): Json<Value>) -> Rep {
    u.admin()?;
    let d = d.as_object().cloned().ok_or_else(|| Echec::refus("Réglages illisibles."))?;
    let mut v: Vec<(String, String)> = vec![];
    for (cle, x) in &d {
        let t = x.as_str().unwrap_or("").trim().to_string();
        if let Some((_, max)) = TEXTES.iter().find(|(c, _)| c == cle) {
            v.push((cle.clone(), nettoyer(&t, *max)));
        } else if COURRIELS.contains(&cle.as_str()) {
            if !t.is_empty() && !courriel_valide(&t) {
                return Err(Echec::refus(format!("L'adresse « {} » n'est pas valable.", nettoyer(&t, 80))));
            }
            v.push((cle.clone(), t));
        } else if let Some((_, _, min, max)) = NOMBRES.iter().find(|n| n.0 == cle) {
            let n = x.as_i64().or_else(|| t.parse().ok()).ok_or_else(|| Echec::refus("Un nombre est attendu."))?;
            v.push((cle.clone(), n.clamp(*min, *max).to_string()));
        } else {
            match cle.as_str() {
                "horaires" => v.push((cle.clone(), lire_horaires(x)?)),
                "smtp_securite" if matches!(t.as_str(), "tls" | "starttls" | "aucune") => v.push((cle.clone(), t)),
                "smtp_mdp" => v.push((cle.clone(), x.as_str().unwrap_or("").chars().take(300).collect())),
                "resume_hebdo" => v.push((cle.clone(), if x.as_bool().unwrap_or(true) { "oui" } else { "non" }.into())),
                _ => return Err(Echec::refus("Réglage inconnu.")),
            }
        }
    }
    e.base(move |c| {
        let tr = c.transaction()?;
        for (cle, x) in &v {
            ecrire_reglage(&tr, cle, x)?;
        }
        let noms: Vec<&str> = v.iter().map(|x| x.0.as_str()).collect();
        journaliser(&tr, &u.identifiant, &u.ip, "Réglages modifiés", &noms.join(", "));
        tr.commit()?;
        Ok(())
    })
    .await?;
    e.recharger().await;
    let _ = e.courrier.try_send(());
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
pub struct Destinataire {
    destinataire: String,
}

pub async fn courriel_test(State(e): State<Arc<Etat>>, u: Utilisateur, Json(d): Json<Destinataire>) -> Rep {
    u.admin()?;
    if !courriel_valide(&d.destinataire) {
        return Err(Echec::refus("Indiquez une adresse valable."));
    }
    // L'envoi peut durer : hors du délai imposé aux requêtes.
    let e2 = e.clone();
    let r = tokio::task::spawn_blocking(move || {
        let c = crate::base::ouvrir(&e2.config.base(), crate::base::Usage::Lecture).map_err(|_| "base inaccessible".to_string())?;
        crate::courrier::envoyer_test(&c, d.destinataire.trim())
    })
    .await
    .unwrap_or_else(|_| Err("envoi interrompu".into()));
    match r {
        Ok(()) => Ok(Json(json!({ "ok": true }))),
        Err(m) => Err(Echec::refus(format!("L'e-mail n'est pas parti : {m}"))),
    }
}

pub async fn test_installation(State(e): State<Arc<Etat>>, u: Utilisateur) -> Rep {
    u.technicien()?;
    e.signaler("test", vec![("compte", u.identifiant), ("essai", maintenant_ms().to_string())]);
    Ok(Json(json!({ "ok": true })))
}

// ───────────────────────────── Règles ─────────────────────────────

pub async fn regles(State(e): State<Arc<Etat>>, _u: Utilisateur) -> Rep {
    let p = paquet(&e);
    e.base(move |c| {
        let depuis = maintenant_ms() - 30 * JOUR;
        let mut r = c.prepare("SELECT id,active,decalage FROM regles_reglages")?;
        let reglages: HashMap<String, (bool, i64)> = r.query_map([], |l| Ok((l.get(0)?, (l.get(1)?, l.get(2)?))))?.collect::<Result<_, _>>()?;
        let mut r = c.prepare(
            "SELECT s.regle, COUNT(*), SUM(s.alerte IS NULL), SUM(a.niveau>0), SUM(a.statut='faux_positif' OR a.reponse='oui')
             FROM signaux s LEFT JOIN alertes a ON a.id=s.alerte WHERE s.cree>?1 GROUP BY s.regle",
        )?;
        let stats: HashMap<String, (i64, i64, i64, i64)> = r
            .query_map([depuis], |l| Ok((l.get(0)?, (l.get(1)?, l.get(2)?, l.get::<_, Option<i64>>(3)?.unwrap_or(0), l.get::<_, Option<i64>>(4)?.unwrap_or(0)))))?
            .collect::<Result<_, _>>()?;
        let exemple = json!({ "machine": "PC-EXEMPLE", "compte": "camille", "cible": "camille", "nombre": 12, "distincts": 6, "premier": 0, "ts": 0 });
        let l: Vec<Value> = p
            .regles
            .iter()
            .filter(|r| r.id != crate::moteur::REGLE_ESSAI)
            .map(|r| {
                let (active, decalage) = reglages.get(&r.id).copied().unwrap_or((true, 0));
                let s = stats.get(&r.id).copied().unwrap_or_default();
                json!({
                    "id": r.id, "titre": r.titre, "description": r.description, "score": r.score, "tactique": r.tactique.texte(), "mitre": r.mitre, "iso": r.iso,
                    "faux_positifs": r.faux_positifs, "active": active, "decalage": decalage, "livree": r.livree, "toujours": r.toujours, "scenario": r.id.starts_with("NX-COR"),
                    "facteurs": r.facteurs.iter().map(|(f, p)| json!({ "texte": f.texte(), "points": p })).collect::<Vec<_>>(),
                    "annulation": r.annulation.as_ref().map(|a| a.texte.clone()), "nouveau_seulement": r.nouveau_seulement,
                    "exemple": crate::traduction::remplir(&r.fiche.titre, &exemple), "pourquoi": r.fiche.pourquoi,
                    "signaux": s.0, "ecartes": s.1, "alertes": s.2, "normaux": s.3,
                })
            })
            .collect();
        Ok(Json(json!({ "regles": l, "erreurs": p.erreurs })))
    })
    .await
}

#[derive(Deserialize)]
pub struct ReglageRegle {
    active: Option<bool>,
    decalage: Option<i64>,
}

pub async fn modifier_regle(State(e): State<Arc<Etat>>, u: Utilisateur, Path(id): Path<String>, Json(d): Json<ReglageRegle>) -> Rep {
    u.technicien()?;
    let p = paquet(&e);
    let titre = p.trouver(&id).map(|r| r.titre.clone()).ok_or_else(Echec::absent)?;
    e.base(move |c| {
        let (a, x): (bool, i64) = c.query_row("SELECT active,decalage FROM regles_reglages WHERE id=?1", [&id], |l| Ok((l.get(0)?, l.get(1)?))).optional()?.unwrap_or((true, 0));
        let (a, x) = (d.active.unwrap_or(a), d.decalage.unwrap_or(x).clamp(-30, 30));
        c.execute(
            "INSERT INTO regles_reglages(id,active,decalage) VALUES(?1,?2,?3) ON CONFLICT(id) DO UPDATE SET active=excluded.active, decalage=excluded.decalage",
            params![id, a, x],
        )?;
        let quoi = if !a { "désactivée".to_string() } else { format!("active, réglage {x:+}") };
        journaliser(c, &u.identifiant, &u.ip, "Règle modifiée", &format!("{id} {titre} : {quoi}"));
        Ok(())
    })
    .await?;
    e.recharger().await;
    Ok(Json(json!({ "ok": true })))
}

// ───────────────────────────── Exceptions et habitudes ─────────────────────────────

pub async fn exceptions(State(e): State<Arc<Etat>>, _u: Utilisateur) -> Rep {
    let p = paquet(&e);
    e.base(move |c| {
        let machines = noms_machines(c)?;
        let mut r = c.prepare(
            "SELECT id,regle,agent,compte,ip,contient,motif,auteur,cree,expire,genre,utilisations,derniere FROM exceptions WHERE expire IS NULL OR expire>?1 ORDER BY id DESC",
        )?;
        let l: Vec<Value> = r
            .query_map([maintenant_ms()], |l| {
                let regle: Option<String> = l.get(1)?;
                let agent: Option<i64> = l.get(2)?;
                Ok(json!({
                    "id": l.get::<_, i64>(0)?, "regle_titre": regle.as_ref().and_then(|r| p.trouver(r)).map(|r| r.titre.clone()), "regle": regle,
                    "machine": agent.and_then(|a| machines.get(&a)), "compte": l.get::<_, Option<String>>(3)?, "ip": l.get::<_, Option<String>>(4)?,
                    "contient": l.get::<_, Option<String>>(5)?, "motif": l.get::<_, String>(6)?, "auteur": l.get::<_, String>(7)?, "cree": l.get::<_, i64>(8)?,
                    "expire": l.get::<_, Option<i64>>(9)?, "genre": l.get::<_, String>(10)?, "utilisations": l.get::<_, i64>(11)?, "derniere": l.get::<_, Option<i64>>(12)?,
                }))
            })?
            .collect::<Result<_, _>>()?;
        Ok(Json(json!({ "exceptions": l })))
    })
    .await
}

#[derive(Deserialize)]
pub struct AjoutException {
    regle: Option<String>,
    machine: Option<i64>,
    #[serde(default)]
    compte: String,
    #[serde(default)]
    ip: String,
    #[serde(default)]
    contient: String,
    motif: String,
    #[serde(default)]
    jours: i64,
}

pub async fn ajouter_exception(State(e): State<Arc<Etat>>, u: Utilisateur, Json(d): Json<AjoutException>) -> Rep {
    u.technicien()?;
    let p = paquet(&e);
    let motif = nettoyer(&d.motif, 200);
    if motif.is_empty() {
        return Err(Echec::refus("Expliquez en quelques mots pourquoi c'est normal : ce sera utile dans six mois."));
    }
    let nul = |s: String| if s.is_empty() { None } else { Some(s) };
    let (compte, ip, contient) = (nul(nettoyer(&d.compte, 100)), nul(nettoyer(&d.ip, 60)), nul(nettoyer(&d.contient, 200)));
    if let Some(i) = &ip {
        if crate::moteur::regles::lire_cidr(i).is_none() {
            return Err(Echec::refus("Adresse invalide. Exemples : 192.168.1.20 ou 192.168.1.0/24."));
        }
    }
    if let Some(r) = &d.regle {
        p.trouver(r).ok_or_else(|| Echec::refus("Règle inconnue."))?;
    }
    if d.regle.is_none() && d.machine.is_none() && compte.is_none() && ip.is_none() && contient.is_none() {
        return Err(Echec::refus("Précisez au moins un critère, sinon plus aucune alerte ne passerait."));
    }
    e.base(move |c| {
        let t = maintenant_ms();
        let expire = if d.jours > 0 { Some(t + d.jours.min(3650) * JOUR) } else { None };
        c.execute(
            "INSERT INTO exceptions(regle,agent,compte,ip,contient,motif,auteur,cree,expire) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            params![d.regle, d.machine, compte, ip, contient, motif, u.nom, t, expire],
        )?;
        journaliser(c, &u.identifiant, &u.ip, "Exception ajoutée", &motif);
        Ok(())
    })
    .await?;
    e.recharger().await;
    Ok(Json(json!({ "ok": true })))
}

pub async fn supprimer_exception(State(e): State<Arc<Etat>>, u: Utilisateur, Path(id): Path<i64>) -> Rep {
    u.technicien()?;
    e.base(move |c| {
        let m: String = c.query_row("SELECT motif FROM exceptions WHERE id=?1", [id], |l| l.get(0))?;
        c.execute("DELETE FROM exceptions WHERE id=?1", [id])?;
        journaliser(c, &u.identifiant, &u.ip, "Exception supprimée", &m);
        Ok(())
    })
    .await?;
    e.recharger().await;
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
pub struct Intervention {
    machine: Option<i64>,
    heures: i64,
    #[serde(default)]
    motif: String,
}

/// « J'interviens » : met en sourdine ce qui est normal pendant des travaux.
pub async fn intervention(State(e): State<Arc<Etat>>, u: Utilisateur, Json(d): Json<Intervention>) -> Rep {
    u.technicien()?;
    e.base(move |c| {
        let t = maintenant_ms();
        let m = nettoyer(&d.motif, 200);
        let motif = if m.is_empty() { format!("Intervention {}", crate::traduction::de(&u.nom)) } else { m };
        c.execute(
            "INSERT INTO exceptions(agent,motif,auteur,cree,expire,genre) VALUES(?1,?2,?3,?4,?5,'intervention')",
            params![d.machine, motif, u.nom, t, t + d.heures.clamp(1, 12) * 3_600_000],
        )?;
        journaliser(c, &u.identifiant, &u.ip, "Mode intervention", &motif);
        Ok(())
    })
    .await?;
    e.recharger().await;
    Ok(Json(json!({ "ok": true })))
}

pub async fn habitudes(State(e): State<Arc<Etat>>, _u: Utilisateur) -> Rep {
    e.base(|c| {
        let mut r = c.prepare("SELECT cle,genre,libelle,premier,dernier,jours FROM habitudes WHERE confirmee=1 ORDER BY dernier DESC LIMIT 300")?;
        let l: Vec<Value> = r
            .query_map([], |l| {
                Ok(json!({ "cle": l.get::<_, i64>(0)?.to_string(), "genre": l.get::<_, String>(1)?, "libelle": l.get::<_, String>(2)?, "premier": l.get::<_, i64>(3)?, "dernier": l.get::<_, i64>(4)?, "jours": l.get::<_, i64>(5)? }))
            })?
            .collect::<Result<_, _>>()?;
        let n: i64 = c.query_row("SELECT COUNT(*) FROM habitudes WHERE confirmee=1", [], |l| l.get(0))?;
        Ok(Json(json!({ "habitudes": l, "total": n })))
    })
    .await
}

pub async fn oublier_habitude(State(e): State<Arc<Etat>>, u: Utilisateur, Path(cle): Path<String>) -> Rep {
    u.technicien()?;
    let cle: i64 = cle.parse().map_err(|_| Echec::absent())?;
    e.base(move |c| {
        let l: String = c.query_row("SELECT libelle FROM habitudes WHERE cle=?1", [cle], |l| l.get(0))?;
        c.execute("DELETE FROM habitudes WHERE cle=?1", [cle])?;
        journaliser(c, &u.identifiant, &u.ip, "Habitude oubliée", &l);
        Ok(())
    })
    .await?;
    e.recharger().await;
    Ok(Json(json!({ "ok": true })))
}

// ───────────────────────────── Utilisateurs ─────────────────────────────

pub async fn utilisateurs(State(e): State<Arc<Etat>>, u: Utilisateur) -> Rep {
    u.admin()?;
    e.base(|c| {
        let mut r = c.prepare("SELECT id,identifiant,nom,role,totp<>'',cree,vu FROM utilisateurs ORDER BY nom")?;
        let l: Vec<Value> = r
            .query_map([], |l| {
                Ok(json!({ "id": l.get::<_, i64>(0)?, "identifiant": l.get::<_, String>(1)?, "nom": l.get::<_, String>(2)?, "role": l.get::<_, String>(3)?, "double_authentification": l.get::<_, bool>(4)?, "cree": l.get::<_, i64>(5)?, "vu": l.get::<_, Option<i64>>(6)? }))
            })?
            .collect::<Result<_, _>>()?;
        Ok(Json(json!({ "utilisateurs": l })))
    })
    .await
}

#[derive(Deserialize)]
pub struct AjoutUtilisateur {
    identifiant: String,
    nom: String,
    role: String,
    mot_de_passe: String,
}

fn role_valide(r: &str) -> Result<(), Echec> {
    if matches!(r, "admin" | "prestataire" | "lecteur") {
        Ok(())
    } else {
        Err(Echec::refus("Rôle inconnu."))
    }
}

pub async fn ajouter_utilisateur(State(e): State<Arc<Etat>>, u: Utilisateur, Json(d): Json<AjoutUtilisateur>) -> Rep {
    u.admin()?;
    role_valide(&d.role)?;
    let id = nettoyer(&d.identifiant, 60);
    if id.len() < 2 || id.contains(' ') {
        return Err(Echec::refus("Choisissez un identifiant sans espace, d'au moins 2 caractères."));
    }
    mdp_acceptable(&d.mot_de_passe, &id)?;
    e.base(move |c| {
        let deja: i64 = c.query_row("SELECT COUNT(*) FROM utilisateurs WHERE identifiant=?1", [&id], |l| l.get(0))?;
        if deja > 0 {
            return Err(Echec::refus("Cet identifiant existe déjà."));
        }
        let nom = nettoyer(&d.nom, 80);
        c.execute(
            "INSERT INTO utilisateurs(identifiant,nom,role,mdp,cree) VALUES(?1,?2,?3,?4,?5)",
            params![id, if nom.is_empty() { id.clone() } else { nom }, d.role, hacher(&d.mot_de_passe)?, maintenant_ms()],
        )?;
        journaliser(c, &u.identifiant, &u.ip, "Utilisateur ajouté", &format!("{id} ({})", d.role));
        Ok(Json(json!({ "ok": true })))
    })
    .await
}

#[derive(Deserialize)]
pub struct ModifUtilisateur {
    role: Option<String>,
    mot_de_passe: Option<String>,
    #[serde(default)]
    retirer_double_authentification: bool,
}

fn autres_admins(c: &Connection, id: i64) -> rusqlite::Result<i64> {
    c.query_row("SELECT COUNT(*) FROM utilisateurs WHERE role='admin' AND id<>?1", [id], |l| l.get(0))
}

pub async fn modifier_utilisateur(State(e): State<Arc<Etat>>, u: Utilisateur, Path(id): Path<i64>, Json(d): Json<ModifUtilisateur>) -> Rep {
    u.admin()?;
    e.base(move |c| {
        let ident: String = c.query_row("SELECT identifiant FROM utilisateurs WHERE id=?1", [id], |l| l.get(0))?;
        if let Some(r) = d.role {
            role_valide(&r)?;
            if r != "admin" && autres_admins(c, id)? == 0 {
                return Err(Echec::refus("Il doit rester au moins un administrateur."));
            }
            c.execute("UPDATE utilisateurs SET role=?2 WHERE id=?1", params![id, r])?;
        }
        if let Some(m) = d.mot_de_passe {
            mdp_acceptable(&m, &ident)?;
            c.execute("UPDATE utilisateurs SET mdp=?2 WHERE id=?1", params![id, hacher(&m)?])?;
            c.execute("DELETE FROM sessions WHERE utilisateur=?1", [id])?;
        }
        if d.retirer_double_authentification {
            c.execute("UPDATE utilisateurs SET totp='', totp_pas=0 WHERE id=?1", [id])?;
        }
        journaliser(c, &u.identifiant, &u.ip, "Utilisateur modifié", &ident);
        Ok(Json(json!({ "ok": true })))
    })
    .await
}

pub async fn supprimer_utilisateur(State(e): State<Arc<Etat>>, u: Utilisateur, Path(id): Path<i64>) -> Rep {
    u.admin()?;
    if u.id == id {
        return Err(Echec::refus("Vous ne pouvez pas supprimer votre propre compte."));
    }
    e.base(move |c| {
        let ident: String = c.query_row("SELECT identifiant FROM utilisateurs WHERE id=?1", [id], |l| l.get(0))?;
        c.execute("DELETE FROM sessions WHERE utilisateur=?1", [id])?;
        c.execute("DELETE FROM utilisateurs WHERE id=?1", [id])?;
        journaliser(c, &u.identifiant, &u.ip, "Utilisateur supprimé", &ident);
        Ok(Json(json!({ "ok": true })))
    })
    .await
}

// ───────────────────────────── Activité et archives ─────────────────────────────

pub async fn activite(State(e): State<Arc<Etat>>, u: Utilisateur) -> Rep {
    u.technicien()?;
    e.base(|c| {
        let mut r = c.prepare("SELECT ts,auteur,ip,action,detail FROM activite ORDER BY id DESC LIMIT 200")?;
        let l: Vec<Value> = r
            .query_map([], |l| Ok(json!({ "ts": l.get::<_, i64>(0)?, "auteur": l.get::<_, String>(1)?, "ip": l.get::<_, String>(2)?, "action": l.get::<_, String>(3)?, "detail": l.get::<_, String>(4)? })))?
            .collect::<Result<_, _>>()?;
        Ok(Json(json!({ "activite": l })))
    })
    .await
}

pub async fn archives(State(e): State<Arc<Etat>>, u: Utilisateur) -> Rep {
    u.technicien()?;
    e.base(|c| {
        let mut r = c.prepare("SELECT jour,evenements,octets,chaine,supprimee FROM archives ORDER BY ordre DESC LIMIT 400")?;
        let l: Vec<Value> = r
            .query_map([], |l| Ok(json!({ "jour": l.get::<_, String>(0)?, "evenements": l.get::<_, i64>(1)?, "octets": l.get::<_, i64>(2)?, "chaine": l.get::<_, String>(3)?, "supprimee": l.get::<_, Option<i64>>(4)?.is_some() })))?
            .collect::<Result<_, _>>()?;
        Ok(Json(json!({ "archives": l })))
    })
    .await
}

pub async fn verifier_archives(State(e): State<Arc<Etat>>, u: Utilisateur) -> Rep {
    u.technicien()?;
    let e2 = e.clone();
    let r = tokio::task::spawn_blocking(move || {
        let c = crate::base::ouvrir(&e2.config.base(), crate::base::Usage::Lecture)?;
        crate::entretien::verifier(&c, &e2.config.donnees.join("archives"))
    })
    .await
    .map_err(|_| Echec::interne())??;
    Ok(Json(json!({ "verifiees": r.0, "problemes": r.1 })))
}


#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn adresses_de_courriel() {
        for bon in ["gerant@atelier.fr", "a.b+c@d.co.uk"] {
            assert!(courriel_valide(bon));
        }
        for faux in ["", "x", "a@b", "a@b.fr\r\nBcc: z@z.fr", "a b@c.fr", "a@b@c.fr", "<a@b.fr>"] {
            assert!(!courriel_valide(faux), "{faux}");
        }
    }
}
