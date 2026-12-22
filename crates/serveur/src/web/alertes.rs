//! Alertes, signaux écartés et journaux.

use super::session::Utilisateur;
use super::Rep;
use crate::base::{journaliser, lire_reglage};
use crate::etat::{Echec, Etat, Message};
use crate::moteur::evenement::{Action, Evenement, Famille};
use crate::moteur::facteurs::{Facteur, Tactique};
use crate::moteur::regles::{self, Champ, Paquet};
use crate::moteur::{normaliser, relire_brut};
use crate::traduction;
use axum::http::StatusCode;
use axum::extract::{Path, Query, State};
use axum::Json;
use nexlog_commun::maintenant_ms;
use rusqlite::types::Value as Sql;
use rusqlite::{params, params_from_iter, Connection};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{Arc, OnceLock, RwLock};

const JOUR: i64 = 86_400_000;

/// Copie des règles pour l'affichage. Le moteur a la sienne.
pub fn paquet(e: &Etat) -> Arc<Paquet> {
    static P: OnceLock<RwLock<Arc<Paquet>>> = OnceLock::new();
    P.get_or_init(|| RwLock::new(Arc::new(regles::charger(Some(&e.config.regles))))).read().unwrap_or_else(|x| x.into_inner()).clone()
}

pub fn noms_machines(c: &Connection) -> rusqlite::Result<HashMap<i64, String>> {
    let mut r = c.prepare_cached("SELECT id, CASE WHEN surnom<>'' THEN surnom ELSE nom END FROM agents")?;
    let v = r.query_map([], |l| Ok((l.get(0)?, l.get(1)?)))?.collect();
    v
}

fn noms(ids: &str, m: &HashMap<i64, String>) -> Vec<String> {
    serde_json::from_str::<Vec<i64>>(ids).unwrap_or_default().iter().map(|i| m.get(i).cloned().unwrap_or_else(|| "machine retirée".into())).collect()
}

// ───────────────────────────── Liste ─────────────────────────────

#[derive(Deserialize)]
pub struct FiltreAlertes {
    #[serde(default)]
    vue: String,
    #[serde(default)]
    q: String,
    machine: Option<i64>,
    avant: Option<i64>,
}

pub async fn liste(State(e): State<Arc<Etat>>, _u: Utilisateur, Query(f): Query<FiltreAlertes>) -> Rep {
    e.base(move |c| {
        let machines = noms_machines(c)?;
        let mut ou = vec![match f.vue.as_str() {
            "en_cours" => "statut='en_cours'",
            "closes" => "statut IN ('resolue','faux_positif')",
            "infos" => "statut='info'",
            "toutes" => "1",
            _ => "statut IN ('nouvelle','en_cours')",
        }
        .to_string()];
        let mut v: Vec<Sql> = vec![];
        if !f.q.trim().is_empty() {
            let q = format!("%{}%", f.q.trim().replace(['%', '_'], ""));
            ou.push("(titre LIKE ? OR comptes LIKE ? OR ips LIKE ?)".into());
            v.extend([Sql::Text(q.clone()), Sql::Text(q.clone()), Sql::Text(q)]);
        }
        if let Some(m) = f.machine {
            ou.push("EXISTS(SELECT 1 FROM json_each(machines) WHERE value=?)".into());
            v.push(Sql::Integer(m));
        }
        // Les plus graves d'abord parmi celles à traiter ; sinon les plus récentes.
        let urgence = matches!(f.vue.as_str(), "" | "a_traiter");
        if let Some(a) = f.avant {
            ou.push("dernier<?".into());
            v.push(Sql::Integer(a));
        }
        let sql = format!(
            "SELECT id,niveau,statut,titre,premier,dernier,machines,comptes,reponse,assigne,score,escalade,regle,
             (SELECT COUNT(*) FROM signaux s WHERE s.alerte=alertes.id),
             (SELECT COALESCE(SUM(nombre),0) FROM signaux s WHERE s.alerte=alertes.id)
             FROM alertes WHERE {} ORDER BY {} LIMIT 61",
            ou.join(" AND "),
            if urgence { "niveau DESC, dernier DESC" } else { "dernier DESC" }
        );
        let mut r = c.prepare(&sql)?;
        let mut l: Vec<Value> = r
            .query_map(params_from_iter(v), |l| {
                Ok(json!({
                    "id": l.get::<_, i64>(0)?, "niveau": l.get::<_, i64>(1)?, "statut": l.get::<_, String>(2)?, "titre": l.get::<_, String>(3)?,
                    "premier": l.get::<_, i64>(4)?, "dernier": l.get::<_, i64>(5)?, "machines": noms(&l.get::<_, String>(6)?, &machines),
                    "comptes": serde_json::from_str::<Value>(&l.get::<_, String>(7)?).unwrap_or_default(),
                    "reponse": l.get::<_, String>(8)?, "assigne": l.get::<_, String>(9)?, "score": l.get::<_, i64>(10)?,
                    "transmise": l.get::<_, Option<i64>>(11)?.is_some(), "regle": l.get::<_, String>(12)?,
                    "signaux": l.get::<_, i64>(13)?, "evenements": l.get::<_, i64>(14)?,
                }))
            })?
            .collect::<Result<_, _>>()?;
        let suite = l.len() > 60;
        l.truncate(60);
        let compte = |s: &str| -> rusqlite::Result<i64> { c.query_row(&format!("SELECT COUNT(*) FROM alertes WHERE {s}"), [], |l| l.get(0)) };
        Ok(Json(json!({
            "alertes": l, "suite": suite,
            "compteurs": {
                "a_traiter": compte("statut IN ('nouvelle','en_cours')")?, "en_cours": compte("statut='en_cours'")?,
                "closes": compte("statut IN ('resolue','faux_positif')")?, "infos": compte("statut='info'")?,
            }
        })))
    })
    .await
}

// ───────────────────────────── Détail ─────────────────────────────

/// Un événement prêt à afficher : la phrase simple, et le détail brut.
#[allow(clippy::too_many_arguments)]
fn ligne(id: i64, ts: i64, agent: i64, source: u8, code: u32, origine: &str, brut: &str, machines: &HashMap<i64, String>) -> Value {
    let nom = machines.get(&agent).map(|s| s.as_str()).unwrap_or("machine retirée");
    let b = relire_brut(ts, source, code, origine, brut);
    let s = b.source;
    let mut e = Evenement::depuis(b, agent, nom);
    normaliser::normaliser(&mut e, s);
    json!({
        "id": id, "ts": ts, "machine": nom, "agent": agent, "phrase": traduction::evenement(&e), "famille": e.action.famille().nom(),
        "action": e.action.nom(), "compte": e.compte, "ip": e.ip, "code": code, "origine": origine,
        "brut": if brut.starts_with('{') { serde_json::from_str::<Value>(brut).unwrap_or(Value::String(brut.into())) } else { Value::String(brut.into()) },
    })
}

pub struct Dossier {
    pub alerte: Value,
    pub fiche: regles::Fiche,
    pub technique: regles::Technique,
    pub signaux: Vec<Value>,
    pub evenements: Vec<Value>,
    /// Les autres faits sérieux de l'alerte, en une phrase chacun. Répondre « Oui »
    /// vaut aussi pour eux : ils accompagnent toujours la question.
    pub aussi: Vec<String>,
    /// Dernier fait sérieux affiché. Une réponse ne vaut pas pour la suite.
    pub vus: i64,
    /// Le prestataire peut être prévenu par e-mail.
    pub joignable: bool,
}

/// À partir de ce score, un signal fait partie de ce que la question demande.
const SERIEUX: i64 = 30;
const AUSSI_MAX: usize = 6;

/// « Le compte « x » a été créé… » : la première phrase dit le fait, la suite l'explique.
fn premiere_phrase(t: &str) -> String {
    let fin = t.match_indices(". ").find(|(i, _)| t[i + 2..].chars().next().is_some_and(|c| c.is_uppercase())).map_or(t.len(), |(i, _)| i + 1);
    t[..fin].to_string()
}

/// Le prestataire reçoit-il vraiment les dossiers : adresse et envoi réglés ?
pub fn prestataire_joignable(c: &Connection) -> bool {
    ["courriel_prestataire", "smtp_serveur"].iter().all(|r| lire_reglage(c, r).is_some_and(|v| !v.is_empty()))
}

/// Rassemble tout ce qu'on sait d'une alerte : sert à la page et aux courriels.
pub fn dossier(c: &Connection, p: &Paquet, id: i64) -> Result<Dossier, Echec> {
    let machines = noms_machines(c)?;
    let (alerte, regle, signal) = c.query_row(
        "SELECT id,niveau,statut,titre,premier,dernier,machines,comptes,ips,reponse,assigne,score,escalade,regle,signal,tactiques,cree,prise,close,cloture_par FROM alertes WHERE id=?1",
        [id],
        |l| {
            let ids: String = l.get(6)?;
            let masque: i64 = l.get(15)?;
            Ok((
                json!({
                    "id": l.get::<_, i64>(0)?, "niveau": l.get::<_, i64>(1)?, "statut": l.get::<_, String>(2)?, "titre": l.get::<_, String>(3)?,
                    "premier": l.get::<_, i64>(4)?, "dernier": l.get::<_, i64>(5)?, "machines": noms(&ids, &machines),
                    "agents": serde_json::from_str::<Value>(&ids).unwrap_or_default(),
                    "comptes": serde_json::from_str::<Value>(&l.get::<_, String>(7)?).unwrap_or_default(),
                    "ips": serde_json::from_str::<Value>(&l.get::<_, String>(8)?).unwrap_or_default(),
                    "reponse": l.get::<_, String>(9)?, "assigne": l.get::<_, String>(10)?, "score": l.get::<_, i64>(11)?,
                    "transmise": l.get::<_, Option<i64>>(12)?, "regle": l.get::<_, String>(13)?,
                    "etapes": Tactique::TOUTES.iter().filter(|t| masque & t.bit() as i64 != 0).map(|t| t.texte()).collect::<Vec<_>>(),
                    "cree": l.get::<_, i64>(16)?, "prise": l.get::<_, Option<i64>>(17)?, "close": l.get::<_, Option<i64>>(18)?,
                    "cloture_par": l.get::<_, String>(19)?,
                }),
                l.get::<_, String>(13)?,
                l.get::<_, i64>(14)?,
            ))
        },
    )?;

    let mut valeurs = Value::Null;
    let mut signaux = vec![];
    let (mut aussi, mut vus): (Vec<(i64, String)>, i64) = (vec![], 0);
    let mut principale = String::new();
    let mut r = c.prepare(
        "SELECT id,regle,premier,dernier,nombre,score,facteurs,valeurs,agent,compte,ip FROM signaux WHERE alerte=?1 ORDER BY premier LIMIT 100",
    )?;
    let mut l = r.query([id])?;
    while let Some(x) = l.next()? {
        let (sid, rid): (i64, String) = (x.get(0)?, x.get(1)?);
        let mut v: Value = serde_json::from_str(&x.get::<_, String>(7)?).unwrap_or_default();
        // Le nombre d'occurrences a pu augmenter depuis le déclenchement.
        let nombre: i64 = x.get(4)?;
        if let Some(o) = v.as_object_mut() {
            o.insert("nombre".into(), json!(nombre));
            o.insert("ts".into(), json!(x.get::<_, i64>(3)?));
        }
        let regle = p.trouver(&rid);
        let score: i64 = x.get(5)?;
        let facteurs: Vec<Value> = serde_json::from_str::<Vec<(String, i64)>>(&x.get::<_, String>(6)?)
            .unwrap_or_default()
            .iter()
            .filter_map(|(f, p)| Facteur::depuis_cle(f).map(|f| json!({ "texte": f.texte(), "points": p })))
            .collect();
        let ajoutes: i64 = facteurs.iter().filter_map(|f| f["points"].as_i64()).sum();
        signaux.push(json!({
            "id": sid, "regle": rid, "titre": regle.map(|r| traduction::remplir(&r.fiche.titre, &v)).unwrap_or_else(|| rid.clone()),
            "nom_technique": regle.map(|r| r.titre.clone()).unwrap_or_default(),
            "tactique": regle.map(|r| r.tactique.texte()).unwrap_or(""), "mitre": regle.map(|r| r.mitre.clone()).unwrap_or_default(),
            "premier": x.get::<_, i64>(2)?, "dernier": x.get::<_, i64>(3)?, "nombre": nombre, "score": score, "base": (score - ajoutes).max(0),
            "facteurs": facteurs, "machine": machines.get(&x.get::<_, i64>(8)?), "compte": x.get::<_, String>(9)?, "ip": x.get::<_, String>(10)?,
        }));
        if score >= SERIEUX {
            vus = vus.max(sid);
            let phrase = regle.map(|r| premiere_phrase(&traduction::remplir(&r.fiche.passe, &v))).unwrap_or_default();
            if sid == signal {
                principale = phrase;
            } else if !phrase.is_empty() && !aussi.iter().any(|x| x.1 == phrase) {
                aussi.push((score, phrase));
            }
        }
        if sid == signal || valeurs.is_null() {
            valeurs = v;
        }
    }
    drop(l);
    drop(r);
    if regle.starts_with("NX-COR") {
        // Texte de scénario : ses informations sont dans le suivi.
        if let Ok(t) = c.query_row("SELECT texte FROM suivi WHERE alerte=?1 AND genre='scenario' ORDER BY id DESC LIMIT 1", [id], |l| l.get::<_, String>(0)) {
            valeurs = serde_json::from_str(&t).unwrap_or(valeurs);
        }
    }

    let mut evenements = vec![];
    let mut r = c.prepare(
        "SELECT DISTINCT e.id,e.ts,e.agent,e.source,e.code,e.origine,e.brut FROM evenements e JOIN preuves p ON p.evenement=e.id
         JOIN signaux s ON s.id=p.signal WHERE s.alerte=?1 ORDER BY e.ts LIMIT 200",
    )?;
    let mut l = r.query([id])?;
    while let Some(x) = l.next()? {
        let (o, b): (String, String) = (x.get(5)?, x.get(6)?);
        evenements.push(ligne(x.get(0)?, x.get(1)?, x.get(2)?, x.get(3)?, x.get(4)?, &o, &b, &machines));
    }
    let (mut fiche, mut technique) = match p.trouver(&regle) {
        Some(r) => (
            traduction::fiche(r, &valeurs),
            regles::Technique {
                resume: traduction::remplir(&r.technique.resume, &valeurs),
                verifications: r.technique.verifications.iter().map(|t| traduction::remplir(t, &valeurs)).collect(),
            },
        ),
        None => (regles::Fiche { titre: alerte["titre"].as_str().unwrap_or("").into(), ..Default::default() }, Default::default()),
    };
    technique.verifications.retain(|t| !t.trim().is_empty());
    // Ne jamais promettre un appel que personne ne passera.
    let joignable = prestataire_joignable(c);
    if !joignable {
        for g in fiche.gestes.iter_mut().filter(|g| g.starts_with("Attendez l'appel de votre prestataire")) {
            *g = "Appelez votre prestataire informatique et montrez-lui cette alerte.".into();
        }
        fiche.expert = fiche.expert.replace("votre prestataire est déjà prévenu", "appelez votre prestataire informatique");
    }
    aussi.retain(|x| x.1 != principale);
    aussi.sort_by_key(|x| -x.0);
    let reste = aussi.len().saturating_sub(AUSSI_MAX);
    let mut aussi: Vec<String> = aussi.into_iter().take(AUSSI_MAX).map(|x| x.1).collect();
    if reste > 0 {
        aussi.push(format!("Et {reste} autre{} : tout est dans la chronologie de l'alerte.", if reste > 1 { "s faits" } else { " fait" }));
    }
    Ok(Dossier { alerte, fiche, technique, signaux, evenements, aussi, vus, joignable })
}

pub async fn detail(State(e): State<Arc<Etat>>, _u: Utilisateur, Path(id): Path<i64>) -> Rep {
    let p = paquet(&e);
    e.base(move |c| {
        let d = dossier(c, &p, id)?;
        let mut r = c.prepare("SELECT ts,auteur,genre,texte FROM suivi WHERE alerte=?1 AND genre<>'scenario' ORDER BY id")?;
        let suivi: Vec<Value> = r
            .query_map([id], |l| Ok(json!({ "ts": l.get::<_, i64>(0)?, "auteur": l.get::<_, String>(1)?, "genre": l.get::<_, String>(2)?, "texte": l.get::<_, String>(3)? })))?
            .collect::<Result<_, _>>()?;
        let mut r = c.prepare("SELECT genre,destinataire,envoye,erreur,pas_avant FROM courriels WHERE alerte=?1 ORDER BY id")?;
        let courriels: Vec<Value> = r
            .query_map([id], |l| {
                Ok(json!({ "genre": l.get::<_, String>(0)?, "destinataire": l.get::<_, String>(1)?, "envoye": l.get::<_, Option<i64>>(2)?, "erreur": l.get::<_, String>(3)?, "prevu": l.get::<_, i64>(4)? }))
            })?
            .collect::<Result<_, _>>()?;
        let regle = p.trouver(d.alerte["regle"].as_str().unwrap_or(""));
        Ok(Json(json!({
            "alerte": d.alerte, "aussi": d.aussi, "vus": d.vus, "fiche": d.fiche, "technique": d.technique, "signaux": d.signaux, "evenements": d.evenements, "suivi": suivi,
            "courriels": courriels, "iso": regle.map(|r| r.iso.clone()).unwrap_or_default(),
            "faux_positifs": regle.map(|r| r.faux_positifs.clone()).unwrap_or_default(),
            "contact": { "nom": lire_reglage(c, "prestataire_nom").unwrap_or_default(), "telephone": lire_reglage(c, "prestataire_telephone").unwrap_or_default(), "joignable": d.joignable },
            "envoi_regle": lire_reglage(c, "smtp_serveur").is_some_and(|v| !v.is_empty()),
        })))
    })
    .await
}

// ───────────────────────────── Actions ─────────────────────────────

fn suivre(c: &Connection, id: i64, t: i64, auteur: &str, genre: &str, texte: &str) -> rusqlite::Result<()> {
    c.execute("INSERT INTO suivi(alerte,ts,auteur,genre,texte) VALUES(?1,?2,?3,?4,?5)", params![id, t, auteur, genre, texte])?;
    Ok(())
}

/// « Oui, c'est nous » ou « Non, je ne sais pas ». Partagé entre la console et
/// les liens reçus par courriel. Renvoie vrai s'il faut retenir l'habitude.
///
/// `vus` : dernier fait que la personne avait sous les yeux.
pub fn enregistrer_reponse(c: &mut Connection, p: &Paquet, id: i64, oui: bool, vus: Option<i64>, auteur: &str, t: i64) -> Result<bool, Echec> {
    let tr = c.transaction()?;
    let (niveau, statut): (i64, String) = tr.query_row("SELECT niveau,statut FROM alertes WHERE id=?1", [id], |l| Ok((l.get(0)?, l.get(1)?)))?;
    if matches!(statut.as_str(), "resolue" | "faux_positif") {
        return Err(Echec::refus("Cette alerte est déjà classée."));
    }
    if oui {
        // Une alerte rouge ne se ferme pas d'un simple clic dans un courriel : la
        // boîte du gérant peut être justement ce que le pirate contrôle.
        if niveau >= 2 {
            return Err(Echec::refus("Cette alerte est urgente : seul votre prestataire peut la classer."));
        }
        // « Oui » ne vaut que pour ce qui était affiché.
        if let Some(v) = vus {
            let n: i64 = tr.query_row("SELECT COUNT(*) FROM signaux WHERE alerte=?1 AND id>?2 AND score>=?3", [id, v, SERIEUX], |l| l.get(0))?;
            if n > 0 {
                return Err(Echec(StatusCode::CONFLICT, "Nexlog a relevé autre chose depuis l'ouverture de cette page. Relisez l'alerte, puis répondez.".into()));
            }
        }
        tr.execute("UPDATE alertes SET reponse='oui', statut='resolue', close=?2, maj=?2, cloture_par=?3 WHERE id=?1", params![id, t, auteur])?;
        suivre(&tr, id, t, auteur, "reponse", "Oui, c'est nous. Alerte classée.")?;
        // Ne pas reposer la même question. La portée dépend de la question : « ce
        // serveur est-il visible d'Internet ? » ne concerne pas une adresse précise.
        let mut r = tr.prepare("SELECT DISTINCT regle,agent,compte,ip FROM signaux WHERE alerte=?1 AND score>=?2")?;
        let l: Vec<(String, i64, String, String)> = r.query_map([id, SERIEUX], |l| Ok((l.get(0)?, l.get(1)?, l.get(2)?, l.get(3)?)))?.collect::<Result<_, _>>()?;
        drop(r);
        let mut faites: Vec<(String, Option<i64>, Option<String>, Option<String>)> = vec![];
        for (regle, agent, compte, ip) in l.into_iter().filter(|x| x.0 != crate::moteur::REGLE_ESSAI) {
            let precise = p.trouver(&regle).and_then(|r| r.oui.as_ref());
            let garder = |c: Champ| precise.map(|(portee, _)| portee.contains(&c)).unwrap_or(true);
            let nul = |s: String, c: Champ| Some(s).filter(|s| !s.is_empty() && garder(c));
            let x = (regle, garder(Champ::Machine).then_some(agent), nul(compte, Champ::Compte), nul(ip, Champ::Ip));
            // Déjà posée, ou sans aucun critère : elle éteindrait la règle partout.
            if faites.contains(&x) || (x.1.is_none() && x.2.is_none() && x.3.is_none()) {
                continue;
            }
            let duree = precise.map(|(_, d)| *d).unwrap_or(30 * JOUR);
            tr.execute(
                "INSERT INTO exceptions(regle,agent,compte,ip,motif,auteur,cree,expire,genre) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,'reponse')",
                params![x.0, x.1, x.2, x.3, format!("Confirmé pour l'alerte n° {id}"), auteur, t, t + duree],
            )?;
            faites.push(x);
        }
    } else {
        tr.execute("UPDATE alertes SET reponse='non', maj=?2, escalade=COALESCE(escalade,?2) WHERE id=?1", params![id, t])?;
        let p = lire_reglage(&tr, "courriel_prestataire").unwrap_or_default();
        let suite = if p.is_empty() { "Le prestataire n'a pas d'adresse e-mail dans Nexlog : il reste à le prévenir." } else { "Dossier transmis au prestataire." };
        suivre(&tr, id, t, auteur, "reponse", &format!("Non, je ne sais pas. {suite}"))?;
        let deja: i64 = tr.query_row("SELECT COUNT(*) FROM courriels WHERE alerte=?1 AND genre='dossier'", [id], |l| l.get(0))?;
        if !p.is_empty() && deja == 0 {
            tr.execute("INSERT INTO courriels(alerte,genre,destinataire,pas_avant,cree) VALUES(?1,'dossier',?2,?3,?3)", params![id, p, t])?;
        }
    }
    tr.execute("DELETE FROM courriels WHERE alerte=?1 AND genre='question' AND envoye IS NULL", [id])?;
    tr.commit()?;
    Ok(oui)
}

/// À appeler après une réponse ou un classement « normal ».
pub async fn retenir_habitude(e: &Arc<Etat>, id: i64) {
    let (t, r) = tokio::sync::oneshot::channel();
    if e.poster(Message::Confirmer(id, t)) {
        let _ = tokio::time::timeout(std::time::Duration::from_secs(10), r).await;
    }
}

#[derive(Deserialize)]
pub struct Reponse {
    reponse: String,
    vus: Option<i64>,
}

pub async fn repondre(State(e): State<Arc<Etat>>, u: Utilisateur, Path(id): Path<i64>, Json(d): Json<Reponse>) -> Rep {
    let oui = d.reponse == "oui";
    let (nom, p) = (u.nom.clone(), paquet(&e));
    let retenir = e.base(move |c| enregistrer_reponse(c, &p, id, oui, d.vus, &nom, maintenant_ms())).await?;
    if retenir {
        retenir_habitude(&e, id).await;
    }
    e.recharger().await;
    let _ = e.courrier.try_send(());
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
pub struct ChangementStatut {
    statut: String,
    #[serde(default)]
    commentaire: String,
    /// « Ne plus m'alerter pour… » : précision de l'exception à créer.
    exception: Option<NouvelleException>,
}

#[derive(Deserialize)]
pub struct NouvelleException {
    #[serde(default)]
    machine: bool,
    #[serde(default)]
    compte: bool,
    #[serde(default)]
    ip: bool,
    /// Jours ; 0 = sans fin.
    #[serde(default)]
    jours: i64,
}

pub async fn statut(State(e): State<Arc<Etat>>, u: Utilisateur, Path(id): Path<i64>, Json(d): Json<ChangementStatut>) -> Rep {
    u.technicien()?;
    if !matches!(d.statut.as_str(), "nouvelle" | "en_cours" | "resolue" | "faux_positif") {
        return Err(Echec::refus("Statut inconnu."));
    }
    let faux = d.statut == "faux_positif";
    e.base(move |c| {
        let t = maintenant_ms();
        let tr = c.transaction()?;
        let commentaire: String = d.commentaire.trim().chars().take(1000).collect();
        let (sql, phrase) = match d.statut.as_str() {
            "en_cours" => ("UPDATE alertes SET statut=?2, maj=?3, prise=COALESCE(prise,?3), assigne=?4, close=NULL, cloture_par='' WHERE id=?1", "a pris l'alerte en charge"),
            "resolue" => ("UPDATE alertes SET statut=?2, maj=?3, prise=COALESCE(prise,?3), close=?3, cloture_par=?4 WHERE id=?1", "a marqué l'alerte comme résolue"),
            "faux_positif" => ("UPDATE alertes SET statut=?2, maj=?3, prise=COALESCE(prise,?3), close=?3, cloture_par=?4 WHERE id=?1", "a classé l'alerte comme normale (faux positif)"),
            _ => ("UPDATE alertes SET statut=?2, maj=?3, close=NULL, cloture_par=?4 WHERE id=?1", "a rouvert l'alerte"),
        };
        if tr.execute(sql, params![id, d.statut, t, u.nom])? == 0 {
            return Err(Echec::absent());
        }
        suivre(&tr, id, t, &u.nom, "statut", &if commentaire.is_empty() { format!("{} {phrase}.", u.nom) } else { format!("{} {phrase} : {commentaire}", u.nom) })?;
        if let Some(x) = d.exception.filter(|_| faux) {
            let mut r = tr.prepare("SELECT DISTINCT regle,agent,compte,ip FROM signaux WHERE alerte=?1")?;
            let l: Vec<(String, i64, String, String)> = r.query_map([id], |l| Ok((l.get(0)?, l.get(1)?, l.get(2)?, l.get(3)?)))?.collect::<Result<_, _>>()?;
            drop(r);
            let expire = if x.jours > 0 { Some(t + x.jours.min(3650) * JOUR) } else { None };
            for (regle, agent, compte, ip) in l {
                let agent = x.machine.then_some(agent);
                let compte = (x.compte && !compte.is_empty()).then_some(compte);
                let ip = (x.ip && !ip.is_empty()).then_some(ip);
                // Sans aucun critère, l'exception éteindrait la règle partout.
                if agent.is_none() && compte.is_none() && ip.is_none() {
                    continue;
                }
                let motif = if commentaire.is_empty() { format!("Normal, d'après l'alerte n° {id}") } else { commentaire.clone() };
                tr.execute(
                    "INSERT INTO exceptions(regle,agent,compte,ip,motif,auteur,cree,expire) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
                    params![regle, agent, compte, ip, motif, u.nom, t, expire],
                )?;
            }
        }
        if matches!(d.statut.as_str(), "resolue" | "faux_positif") {
            tr.execute("DELETE FROM courriels WHERE alerte=?1 AND envoye IS NULL", [id])?;
        }
        journaliser(&tr, &u.identifiant, &u.ip, "Alerte", &format!("n° {id} : {phrase}"));
        tr.commit()?;
        Ok(())
    })
    .await?;
    if faux {
        retenir_habitude(&e, id).await;
    }
    e.recharger().await;
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
pub struct Note {
    texte: String,
}

pub async fn note(State(e): State<Arc<Etat>>, u: Utilisateur, Path(id): Path<i64>, Json(d): Json<Note>) -> Rep {
    let t: String = d.texte.trim().chars().take(2000).collect();
    if t.is_empty() {
        return Err(Echec::refus("La note est vide."));
    }
    e.base(move |c| {
        c.query_row("SELECT id FROM alertes WHERE id=?1", [id], |_| Ok(()))?;
        suivre(c, id, maintenant_ms(), &u.nom, "note", &t)?;
        Ok(Json(json!({ "ok": true })))
    })
    .await
}

// ───────────────────────────── Signaux écartés ─────────────────────────────

pub async fn ecartes(State(e): State<Arc<Etat>>, _u: Utilisateur) -> Rep {
    let p = paquet(&e);
    e.base(move |c| {
        let machines = noms_machines(c)?;
        let mut r = c.prepare("SELECT id,regle,agent,compte,ip,premier,dernier,nombre,score,valeurs,motif FROM signaux WHERE alerte IS NULL ORDER BY id DESC LIMIT 150")?;
        let mut l = r.query([])?;
        let mut v = vec![];
        while let Some(x) = l.next()? {
            let rid: String = x.get(1)?;
            let mut val: Value = serde_json::from_str(&x.get::<_, String>(9)?).unwrap_or_default();
            val["nombre"] = json!(x.get::<_, i64>(7)?);
            v.push(json!({
                "id": x.get::<_, i64>(0)?, "regle": rid, "titre": p.trouver(&rid).map(|r| traduction::remplir(&r.fiche.titre, &val)).unwrap_or(rid.clone()),
                "machine": machines.get(&x.get::<_, i64>(2)?), "compte": x.get::<_, String>(3)?, "ip": x.get::<_, String>(4)?,
                "premier": x.get::<_, i64>(5)?, "dernier": x.get::<_, i64>(6)?, "nombre": x.get::<_, i64>(7)?, "score": x.get::<_, i64>(8)?, "motif": x.get::<_, String>(10)?,
            }));
        }
        Ok(Json(json!({ "ecartes": v })))
    })
    .await
}

// ───────────────────────────── Journaux ─────────────────────────────

#[derive(Deserialize)]
pub struct FiltreJournaux {
    machine: Option<i64>,
    #[serde(default)]
    compte: String,
    #[serde(default)]
    ip: String,
    #[serde(default)]
    famille: String,
    #[serde(default)]
    texte: String,
    depuis: Option<i64>,
    jusqu: Option<i64>,
    avant: Option<i64>,
    avant_id: Option<i64>,
}

pub async fn journaux(State(e): State<Arc<Etat>>, _u: Utilisateur, Query(f): Query<FiltreJournaux>) -> Rep {
    e.base(move |c| {
        let machines = noms_machines(c)?;
        let mut ou: Vec<String> = vec!["1".into()];
        let mut v: Vec<Sql> = vec![];
        let mut et = |s: &str, x: Vec<Sql>| {
            ou.push(s.into());
            v.extend(x);
        };
        if let Some(m) = f.machine {
            et("agent=?", vec![Sql::Integer(m)]);
        }
        if !f.compte.trim().is_empty() {
            et("compte=?", vec![Sql::Text(f.compte.trim().into())]);
        }
        if !f.ip.trim().is_empty() {
            et("ip=?", vec![Sql::Text(f.ip.trim().into())]);
        }
        let famille = match f.famille.as_str() {
            "connexions" => Some(Famille::Connexions),
            "comptes" => Some(Famille::Comptes),
            "droits" => Some(Famille::Droits),
            "programmes" => Some(Famille::Programmes),
            "protection" => Some(Famille::Protection),
            "materiel" => Some(Famille::Materiel),
            "systeme" => Some(Famille::Systeme),
            _ => None,
        };
        if let Some(fa) = famille {
            let ids: Vec<String> = Action::TOUTES.iter().filter(|a| a.famille() == fa).map(|a| (*a as u8).to_string()).collect();
            et(&format!("action IN ({})", ids.join(",")), vec![]);
        }
        let t = f.texte.trim().to_string();
        if !t.is_empty() {
            let q = Sql::Text(format!("%{}%", t.replace(['%', '_'], "")));
            et("(brut LIKE ? OR origine LIKE ? OR compte LIKE ? OR ip LIKE ?)", vec![q.clone(), q.clone(), q.clone(), q]);
        }
        if let Some(d) = f.depuis {
            et("ts>=?", vec![Sql::Integer(d)]);
        }
        if let Some(j) = f.jusqu {
            et("ts<?", vec![Sql::Integer(j)]);
        }
        if let Some(a) = f.avant {
            et("(ts<? OR (ts=? AND id<?))", vec![Sql::Integer(a), Sql::Integer(a), Sql::Integer(f.avant_id.unwrap_or(i64::MAX))]);
        }
        let mut r = c.prepare(&format!("SELECT id,ts,agent,source,code,origine,brut FROM evenements WHERE {} ORDER BY ts DESC, id DESC LIMIT 101", ou.join(" AND ")))?;
        let mut l = r.query(params_from_iter(v))?;
        let mut evts = vec![];
        while let Some(x) = l.next()? {
            let (o, b): (String, String) = (x.get(5)?, x.get(6)?);
            evts.push(ligne(x.get(0)?, x.get(1)?, x.get(2)?, x.get(3)?, x.get(4)?, &o, &b, &machines));
        }
        let suite = evts.len() > 100;
        evts.truncate(100);
        Ok(Json(json!({ "evenements": evts, "suite": suite })))
    })
    .await
}
