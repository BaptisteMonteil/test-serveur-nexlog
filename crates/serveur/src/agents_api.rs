//! Interface réservée aux agents : enrôlement, envoi des lots, renouvellement
//! du certificat.

use crate::base::journaliser;
use crate::etat::{AgentConnu, EchecLot, Etat, Message};
use crate::reseau::Pair;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{header, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Extension, Json, Router};
use nexlog_commun::{hexa, maintenant_ms, sha256, DemandeEnrolement, DemandeRenouvellement, Erreur, ReponseEnrolement, LOT_COMPRESSE_MAX};
use rusqlite::params;
use std::sync::Arc;
use tokio::sync::oneshot;

const JOUR: i64 = 86_400_000;
/// Renouvellement demandé quand il reste moins d'un tiers de la durée de vie.
const RENOUVELER_AVANT: i64 = 120 * JOUR;

pub fn routes(etat: Arc<Etat>) -> Router {
    Router::new()
        .route("/agent/v1/lot", post(lot).layer(DefaultBodyLimit::max(LOT_COMPRESSE_MAX)))
        .route("/agent/v1/renouvellement", post(renouveler).layer(DefaultBodyLimit::max(16 * 1024)))
        // Le certificat est vérifié avant de lire un seul octet du corps.
        .layer(middleware::from_fn_with_state(etat.clone(), connue))
        .route("/agent/v1/enrolement", post(enroler).layer(DefaultBodyLimit::max(64 * 1024)))
        .with_state(etat)
}

fn erreur(code: StatusCode, m: &str) -> Response {
    (code, Json(Erreur { erreur: m.into() })).into_response()
}

fn occupe() -> Response {
    let mut r = erreur(StatusCode::SERVICE_UNAVAILABLE, "serveur occupé, réessayer");
    r.headers_mut().insert(header::RETRY_AFTER, "5".parse().unwrap());
    r
}

/// Retrouve l'agent d'après son certificat. Un agent retiré dans l'interface
/// est refusé immédiatement, sans attendre l'expiration de son certificat.
fn identifier(etat: &Etat, p: &Pair) -> Option<AgentConnu> {
    let c = p.certificat.as_deref()?;
    etat.agents.read().unwrap_or_else(|e| e.into_inner()).get(c).copied()
}

/// Premier usage d'un certificat renouvelé : l'ancien n'a plus cours.
async fn adopter(etat: &Arc<Etat>, a: AgentConnu, empreinte: String) {
    if !a.suivante {
        return;
    }
    let e = etat.clone();
    let _ = etat
        .base(move |c| {
            c.execute(
                "UPDATE agents SET empreinte=suivante, cert_expire=suivante_expire, suivante='', suivante_expire=0 WHERE id=?1 AND suivante=?2",
                params![a.id, empreinte],
            )?;
            e.relire_agents(c)?;
            Ok(())
        })
        .await;
}

async fn connue(State(etat): State<Arc<Etat>>, Extension(p): Extension<Pair>, r: Request, suite: Next) -> Response {
    if identifier(&etat, &p).is_none() {
        return erreur(StatusCode::FORBIDDEN, "cette machine n'est pas (ou plus) enregistrée");
    }
    suite.run(r).await
}

async fn lot(State(etat): State<Arc<Etat>>, Extension(p): Extension<Pair>, corps: Bytes) -> Response {
    let Some(a) = identifier(&etat, &p) else {
        return erreur(StatusCode::FORBIDDEN, "cette machine n'est pas (ou plus) enregistrée");
    };
    adopter(&etat, a, p.certificat.as_deref().unwrap_or("").to_string()).await;
    let (rep, attente) = oneshot::channel();
    // File pleine : l'agent garde ses événements et réessaiera. Rien n'est perdu.
    if etat.moteur.try_send(Message::Lot { agent: a.id, ip: p.ip.to_string(), corps: corps.to_vec(), rep }).is_err() {
        return occupe();
    }
    match tokio::time::timeout(std::time::Duration::from_secs(60), attente).await {
        Ok(Ok(Ok(mut r))) => {
            r.renouveler = !a.suivante && a.expire - maintenant_ms() < RENOUVELER_AVANT;
            Json(r).into_response()
        }
        Ok(Ok(Err(EchecLot::Illisible(m)))) => erreur(StatusCode::BAD_REQUEST, &m),
        _ => occupe(),
    }
}

async fn enroler(State(etat): State<Arc<Etat>>, Extension(p): Extension<Pair>, Json(d): Json<DemandeEnrolement>) -> Response {
    let ip = p.ip.to_string();
    let cle = format!("enrolement {ip}");
    if etat.trop_d_essais(&cle, 10, 600_000) {
        return erreur(StatusCode::TOO_MANY_REQUESTS, "trop d'essais, patienter 10 minutes");
    }
    let nom_valide = |s: &str| !s.is_empty() && s.len() <= 200 && !s.chars().any(|c| c.is_control());
    if !nom_valide(&d.etat.nom) || !nom_valide(&d.machine) || d.machine == crate::etat::MACHINE_CONSOLE {
        return erreur(StatusCode::BAD_REQUEST, "nom de machine invalide");
    }
    let empreinte_jeton = hexa(&sha256(d.jeton.trim().as_bytes()));
    let e = etat.clone();
    let r = etat
        .base(move |c| {
            let maintenant = maintenant_ms();
            let t = c.transaction()?;
            // Consomme une utilisation du jeton, en une seule opération.
            let n = t.execute(
                "UPDATE jetons SET restants=restants-1 WHERE empreinte=?1 AND expire>?2 AND restants>0",
                params![empreinte_jeton, maintenant],
            )?;
            if n == 0 {
                return Ok(None);
            }
            let (pem, empreinte, expire) =
                e.pki.signer_agent(&d.csr, &d.etat.nom).map_err(crate::etat::Echec::refus)?;
            let id = crate::moteur::enregistrer_agent(&t, &d.machine, &d.etat, &ip, &empreinte, expire, maintenant)?;
            t.execute("UPDATE agents SET suivante='', suivante_expire=0 WHERE id=?1", [id])?;
            journaliser(&t, &d.etat.nom, &ip, "Machine ajoutée", &d.etat.systeme);
            t.commit()?;
            e.relire_agents(c)?;
            Ok(Some(ReponseEnrolement { agent: id, certificat: pem, autorite: e.pki.autorite_pem.clone() }))
        })
        .await;
    match r {
        Ok(Some(r)) => {
            etat.oublier_essais(&cle);
            etat.recharger().await;
            Json(r).into_response()
        }
        Ok(None) => {
            etat.noter_essai(&cle);
            erreur(StatusCode::FORBIDDEN, "jeton inconnu, expiré ou déjà utilisé : créez-en un nouveau dans la page Machines")
        }
        Err(e) => erreur(e.0, &e.1),
    }
}

async fn renouveler(State(etat): State<Arc<Etat>>, Extension(p): Extension<Pair>, Json(d): Json<DemandeRenouvellement>) -> Response {
    let Some(a) = identifier(&etat, &p) else {
        return erreur(StatusCode::FORBIDDEN, "cette machine n'est pas (ou plus) enregistrée");
    };
    let e = etat.clone();
    let r = etat
        .base(move |c| {
            let nom: String = c.query_row("SELECT nom FROM agents WHERE id=?1", [a.id], |l| l.get(0))?;
            let (pem, empreinte, expire) = e.pki.signer_agent(&d.csr, &nom).map_err(crate::etat::Echec::refus)?;
            // L'ancien certificat reste valable tant que le nouveau n'a pas servi :
            // une réponse perdue en route ne coupe pas la machine.
            c.execute("UPDATE agents SET suivante=?2, suivante_expire=?3 WHERE id=?1", params![a.id, empreinte, expire])?;
            e.relire_agents(c)?;
            Ok(pem)
        })
        .await;
    match r {
        Ok(certificat) => Json(ReponseEnrolement { agent: a.id, certificat, autorite: etat.pki.autorite_pem.clone() }).into_response(),
        Err(e) => erreur(e.0, &e.1),
    }
}
