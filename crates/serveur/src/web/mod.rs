//! L'interface web : fichiers intégrés au programme et API JSON.

pub mod alertes;
pub mod installation;
pub mod machines;
pub mod reglages;
pub mod reponse;
pub mod session;
pub mod synthese;

use crate::etat::{Echec, Etat};
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode, Uri};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post};
use axum::Router;
use serde_json::Value;
use std::sync::Arc;

include!(concat!(env!("OUT_DIR"), "/fichiers_web.rs"));

pub type Rep = Result<axum::Json<Value>, Echec>;

pub fn routes(etat: Arc<Etat>) -> Router {
    let api = Router::new()
        // Sans connexion préalable
        .route("/api/accueil", get(session::accueil))
        .route("/api/initialiser", post(reglages::initialiser))
        .route("/api/connexion", post(session::connexion))
        .route("/api/deconnexion", post(session::deconnexion))
        // Compte personnel
        .route("/api/moi", get(session::moi))
        .route("/api/moi/mot-de-passe", post(session::changer_mdp))
        .route("/api/moi/double-authentification", post(session::preparer_totp).put(session::activer_totp).delete(session::retirer_totp))
        // Lecture
        .route("/api/synthese", get(synthese::synthese))
        .route("/api/rapport", get(synthese::rapport))
        .route("/api/alertes", get(alertes::liste))
        .route("/api/alertes/{id}", get(alertes::detail))
        .route("/api/alertes/{id}/reponse", post(alertes::repondre))
        .route("/api/alertes/{id}/statut", post(alertes::statut))
        .route("/api/alertes/{id}/note", post(alertes::note))
        .route("/api/ecartes", get(alertes::ecartes))
        .route("/api/journaux", get(alertes::journaux))
        .route("/api/machines", get(machines::liste))
        .route("/api/machines/{id}", patch(machines::modifier).delete(machines::retirer))
        .route("/api/jetons", post(machines::jeton))
        .route("/api/regles", get(reglages::regles))
        .route("/api/regles/{id}", patch(reglages::modifier_regle))
        .route("/api/exceptions", get(reglages::exceptions).post(reglages::ajouter_exception))
        .route("/api/exceptions/{id}", delete(reglages::supprimer_exception))
        .route("/api/interventions", post(reglages::intervention))
        .route("/api/habitudes", get(reglages::habitudes))
        .route("/api/habitudes/{cle}", delete(reglages::oublier_habitude))
        .route("/api/reglages", get(reglages::lire).put(reglages::ecrire))
        .route("/api/reglages/courriel-test", post(reglages::courriel_test))
        .route("/api/test-installation", post(reglages::test_installation))
        .route("/api/utilisateurs", get(reglages::utilisateurs).post(reglages::ajouter_utilisateur))
        .route("/api/utilisateurs/{id}", patch(reglages::modifier_utilisateur).delete(reglages::supprimer_utilisateur))
        .route("/api/activite", get(reglages::activite))
        .route("/api/archives", get(reglages::archives))
        .route("/api/archives/verification", post(reglages::verifier_archives))
        .layer(DefaultBodyLimit::max(64 * 1024));
    Router::new()
        .merge(api)
        .route("/r/{jeton}", get(reponse::page).post(reponse::repondre))
        .route("/installation/agent-linux.sh", get(installation::linux))
        .route("/installation/agent-windows.ps1", get(installation::windows))
        .route("/installation/nexlog-agent.service", get(installation::unite))
        .route("/installation/paquets/{nom}", get(installation::paquet))
        .route("/autorite.pem", get(installation::autorite))
        .fallback(fichier)
        .layer(middleware::from_fn(protections))
        .with_state(etat)
}

/// En-têtes de sécurité et protection contre les requêtes venues d'autres sites.
async fn protections(req: Request, suite: Next) -> Response {
    let api = req.uri().path().starts_with("/api/");
    let lecture = matches!(*req.method(), Method::GET | Method::HEAD);
    // Un autre site ne peut pas ajouter cet en-tête sans l'accord du navigateur.
    if api && !lecture && !req.headers().contains_key("x-nexlog") {
        return Echec(StatusCode::FORBIDDEN, "Requête refusée.".into()).into_response();
    }
    let mut r = suite.run(req).await;
    let h = r.headers_mut();
    let mut mettre = |c: header::HeaderName, v: &'static str| {
        h.entry(c).or_insert(HeaderValue::from_static(v));
    };
    mettre(
        header::CONTENT_SECURITY_POLICY,
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    );
    mettre(header::X_CONTENT_TYPE_OPTIONS, "nosniff");
    mettre(header::X_FRAME_OPTIONS, "DENY");
    mettre(header::REFERRER_POLICY, "no-referrer");
    if api {
        mettre(header::CACHE_CONTROL, "no-store");
    }
    r
}

fn type_mime(nom: &str) -> &'static str {
    match nom.rsplit('.').next().unwrap_or("") {
        "html" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" => "text/javascript; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "woff2" => "font/woff2",
        "json" | "webmanifest" => "application/json",
        _ => "text/plain; charset=utf-8",
    }
}

pub fn fichier_integre(nom: &str) -> Option<Vec<u8>> {
    let (_, gz, _) = FICHIERS.iter().find(|(n, _, _)| *n == nom)?;
    nexlog_commun::decompresser(gz, 4 * 1024 * 1024).ok()
}

/// Sert un fichier intégré, déjà compressé. Toute autre adresse renvoie la page
/// principale, qui affichera le bon écran.
async fn fichier(uri: Uri, h: HeaderMap, State(_): State<Arc<Etat>>) -> Response {
    let chemin = uri.path().trim_start_matches('/');
    if chemin.starts_with("api/") {
        return Echec::absent().into_response();
    }
    let trouve = FICHIERS.iter().find(|(n, _, _)| *n == chemin && !n.starts_with("installation/"));
    let (nom, gz, version) = match trouve.or_else(|| {
        (!chemin.contains('.')).then(|| FICHIERS.iter().find(|(n, _, _)| *n == "index.html")).flatten()
    }) {
        Some(f) => *f,
        None => return (StatusCode::NOT_FOUND, "introuvable").into_response(),
    };
    let etiquette = format!("\"{version:x}\"");
    if h.get(header::IF_NONE_MATCH).and_then(|v| v.to_str().ok()) == Some(etiquette.as_str()) {
        return StatusCode::NOT_MODIFIED.into_response();
    }
    let compresse = h.get(header::ACCEPT_ENCODING).and_then(|v| v.to_str().ok()).map(|v| v.contains("gzip")).unwrap_or(false);
    let mut r = if compresse {
        let mut r = gz.into_response();
        r.headers_mut().insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        r
    } else {
        nexlog_commun::decompresser(gz, 4 * 1024 * 1024).unwrap_or_default().into_response()
    };
    let e = r.headers_mut();
    e.insert(header::CONTENT_TYPE, HeaderValue::from_static(type_mime(nom)));
    e.insert(header::VARY, HeaderValue::from_static("accept-encoding"));
    if let Ok(v) = HeaderValue::from_str(&etiquette) {
        e.insert(header::ETAG, v);
    }
    // Toujours revérifier : une mise à jour du serveur s'affiche aussitôt.
    let cache = if nom.starts_with("polices/") { "public, max-age=2592000" } else { "no-cache" };
    e.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
    r
}
