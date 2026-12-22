//! Connexion à la console : mots de passe, sessions, rôles et code à usage unique.

use super::Rep;
use crate::base::{journaliser, lire_reglage};
use crate::etat::{Echec, Etat};
use crate::reseau::Pair;
use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use argon2::{Algorithm, Argon2, Params, Version};
use axum::extract::{FromRequestParts, State};
use axum::http::request::Parts;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use nexlog_commun::{hexa, maintenant_ms, sha256};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;
use serde_json::json;
use std::sync::{Arc, OnceLock};

const MINUTE: i64 = 60_000;
const INACTIVITE: i64 = 12 * 60 * MINUTE;
const DUREE_MAX: i64 = 7 * 24 * 60 * MINUTE;
/// Le préfixe `__Host-` interdit au navigateur d'accepter ce cookie d'ailleurs que
/// de cette adresse, et en clair.
const COOKIE: &str = "__Host-nexlog";

// ───────────────────────────── Mots de passe ─────────────────────────────

/// Réglage recommandé par l'OWASP : 19 Mio, 2 passes. Ralentit les essais en
/// masse sans peser sur un mini-PC.
fn argon() -> Argon2<'static> {
    Argon2::new(Algorithm::Argon2id, Version::V0x13, Params::new(19_456, 2, 1, None).unwrap_or_default())
}

pub fn hacher(mdp: &str) -> Result<String, Echec> {
    argon().hash_password(mdp.as_bytes()).map(|h| h.to_string()).map_err(|_| Echec::interne())
}

fn verifier(mdp: &str, hache: &str) -> bool {
    PasswordHash::new(hache).map(|h| argon().verify_password(mdp.as_bytes(), &h).is_ok()).unwrap_or(false)
}

/// Longueur d'abord : plus utile que des règles de majuscules et de chiffres.
pub fn mdp_acceptable(mdp: &str, identifiant: &str) -> Result<(), Echec> {
    if mdp.chars().count() < 12 {
        return Err(Echec::refus("Choisissez un mot de passe d'au moins 12 caractères. Une phrase courte convient très bien."));
    }
    if mdp.len() > 200 {
        return Err(Echec::refus("Ce mot de passe est trop long."));
    }
    let bas = mdp.to_lowercase();
    let mut lettres: Vec<char> = bas.chars().collect();
    lettres.sort_unstable();
    lettres.dedup();
    if lettres.len() < 5 || (!identifiant.is_empty() && bas.contains(&identifiant.to_lowercase())) || bas.contains("motdepasse") || bas.contains("password") || bas.contains("azerty") || bas.contains("123456") {
        return Err(Echec::refus("Ce mot de passe est trop facile à deviner. Choisissez plusieurs mots sans rapport entre eux."));
    }
    Ok(())
}

// ───────────────────────────── Code à usage unique (TOTP, RFC 6238) ─────────────────────────────

const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

fn base32(o: &[u8]) -> String {
    let (mut r, mut tampon, mut bits) = (String::new(), 0u32, 0);
    for b in o {
        tampon = (tampon << 8) | *b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            r.push(B32[((tampon >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        r.push(B32[((tampon << (5 - bits)) & 31) as usize] as char);
    }
    r
}

fn depuis_base32(s: &str) -> Vec<u8> {
    let (mut r, mut tampon, mut bits) = (vec![], 0u32, 0);
    for c in s.bytes() {
        let Some(v) = B32.iter().position(|x| *x == c) else { continue };
        tampon = (tampon << 5) | v as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            r.push((tampon >> bits) as u8);
        }
    }
    r
}

fn code_totp(secret: &[u8], pas: i64) -> String {
    let k = ring::hmac::Key::new(ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret);
    let h = ring::hmac::sign(&k, &pas.to_be_bytes());
    let h = h.as_ref();
    let d = (h[19] & 15) as usize;
    let n = u32::from_be_bytes([h[d] & 0x7f, h[d + 1], h[d + 2], h[d + 3]]) % 1_000_000;
    format!("{n:06}")
}

/// Renvoie le pas utilisé. Un code déjà servi est refusé.
fn verifier_totp(secret: &str, code: &str, dernier: i64) -> Option<i64> {
    let s = depuis_base32(secret);
    let maintenant = maintenant_ms() / 30_000;
    let code: String = code.chars().filter(|c| c.is_ascii_digit()).collect();
    (maintenant - 1..=maintenant + 1).find(|p| *p > dernier && code_totp(&s, *p) == code)
}

// ───────────────────────────── Utilisateur connecté ─────────────────────────────

#[derive(Clone, Debug)]
pub struct Utilisateur {
    pub id: i64,
    pub identifiant: String,
    pub nom: String,
    pub role: String,
    pub ip: String,
    session: String,
}

impl Utilisateur {
    pub fn est_admin(&self) -> bool {
        self.role == "admin"
    }
    /// Réservé aux administrateurs.
    pub fn admin(&self) -> Result<(), Echec> {
        if self.est_admin() {
            Ok(())
        } else {
            Err(Echec(StatusCode::FORBIDDEN, "Seul un administrateur peut faire cela.".into()))
        }
    }
    /// Traitement des alertes : administrateur ou prestataire.
    pub fn technicien(&self) -> Result<(), Echec> {
        if self.role != "lecteur" {
            Ok(())
        } else {
            Err(Echec(StatusCode::FORBIDDEN, "Votre compte permet de consulter, pas de modifier.".into()))
        }
    }
}

fn jeton_du_cookie(h: &HeaderMap) -> Option<String> {
    h.get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|c| c.trim().strip_prefix(COOKIE)?.strip_prefix('=').map(String::from))
        .filter(|j| j.len() == 64)
}

impl FromRequestParts<Arc<Etat>> for Utilisateur {
    type Rejection = Echec;
    async fn from_request_parts(p: &mut Parts, etat: &Arc<Etat>) -> Result<Self, Echec> {
        let non = || Echec(StatusCode::UNAUTHORIZED, "Votre session est terminée. Reconnectez-vous.".into());
        let jeton = jeton_du_cookie(&p.headers).ok_or_else(non)?;
        let ip = p.extensions.get::<Pair>().map(|p| p.ip.to_string()).unwrap_or_default();
        etat.base(move |c| {
            let e = hexa(&sha256(jeton.as_bytes()));
            let t = maintenant_ms();
            let u = c
                .query_row(
                    "SELECT u.id,u.identifiant,u.nom,u.role,s.vu,s.cree FROM sessions s JOIN utilisateurs u ON u.id=s.utilisateur WHERE s.empreinte=?1",
                    [&e],
                    |l| Ok((l.get::<_, i64>(0)?, l.get(1)?, l.get(2)?, l.get(3)?, l.get::<_, i64>(4)?, l.get::<_, i64>(5)?)),
                )
                .optional()?
                .filter(|u| t - u.4 < INACTIVITE && t - u.5 < DUREE_MAX)
                .ok_or_else(|| Echec(StatusCode::UNAUTHORIZED, "Votre session est terminée. Reconnectez-vous.".into()))?;
            if t - u.4 > 5 * MINUTE {
                c.execute("UPDATE sessions SET vu=?2 WHERE empreinte=?1", params![e, t])?;
            }
            Ok(Utilisateur { id: u.0, identifiant: u.1, nom: u.2, role: u.3, ip, session: e })
        })
        .await
    }
}

fn cookie(valeur: &str, duree_s: i64) -> String {
    format!("{COOKIE}={valeur}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age={duree_s}")
}

fn ouvrir_session(c: &Connection, utilisateur: i64, ip: &str) -> Result<String, Echec> {
    let mut o = [0u8; 32];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut o).map_err(|_| Echec::interne())?;
    let jeton = hexa(&o);
    let t = maintenant_ms();
    c.execute("DELETE FROM sessions WHERE vu<?1 OR cree<?2", [t - INACTIVITE, t - DUREE_MAX])?;
    // Seule l'empreinte est stockée : lire la base ne permet pas de se connecter.
    c.execute(
        "INSERT INTO sessions(empreinte,utilisateur,cree,vu,ip) VALUES(?1,?2,?3,?3,?4)",
        params![hexa(&sha256(jeton.as_bytes())), utilisateur, t, ip],
    )?;
    c.execute("UPDATE utilisateurs SET vu=?2 WHERE id=?1", [utilisateur, t])?;
    Ok(jeton)
}

pub fn reponse_connectee(c: &Connection, id: i64, ip: &str) -> Result<Response, Echec> {
    let jeton = ouvrir_session(c, id, ip)?;
    let mut r = Json(json!({ "ok": true })).into_response();
    r.headers_mut().insert(header::SET_COOKIE, cookie(&jeton, DUREE_MAX / 1000).parse().map_err(|_| Echec::interne())?);
    Ok(r)
}

// ───────────────────────────── Points d'entrée ─────────────────────────────

pub async fn accueil(State(e): State<Arc<Etat>>) -> Rep {
    e.base(|c| {
        // Ni le nom de l'entreprise ni la version : cette page est visible de tous.
        let n: i64 = c.query_row("SELECT COUNT(*) FROM utilisateurs", [], |l| l.get(0))?;
        Ok(Json(json!({ "initialise": n > 0 })))
    })
    .await
}

#[derive(Deserialize)]
pub struct Identifiants {
    identifiant: String,
    mot_de_passe: String,
    #[serde(default)]
    code: String,
}

pub async fn connexion(State(e): State<Arc<Etat>>, Extension(p): Extension<Pair>, Json(d): Json<Identifiants>) -> Result<Response, Echec> {
    let ip = p.ip.to_string();
    let cle = format!("console {ip}");
    if e.trop_d_essais(&cle, 10, 10 * MINUTE) {
        return Err(Echec(StatusCode::TOO_MANY_REQUESTS, "Trop d'essais. Patientez 10 minutes avant de recommencer.".into()));
    }
    let identifiant = d.identifiant.trim().chars().take(80).collect::<String>();
    let (id2, ip2) = (identifiant.clone(), ip.clone());
    let r = e
        .base(move |c| {
            let u: Option<(i64, String, String, i64)> = c
                .query_row("SELECT id,mdp,totp,totp_pas FROM utilisateurs WHERE identifiant=?1", [&id2], |l| Ok((l.get(0)?, l.get(1)?, l.get(2)?, l.get(3)?)))
                .optional()?;
            // Même durée que le compte existe ou non : ne pas révéler les noms valides.
            static LEURRE: OnceLock<String> = OnceLock::new();
            let leurre = LEURRE.get_or_init(|| hacher("compte absent").unwrap_or_default());
            let bon = verifier(&d.mot_de_passe, u.as_ref().map(|u| u.1.as_str()).unwrap_or(leurre));
            let Some((id, _, totp, dernier)) = u.filter(|_| bon) else {
                return Ok(Err("Identifiant ou mot de passe incorrect."));
            };
            if !totp.is_empty() {
                if d.code.trim().is_empty() {
                    return Ok(Err("code"));
                }
                match verifier_totp(&totp, &d.code, dernier) {
                    Some(p) => {
                        c.execute("UPDATE utilisateurs SET totp_pas=?2 WHERE id=?1", [id, p])?;
                    }
                    None => return Ok(Err("Ce code n'est pas valable. Attendez le suivant et recommencez.")),
                }
            }
            journaliser(c, &id2, &ip2, "Connexion", "");
            Ok(Ok(reponse_connectee(c, id, &ip2)?))
        })
        .await?;
    match r {
        Ok(rep) => {
            e.oublier_essais(&cle);
            e.signaler("console_ok", vec![("compte", identifiant), ("ip", ip)]);
            Ok(rep)
        }
        // Mot de passe correct, il manque le code : ce n'est pas un échec.
        Err("code") => Ok((StatusCode::OK, Json(json!({ "ok": false, "code_requis": true }))).into_response()),
        Err(m) => {
            e.noter_essai(&cle);
            e.signaler("console_echec", vec![("compte", identifiant), ("ip", ip)]);
            Err(Echec(StatusCode::UNAUTHORIZED, m.into()))
        }
    }
}

pub async fn deconnexion(State(e): State<Arc<Etat>>, h: HeaderMap) -> Result<Response, Echec> {
    if let Some(j) = jeton_du_cookie(&h) {
        e.base(move |c| {
            c.execute("DELETE FROM sessions WHERE empreinte=?1", [hexa(&sha256(j.as_bytes()))])?;
            Ok(())
        })
        .await?;
    }
    let mut r = Json(json!({ "ok": true })).into_response();
    r.headers_mut().insert(header::SET_COOKIE, cookie("", 0).parse().map_err(|_| Echec::interne())?);
    Ok(r)
}

pub async fn moi(State(e): State<Arc<Etat>>, u: Utilisateur) -> Rep {
    e.base(move |c| {
        let totp: String = c.query_row("SELECT totp FROM utilisateurs WHERE id=?1", [u.id], |l| l.get(0))?;
        Ok(Json(json!({
            "id": u.id, "identifiant": u.identifiant, "nom": u.nom, "role": u.role, "double_authentification": !totp.is_empty(),
            "entreprise": lire_reglage(c, "entreprise").unwrap_or_default(),
            "version": env!("CARGO_PKG_VERSION"),
        })))
    })
    .await
}

#[derive(Deserialize)]
pub struct ChangementMdp {
    actuel: String,
    nouveau: String,
}

pub async fn changer_mdp(State(e): State<Arc<Etat>>, u: Utilisateur, Json(d): Json<ChangementMdp>) -> Rep {
    mdp_acceptable(&d.nouveau, &u.identifiant)?;
    let cle = format!("mdp {}", u.id);
    if e.trop_d_essais(&cle, 8, 10 * MINUTE) {
        return Err(Echec(StatusCode::TOO_MANY_REQUESTS, "Trop d'essais. Patientez 10 minutes.".into()));
    }
    e.noter_essai(&cle);
    let r = e
        .base(move |c| {
            let h: String = c.query_row("SELECT mdp FROM utilisateurs WHERE id=?1", [u.id], |l| l.get(0))?;
            if !verifier(&d.actuel, &h) {
                return Err(Echec::refus("Le mot de passe actuel n'est pas le bon."));
            }
            c.execute("UPDATE utilisateurs SET mdp=?2 WHERE id=?1", params![u.id, hacher(&d.nouveau)?])?;
            // Ferme les autres sessions ouvertes avec l'ancien mot de passe.
            c.execute("DELETE FROM sessions WHERE utilisateur=?1 AND empreinte<>?2", params![u.id, u.session])?;
            journaliser(c, &u.identifiant, &u.ip, "Mot de passe changé", "");
            Ok(Json(json!({ "ok": true })))
        })
        .await?;
    e.oublier_essais(&cle);
    Ok(r)
}

/// Prépare un secret et son QR code. Rien n'est actif avant le premier code valide.
pub async fn preparer_totp(u: Utilisateur) -> Rep {
    let mut o = [0u8; 20];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut o).map_err(|_| Echec::interne())?;
    let secret = base32(&o);
    let lien = format!("otpauth://totp/Nexlog:{}?secret={secret}&issuer=Nexlog", u.identifiant.replace(|c: char| !c.is_ascii_alphanumeric(), "_"));
    let q = qrcodegen::QrCode::encode_text(&lien, qrcodegen::QrCodeEcc::Medium).map_err(|_| Echec::interne())?;
    let mut d = String::new();
    for y in 0..q.size() {
        for x in 0..q.size() {
            if q.get_module(x, y) {
                d.push_str(&format!("M{x} {y}h1v1h-1z"));
            }
        }
    }
    Ok(Json(json!({ "secret": secret, "taille": q.size(), "dessin": d })))
}

#[derive(Deserialize)]
pub struct ActivationTotp {
    secret: String,
    code: String,
}

pub async fn activer_totp(State(e): State<Arc<Etat>>, u: Utilisateur, Json(d): Json<ActivationTotp>) -> Rep {
    if depuis_base32(&d.secret).len() < 16 {
        return Err(Echec::refus("Recommencez la préparation du code."));
    }
    let Some(p) = verifier_totp(&d.secret, &d.code, 0) else {
        return Err(Echec::refus("Ce code n'est pas valable. Vérifiez l'heure de votre téléphone et recommencez."));
    };
    e.base(move |c| {
        c.execute("UPDATE utilisateurs SET totp=?2, totp_pas=?3 WHERE id=?1", params![u.id, d.secret, p])?;
        journaliser(c, &u.identifiant, &u.ip, "Double authentification activée", "");
        Ok(Json(json!({ "ok": true })))
    })
    .await
}

#[derive(Deserialize)]
pub struct Confirmation {
    mot_de_passe: String,
}

pub async fn retirer_totp(State(e): State<Arc<Etat>>, u: Utilisateur, Json(d): Json<Confirmation>) -> Rep {
    let cle = format!("mdp {}", u.id);
    if e.trop_d_essais(&cle, 8, 10 * MINUTE) {
        return Err(Echec(StatusCode::TOO_MANY_REQUESTS, "Trop d'essais. Patientez 10 minutes.".into()));
    }
    e.noter_essai(&cle);
    e.base(move |c| {
        let h: String = c.query_row("SELECT mdp FROM utilisateurs WHERE id=?1", [u.id], |l| l.get(0))?;
        if !verifier(&d.mot_de_passe, &h) {
            return Err(Echec::refus("Le mot de passe n'est pas le bon."));
        }
        c.execute("UPDATE utilisateurs SET totp='', totp_pas=0 WHERE id=?1", [u.id])?;
        journaliser(c, &u.identifiant, &u.ip, "Double authentification retirée", "");
        Ok(Json(json!({ "ok": true })))
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn totp_vecteurs_rfc6238() {
        // Annexe B de la RFC 6238 (SHA-1, 8 chiffres ; ici les 6 derniers).
        let s = b"12345678901234567890";
        for (t, attendu) in [(59, "287082"), (1111111109, "081804"), (1111111111, "050471"), (1234567890, "005924"), (2000000000, "279037")] {
            assert_eq!(code_totp(s, t / 30), attendu);
        }
        assert_eq!(depuis_base32(&base32(s)), s);
    }

    #[test]
    fn code_utilisable_une_seule_fois() {
        let s = base32(b"12345678901234567890");
        let pas = maintenant_ms() / 30_000;
        let code = code_totp(b"12345678901234567890", pas);
        let p = verifier_totp(&s, &code, 0).unwrap();
        assert!(verifier_totp(&s, &code, p).is_none());
    }

    #[test]
    fn mots_de_passe() {
        let h = hacher("cheval violet pile agrafe").unwrap();
        assert!(h.starts_with("$argon2id$"));
        assert!(verifier("cheval violet pile agrafe", &h));
        assert!(!verifier("cheval violet pile agrafes", &h));
        assert!(mdp_acceptable("court", "").is_err());
        assert!(mdp_acceptable("aaaaaaaaaaaaaaaa", "").is_err());
        assert!(mdp_acceptable("baptiste-2026-ok", "baptiste").is_err());
        assert!(mdp_acceptable("cheval violet pile", "baptiste").is_ok());
    }
}
