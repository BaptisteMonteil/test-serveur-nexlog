//! Ce dont une nouvelle machine a besoin : scripts d'installation, programmes
//! et commandes à copier. Tout vient du serveur Nexlog, rien d'Internet.

use crate::etat::{Echec, Etat};
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use nexlog_commun::{hexa, sha256};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::CertificateDer;
use std::sync::{Arc, Mutex, Weak};

pub const PAQUETS: [&str; 3] = ["nexlog-agent-linux-x86_64", "nexlog-agent-linux-aarch64", "nexlog-agent-windows-x86_64.exe"];

pub fn disponibles(e: &Etat) -> Vec<&'static str> {
    PAQUETS.iter().copied().filter(|p| e.config.paquets.join(p).is_file()).collect()
}

/// Empreintes du certificat présenté sur le port web :
/// (clé publique en base64 pour curl, certificat entier en hexadécimal pour Windows).
fn empreintes(e: &Etat) -> Result<(String, String), Echec> {
    let chemin = e.config.web.certificat.clone().unwrap_or_else(|| e.config.donnees.join("certificats/serveur.pem"));
    let c = CertificateDer::from_pem_file(&chemin).map_err(|_| Echec::interne())?;
    let spki = webpki::EndEntityCert::try_from(&c).map_err(|_| Echec::interne())?.subject_public_key_info();
    Ok((base64::engine::general_purpose::STANDARD.encode(sha256(&spki)), hexa(&sha256(&c)).to_uppercase()))
}

fn sans_port(hote: &str) -> &str {
    match hote.rfind(':') {
        Some(i) if !hote.ends_with(']') && hote[i + 1..].chars().all(|c| c.is_ascii_digit()) && !hote[..i].contains(':') => &hote[..i],
        Some(i) if hote.starts_with('[') && hote[..i].ends_with(']') => &hote[..i],
        _ => hote,
    }
}

fn adresse_web(e: &Etat, hote: &str) -> String {
    let h = if hote.is_empty() {
        crate::systeme::adresses_locales().first().map(|a| a.to_string()).unwrap_or_else(|| "localhost".into())
    } else {
        sans_port(hote).to_string()
    };
    match e.config.port_web() {
        443 => format!("https://{h}"),
        p => format!("https://{h}:{p}"),
    }
}

pub fn commandes(e: &Etat, hote: &str, jeton: &str) -> Result<(String, String), Echec> {
    let web = adresse_web(e, hote);
    let (cle, cert) = empreintes(e)?;
    // Le certificat n'est pas reconnu par la machine, mais son empreinte est
    // vérifiée : la commande ne peut pas être détournée vers un autre serveur.
    let linux = format!("curl -fsSk --pinnedpubkey 'sha256//{cle}' {web}/installation/agent-linux.sh | sudo sh -s -- {jeton}");
    // PowerShell 7 ignore cette vérification d'empreinte : le dire clairement.
    let windows = format!(
        "if($PSVersionTable.PSVersion.Major -gt 5){{throw 'Ouvrez Windows PowerShell, pas PowerShell 7.'}};$jeton='{jeton}';$e='{cert}';[Net.ServicePointManager]::SecurityProtocol=3072;[Net.ServicePointManager]::ServerCertificateValidationCallback={{param($a,$c)([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($c.GetRawCertData()))-replace'-','')-eq$e}};iex((New-Object Net.WebClient).DownloadString('{web}/installation/agent-windows.ps1'))"
    );
    Ok((linux, windows))
}

fn script(e: &Etat, h: &HeaderMap, nom: &str) -> Response {
    let Some(t) = super::fichier_integre(nom) else { return Echec::absent().into_response() };
    let hote = h.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("");
    // Ces valeurs finissent dans un script lancé en administrateur : n'accepter
    // que des caractères d'adresse.
    if !hote.chars().all(|c| c.is_ascii_alphanumeric() || "-._[]:".contains(c)) {
        return Echec::refus("adresse invalide").into_response();
    }
    let web = adresse_web(e, hote);
    let agents = format!("{}:{}", web.trim_start_matches("https://").trim_end_matches(&format!(":{}", e.config.port_web())), e.config.port_agents());
    let Ok((cle, cert)) = empreintes(e) else { return Echec::interne().into_response() };
    // Windows PowerShell ne reconnaît l'UTF-8 qu'à cette marque de début de fichier.
    let marque = if nom.ends_with(".ps1") { "\u{feff}" } else { "" };
    let t = format!("{marque}{}", String::from_utf8_lossy(&t))
        .replace("@WEB@", &web)
        .replace("@AGENTS@", &agents)
        .replace("@AUTORITE@", &e.pki.empreinte)
        .replace("@CLE_WEB@", &cle)
        .replace("@CERT_WEB@", &cert)
        .replace("@VERSION@", env!("CARGO_PKG_VERSION"));
    ([(header::CONTENT_TYPE, "text/plain; charset=utf-8"), (header::CACHE_CONTROL, "no-store")], t).into_response()
}

pub async fn linux(State(e): State<Arc<Etat>>, h: HeaderMap) -> Response {
    script(&e, &h, "installation/agent-linux.sh")
}
pub async fn windows(State(e): State<Arc<Etat>>, h: HeaderMap) -> Response {
    script(&e, &h, "installation/agent-windows.ps1")
}

pub async fn unite() -> Response {
    match super::fichier_integre("installation/nexlog-agent.service") {
        Some(t) => ([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], t).into_response(),
        None => Echec::absent().into_response(),
    }
}

/// Lit un programme. Les téléchargements simultanés partagent le même exemplaire :
/// installer cinquante machines d'un coup ne coûte pas cinquante fois la mémoire.
fn charger(nom: &'static str, chemin: &std::path::Path) -> std::io::Result<Arc<[u8]>> {
    static EN_COURS: Mutex<Vec<(&str, Weak<[u8]>)>> = Mutex::new(vec![]);
    let mut v = EN_COURS.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(o) = v.iter().find(|x| x.0 == nom).and_then(|x| x.1.upgrade()) {
        return Ok(o);
    }
    let o: Arc<[u8]> = std::fs::read(chemin)?.into();
    v.retain(|x| x.0 != nom);
    v.push((nom, Arc::downgrade(&o)));
    Ok(o)
}

pub async fn paquet(State(e): State<Arc<Etat>>, Path(nom): Path<String>) -> Response {
    // Liste fermée : aucun autre fichier du serveur n'est accessible par ici.
    let Some(p) = PAQUETS.iter().find(|p| **p == nom) else { return Echec::absent().into_response() };
    let chemin = e.config.paquets.join(p);
    match tokio::task::spawn_blocking(move || charger(p, &chemin)).await {
        Ok(Ok(o)) => ([(header::CONTENT_TYPE, "application/octet-stream")], Bytes::from_owner(o)).into_response(),
        _ => (StatusCode::NOT_FOUND, "Ce programme n'est pas présent sur le serveur Nexlog.").into_response(),
    }
}

/// Autorité de Nexlog, à installer sur un poste pour ne plus voir l'avertissement
/// du navigateur.
pub async fn autorite(State(e): State<Arc<Etat>>) -> Response {
    (
        [(header::CONTENT_TYPE, "application/x-x509-ca-cert"), (header::CONTENT_DISPOSITION, "attachment; filename=\"nexlog-autorite.crt\"")],
        e.pki.autorite_pem.clone(),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::sans_port;
    #[test]
    fn hotes() {
        assert_eq!(sans_port("192.168.1.10:8444"), "192.168.1.10");
        assert_eq!(sans_port("nexlog.local"), "nexlog.local");
        assert_eq!(sans_port("[fd00::1]:443"), "[fd00::1]");
        assert_eq!(sans_port("[fd00::1]"), "[fd00::1]");
    }
}
