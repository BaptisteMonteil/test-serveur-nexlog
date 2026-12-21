//! La liaison chiffrée avec le serveur : TLS 1.3, chacun vérifie l'autre.
//!
//! Un client HTTP minimal suffit (un seul serveur, trois requêtes) et évite
//! d'embarquer une bibliothèque entière.

use crate::config;
use nexlog_commun::{hexa, sha256, DemandeRenouvellement, ReponseEnrolement, NOM_TLS};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{WebPkiServerVerifier, Resumption};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, RootCertStore, SignatureScheme, StreamOwned};
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

/// `ring` : léger et compilable partout. Voir la note dans le serveur.
#[allow(deprecated)]
fn fournisseur() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

#[derive(Debug)]
pub enum Echec {
    /// Réseau coupé, serveur éteint ou occupé : réessayer plus tard.
    Passager(String),
    /// Le serveur a compris et refusé (code HTTP).
    Refus(u16, String),
}

impl std::fmt::Display for Echec {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Echec::Passager(m) => f.write_str(m),
            Echec::Refus(c, m) => write!(f, "refusé par le serveur ({c}) : {m}"),
        }
    }
}

type Flux = StreamOwned<ClientConnection, TcpStream>;

pub struct Liaison {
    adresse: String,
    tls: Arc<ClientConfig>,
    flux: Option<Flux>,
}

fn passager(e: impl std::fmt::Display) -> Echec {
    Echec::Passager(e.to_string().replace("unexpected error: ", ""))
}

/// Pendant l'enrôlement, l'agent ne connaît que l'empreinte de l'autorité,
/// donnée dans la commande d'installation. Il l'exige dans la chaîne présentée,
/// puis vérifie le certificat du serveur avec cette autorité.
#[derive(Debug)]
struct ParEmpreinte {
    attendue: String,
    f: Arc<CryptoProvider>,
}

impl ServerCertVerifier for ParEmpreinte {
    fn verify_server_cert(&self, serveur: &CertificateDer<'_>, chaine: &[CertificateDer<'_>], nom: &ServerName<'_>, ocsp: &[u8], t: UnixTime) -> Result<ServerCertVerified, rustls::Error> {
        let autorite = chaine
            .iter()
            .find(|c| hexa(&sha256(c)) == self.attendue)
            .ok_or_else(|| rustls::Error::General("l'empreinte du serveur ne correspond pas : ce n'est pas votre serveur Nexlog, ou la commande est trop ancienne".into()))?;
        let mut racines = RootCertStore::empty();
        racines.add(autorite.clone().into_owned())?;
        WebPkiServerVerifier::builder_with_provider(Arc::new(racines), self.f.clone())
            .build()
            .map_err(|e| rustls::Error::General(e.to_string()))?
            .verify_server_cert(serveur, &[], nom, ocsp, t)
    }
    fn verify_tls12_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.f.signature_verification_algorithms)
    }
    fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.f.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.f.signature_verification_algorithms.supported_schemes()
    }
}

fn base_tls(f: &Arc<CryptoProvider>) -> Result<rustls::ConfigBuilder<ClientConfig, rustls::WantsVerifier>, String> {
    ClientConfig::builder_with_provider(f.clone()).with_protocol_versions(&[&rustls::version::TLS13]).map_err(|e| e.to_string())
}

impl Liaison {
    pub fn pour_enrolement(adresse: &str, empreinte: &str) -> Result<Liaison, String> {
        let f = fournisseur();
        let v = ParEmpreinte { attendue: empreinte.to_ascii_lowercase(), f: f.clone() };
        let tls = base_tls(&f)?.dangerous().with_custom_certificate_verifier(Arc::new(v)).with_no_client_auth();
        Ok(Liaison { adresse: adresse.into(), tls: Arc::new(tls), flux: None })
    }

    /// Liaison normale : autorité, certificat et clé reçus à l'enrôlement.
    pub fn ouvrir(adresse: &str) -> Result<Liaison, String> {
        let d = config::dossier();
        let lire = |n: &str| std::fs::read(d.join(n)).map_err(|e| format!("{} : {e}", d.join(n).display()));
        let autorite = CertificateDer::from_pem_slice(&lire("autorite.pem")?).map_err(|e| e.to_string())?;
        // Clé et certificat dans un seul fichier : toujours cohérents entre eux.
        let identite = lire("identite.pem")?;
        let certificat = CertificateDer::from_pem_slice(&identite).map_err(|e| e.to_string())?;
        let cle = PrivateKeyDer::from_pem_slice(&identite).map_err(|e| e.to_string())?;
        let mut racines = RootCertStore::empty();
        racines.add(autorite).map_err(|e| e.to_string())?;
        let f = fournisseur();
        let mut tls = base_tls(&f)?.with_root_certificates(racines).with_client_auth_cert(vec![certificat], cle).map_err(|e| e.to_string())?;
        tls.resumption = Resumption::in_memory_sessions(2);
        Ok(Liaison { adresse: adresse.into(), tls: Arc::new(tls), flux: None })
    }

    fn connecter(&self) -> Result<Flux, Echec> {
        let mut derniere = "adresse introuvable".to_string();
        for a in self.adresse.to_socket_addrs().map_err(|e| Echec::Passager(format!("{} : {e}", self.adresse)))? {
            match TcpStream::connect_timeout(&a, Duration::from_secs(10)) {
                Ok(t) => {
                    let _ = t.set_nodelay(true);
                    // Le serveur répond « reçu » après écriture sur le disque.
                    t.set_read_timeout(Some(Duration::from_secs(75))).map_err(passager)?;
                    t.set_write_timeout(Some(Duration::from_secs(30))).map_err(passager)?;
                    let nom = ServerName::try_from(NOM_TLS).map_err(passager)?;
                    let c = ClientConnection::new(self.tls.clone(), nom).map_err(passager)?;
                    return Ok(StreamOwned::new(c, t));
                }
                Err(e) => derniere = e.to_string(),
            }
        }
        Err(Echec::Passager(format!("{} : {derniere}", self.adresse)))
    }

    /// Envoie une requête et renvoie le corps de la réponse.
    pub fn poster(&mut self, chemin: &str, genre: &str, corps: &[u8]) -> Result<Vec<u8>, Echec> {
        // Une connexion gardée ouverte a pu être coupée entre-temps : une seule
        // nouvelle tentative. Le serveur reconnaît un lot déjà reçu.
        if let Some(mut f) = self.flux.take() {
            if let Ok(r) = echange(&mut f, &self.adresse, chemin, genre, corps) {
                return self.conclure(f, r);
            }
        }
        let mut f = self.connecter()?;
        let r = echange(&mut f, &self.adresse, chemin, genre, corps)?;
        self.conclure(f, r)
    }

    fn conclure(&mut self, f: Flux, (code, corps, garder): (u16, Vec<u8>, bool)) -> Result<Vec<u8>, Echec> {
        if garder {
            self.flux = Some(f);
        }
        if code == 200 {
            return Ok(corps);
        }
        let m = serde_json::from_slice::<nexlog_commun::Erreur>(&corps).map(|e| e.erreur).unwrap_or_default();
        if code == 503 || code == 502 || code == 500 {
            Err(Echec::Passager(if m.is_empty() { format!("erreur {code}") } else { m }))
        } else {
            Err(Echec::Refus(code, m))
        }
    }

    pub fn fermer(&mut self) {
        if let Some(mut f) = self.flux.take() {
            f.conn.send_close_notify();
            let _ = f.flush();
        }
    }

    /// Remplace la clé et le certificat de l'agent avant leur expiration.
    pub fn renouveler(&mut self) -> Result<(), String> {
        let (cle, csr) = nouvelle_demande()?;
        let corps = serde_json::to_vec(&DemandeRenouvellement { csr }).map_err(|e| e.to_string())?;
        let r = self.poster("/agent/v1/renouvellement", "application/json", &corps).map_err(|e| e.to_string())?;
        let r: ReponseEnrolement = serde_json::from_slice(&r).map_err(|e| e.to_string())?;
        config::ecrire("identite.pem", format!("{cle}{}", r.certificat).as_bytes(), true).map_err(|e| e.to_string())?;
        *self = Liaison::ouvrir(&self.adresse)?;
        Ok(())
    }
}

/// Clé privée (PEM), créée sur place et jamais transmise, et demande de certificat.
pub fn nouvelle_demande() -> Result<(String, String), String> {
    let k = rcgen::KeyPair::generate().map_err(|e| e.to_string())?;
    let p = rcgen::CertificateParams::default();
    let csr = p.serialize_request(&k).and_then(|c| c.pem()).map_err(|e| e.to_string())?;
    Ok((k.serialize_pem(), csr))
}

fn echange<F: Read + Write>(f: &mut F, hote: &str, chemin: &str, genre: &str, corps: &[u8]) -> Result<(u16, Vec<u8>, bool), Echec> {
    let mut req = Vec::with_capacity(corps.len() + 200);
    let _ = write!(
        req,
        "POST {chemin} HTTP/1.1\r\nHost: {hote}\r\nUser-Agent: nexlog-agent/{}\r\nContent-Type: {genre}\r\nContent-Length: {}\r\n\r\n",
        env!("CARGO_PKG_VERSION"),
        corps.len()
    );
    req.extend_from_slice(corps);
    f.write_all(&req).and_then(|_| f.flush()).map_err(passager)?;
    lire_reponse(f)
}

fn lire_reponse<F: Read>(f: &mut F) -> Result<(u16, Vec<u8>, bool), Echec> {
    const ENTETE_MAX: usize = 16 * 1024;
    const CORPS_MAX: usize = 1024 * 1024;
    let mut t = Vec::with_capacity(512);
    let mut morceau = [0u8; 2048];
    let fin = loop {
        if let Some(i) = t.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        if t.len() > ENTETE_MAX {
            return Err(Echec::Passager("réponse illisible".into()));
        }
        match f.read(&mut morceau) {
            Ok(0) => return Err(Echec::Passager("connexion fermée par le serveur".into())),
            Ok(n) => t.extend_from_slice(&morceau[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(passager(e)),
        }
    };
    let entete = String::from_utf8_lossy(&t[..fin]).to_string();
    let mut lignes = entete.split("\r\n");
    let code: u16 = lignes.next().and_then(|l| l.split(' ').nth(1)).and_then(|c| c.parse().ok()).ok_or(Echec::Passager("réponse illisible".into()))?;
    let (mut taille, mut garder) = (0usize, true);
    for l in lignes {
        if let Some((c, v)) = l.split_once(':') {
            if c.eq_ignore_ascii_case("content-length") {
                taille = v.trim().parse().map_err(|_| Echec::Passager("réponse illisible".into()))?;
            } else if c.eq_ignore_ascii_case("connection") && v.trim().eq_ignore_ascii_case("close") {
                garder = false;
            }
        }
    }
    if taille > CORPS_MAX {
        return Err(Echec::Passager("réponse trop longue".into()));
    }
    let mut corps = t.split_off(fin);
    while corps.len() < taille {
        match f.read(&mut morceau) {
            Ok(0) => return Err(Echec::Passager("réponse incomplète".into())),
            Ok(n) => corps.extend_from_slice(&morceau[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(passager(e)),
        }
    }
    corps.truncate(taille);
    Ok((code, corps, garder))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reponse_http_en_morceaux() {
        struct Goutte(Vec<u8>, usize);
        impl Read for Goutte {
            fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
                if self.1 >= self.0.len() {
                    return Ok(0);
                }
                b[0] = self.0[self.1];
                self.1 += 1;
                Ok(1)
            }
        }
        let t = b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 5\r\nConnection: close\r\n\r\nhello".to_vec();
        let (c, b, g) = lire_reponse(&mut Goutte(t, 0)).unwrap();
        assert_eq!((c, b.as_slice(), g), (503, b"hello".as_slice(), false));
        assert!(lire_reponse(&mut Goutte(b"HTTP/1.1 200 OK\r\ncontent-length: 9\r\n\r\nabc".to_vec(), 0)).is_err());
        assert!(lire_reponse(&mut Goutte(b"bonjour".to_vec(), 0)).is_err());
    }

    #[test]
    fn demande_de_certificat() {
        let (cle, csr) = nouvelle_demande().unwrap();
        assert!(cle.contains("PRIVATE KEY") && csr.contains("CERTIFICATE REQUEST"));
    }
}
