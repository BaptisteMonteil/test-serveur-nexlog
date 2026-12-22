//! Écoute réseau : un port pour les agents (TLS 1.3, certificat client), un
//! port pour l'interface (TLS 1.2 ou 1.3), séparés pour pouvoir être filtrés
//! différemment par un pare-feu.

use crate::etat::Etat;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::IntoResponse;
use axum::Router;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use nexlog_commun::{hexa, sha256};
use rustls::server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier};
use rustls::sign::CertifiedKey;
use rustls::{RootCertStore, ServerConfig};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;

/// Algorithmes de chiffrement. `ring` est déconseillé par rustls au seul motif
/// qu'il n'offre pas (encore) d'échange de clés post-quantique ; en échange, il
/// est deux fois plus léger et se compile partout. À changer ici le jour venu.
#[allow(deprecated)]
pub fn fournisseur() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

/// Qui parle : ajouté à chaque requête.
#[derive(Clone, Debug)]
pub struct Pair {
    pub ip: IpAddr,
    /// Empreinte du certificat présenté (agents seulement).
    pub certificat: Option<Arc<str>>,
}

/// Certificat remplaçable sans redémarrer le serveur.
#[derive(Debug)]
pub struct Certificat(RwLock<Arc<CertifiedKey>>);

impl ResolvesServerCert for Certificat {
    fn resolve(&self, _: ClientHello) -> Option<Arc<CertifiedKey>> {
        Some(self.0.read().unwrap_or_else(|e| e.into_inner()).clone())
    }
}

type Paire = (Vec<rustls::pki_types::CertificateDer<'static>>, rustls::pki_types::PrivateKeyDer<'static>);

fn cle_certifiee((chaine, cle): Paire) -> Result<Arc<CertifiedKey>, String> {
    let f = fournisseur();
    CertifiedKey::from_der(chaine, cle, &f).map(Arc::new).map_err(|e| format!("certificat inutilisable : {e}"))
}

impl Certificat {
    pub fn nouveau(p: Paire) -> Result<Arc<Certificat>, String> {
        Ok(Arc::new(Certificat(RwLock::new(cle_certifiee(p)?))))
    }
    pub fn remplacer(&self, p: Paire) -> Result<(), String> {
        *self.0.write().unwrap_or_else(|e| e.into_inner()) = cle_certifiee(p)?;
        Ok(())
    }
}

pub fn tls_agents(etat: &Etat, cert: Arc<Certificat>) -> Result<Arc<ServerConfig>, String> {
    let mut racines = RootCertStore::empty();
    racines.add(etat.pki.autorite.clone()).map_err(|e| e.to_string())?;
    let f = Arc::new(fournisseur());
    // Sans certificat, une machine ne peut appeler que l'enrôlement.
    let v = WebPkiClientVerifier::builder_with_provider(Arc::new(racines), f.clone())
        .allow_unauthenticated()
        .build()
        .map_err(|e| e.to_string())?;
    let mut c = ServerConfig::builder_with_provider(f)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .with_client_cert_verifier(v)
        .with_cert_resolver(cert);
    c.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(c))
}

pub fn tls_web(cert: Arc<Certificat>) -> Result<Arc<ServerConfig>, String> {
    let mut c = ServerConfig::builder_with_provider(Arc::new(fournisseur()))
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_cert_resolver(cert);
    c.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(c))
}

pub async fn ecouter(adresse: &str) -> Result<TcpListener, String> {
    TcpListener::bind(adresse).await.map_err(|e| {
        let aide = match e.kind() {
            std::io::ErrorKind::AddrInUse => " (un autre programme utilise déjà ce port)",
            std::io::ErrorKind::PermissionDenied => " (droits insuffisants pour ce port : utiliser le service fourni, ou un port au-dessus de 1024)",
            _ => "",
        };
        format!("écoute sur {adresse} impossible : {e}{aide}")
    })
}

/// Bornes d'un port : aucun client ne doit pouvoir monopoliser le serveur.
#[derive(Clone, Copy)]
pub struct Limites {
    pub connexions: usize,
    /// Connexions simultanées d'une même adresse.
    pub par_adresse: usize,
    pub inactivite: Duration,
    /// Temps pour recevoir une requête entière et y répondre.
    pub requete: Duration,
}

/// Compte les connexions ouvertes par adresse, et rend la place en se fermant.
struct Place(Arc<Mutex<HashMap<IpAddr, usize>>>, IpAddr);

impl Place {
    fn prendre(comptes: &Arc<Mutex<HashMap<IpAddr, usize>>>, ip: IpAddr, max: usize) -> Option<Place> {
        let mut m = comptes.lock().unwrap_or_else(|e| e.into_inner());
        let n = m.entry(ip).or_default();
        (*n < max).then(|| {
            *n += 1;
            Place(comptes.clone(), ip)
        })
    }
}
impl Drop for Place {
    fn drop(&mut self) {
        let mut m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = m.get_mut(&self.1) {
            *n -= 1;
            if *n == 0 {
                m.remove(&self.1);
            }
        }
    }
}

/// Sert un routeur sur un port, dans ces limites.
pub async fn servir(ecoute: TcpListener, tls: Arc<ServerConfig>, routes: Router, l: Limites) {
    let accepteur = TlsAcceptor::from(tls);
    let places = Arc::new(Semaphore::new(l.connexions));
    let comptes = Arc::new(Mutex::new(HashMap::new()));
    // Un corps envoyé octet par octet ne doit pas retenir une connexion.
    let routes = routes.layer(axum::middleware::from_fn(move |r: Request, suite: Next| async move {
        match tokio::time::timeout(l.requete, suite.run(r)).await {
            Ok(r) => r,
            Err(_) => StatusCode::REQUEST_TIMEOUT.into_response(),
        }
    }));
    loop {
        let Ok(place) = places.clone().acquire_owned().await else { return };
        let (flux, adresse) = match ecoute.accept().await {
            Ok(x) => x,
            Err(_) => {
                // Trop de fichiers ouverts, connexion déjà rompue… : souffler.
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let Some(part) = Place::prendre(&comptes, adresse.ip(), l.par_adresse) else { continue };
        let (accepteur, routes) = (accepteur.clone(), routes.clone());
        tokio::spawn(async move {
            let _places = (place, part);
            let _ = une_connexion(flux, adresse, accepteur, routes, l.inactivite).await;
        });
    }
}

async fn une_connexion(flux: TcpStream, adresse: SocketAddr, accepteur: TlsAcceptor, routes: Router, inactivite: Duration) -> Option<()> {
    let _ = flux.set_nodelay(true);
    let tls = tokio::time::timeout(Duration::from_secs(10), accepteur.accept(flux)).await.ok()?.ok()?;
    let certificat = tls.get_ref().1.peer_certificates().and_then(|c| c.first()).map(|c| Arc::from(hexa(&sha256(c)).as_str()));
    let ip = match adresse.ip() {
        IpAddr::V6(a) => a.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(a)),
        a => a,
    };
    let service = routes.layer(axum::Extension(Pair { ip, certificat }));
    hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        // Délai pour recevoir l'en-tête suivant : borne aussi l'inactivité.
        .header_read_timeout(inactivite)
        .max_buf_size(64 * 1024)
        .serve_connection(TokioIo::new(tls), TowerToHyperService::new(service))
        .await
        .ok()
}

/// « http://192.168.1.10 » tapé sans le « s » : renvoyer vers la bonne adresse.
pub async fn rediriger(ecoute: TcpListener, port_web: u16) {
    let places = Arc::new(Semaphore::new(32));
    loop {
        let Ok(place) = places.clone().acquire_owned().await else { return };
        let Ok((mut f, _)) = ecoute.accept().await else {
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        tokio::spawn(async move {
            let _place = place;
            let mut t = [0u8; 2048];
            let n = match tokio::time::timeout(Duration::from_secs(5), f.read(&mut t)).await {
                Ok(Ok(n)) if n > 0 => n,
                _ => return,
            };
            let demande = String::from_utf8_lossy(&t[..n]);
            let hote = demande
                .lines()
                .find_map(|l| l.split_once(':').filter(|(c, _)| c.eq_ignore_ascii_case("host")).map(|(_, v)| v.trim().to_string()))
                .unwrap_or_default();
            // N'accepter qu'un nom d'hôte simple : pas d'injection d'en-tête.
            let hote = hote.strip_suffix(":80").unwrap_or(&hote).to_string();
            if hote.is_empty() || !hote.chars().all(|c| c.is_ascii_alphanumeric() || "-._[]:".contains(c)) {
                return;
            }
            let port = if port_web == 443 { String::new() } else { format!(":{port_web}") };
            let r = format!("HTTP/1.1 308 Permanent Redirect\r\nLocation: https://{hote}{port}/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            let _ = f.write_all(r.as_bytes()).await;
            let _ = f.shutdown().await;
        });
    }
}
