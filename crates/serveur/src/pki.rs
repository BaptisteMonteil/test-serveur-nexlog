//! L'autorité de certification de Nexlog. Chaque installation a la sienne :
//! elle signe le certificat du serveur et celui de chaque agent (TLS mutuel).

use crate::config::{adresses_locales, nom_machine, Config};
use nexlog_commun::{hexa, maintenant_ms, sha256, NOM_TLS};
use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, SanType, SerialNumber,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::io::Write;
use std::path::Path;

const JOUR: i64 = 86_400_000;
/// Un agent renouvelle son certificat bien avant la fin.
pub const DUREE_AGENT: i64 = 365 * JOUR;
pub const DUREE_SERVEUR: i64 = 397 * JOUR;

pub struct Pki {
    pub autorite: CertificateDer<'static>,
    pub autorite_pem: String,
    /// Empreinte à donner aux agents : elle garantit qu'ils parlent au bon serveur.
    pub empreinte: String,
    emetteur: Issuer<'static, KeyPair>,
}

fn date(ms: i64) -> time::OffsetDateTime {
    time::OffsetDateTime::from_unix_timestamp(ms / 1000).unwrap_or(time::OffsetDateTime::UNIX_EPOCH)
}

/// Écrit un secret lisible par le seul compte du serveur.
pub fn ecrire_prive(chemin: &Path, contenu: &[u8]) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new().create(true).write(true).truncate(true).mode(0o600).open(chemin)?;
    f.write_all(contenu)?;
    f.sync_all()
}

fn serie() -> Result<SerialNumber, String> {
    let mut o = [0u8; 16];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut o).map_err(|_| "générateur aléatoire indisponible")?;
    o[0] &= 0x7f;
    Ok(SerialNumber::from_slice(&o))
}

impl Pki {
    pub fn ouvrir(dossier: &Path) -> Result<Pki, String> {
        let err = |e: std::io::Error| format!("certificats : {e}");
        std::fs::create_dir_all(dossier).map_err(err)?;
        let (cert, cle) = (dossier.join("autorite.pem"), dossier.join("autorite.cle"));
        if !cert.exists() || !cle.exists() {
            let mut p = CertificateParams::default();
            let mut n = DistinguishedName::new();
            n.push(DnType::CommonName, format!("Nexlog {}", nom_machine()));
            n.push(DnType::OrganizationName, "Nexlog");
            p.distinguished_name = n;
            p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
            p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
            p.not_before = date(maintenant_ms() - 2 * JOUR);
            p.not_after = date(maintenant_ms() + 20 * 365 * JOUR);
            p.serial_number = Some(serie()?);
            let k = KeyPair::generate().map_err(|e| e.to_string())?;
            let c = p.self_signed(&k).map_err(|e| e.to_string())?;
            ecrire_prive(&cle, k.serialize_pem().as_bytes()).map_err(err)?;
            std::fs::write(&cert, c.pem()).map_err(err)?;
        }
        let autorite_pem = std::fs::read_to_string(&cert).map_err(err)?;
        let k = KeyPair::from_pem(&std::fs::read_to_string(&cle).map_err(err)?).map_err(|e| e.to_string())?;
        let autorite = CertificateDer::from_pem_slice(autorite_pem.as_bytes()).map_err(|e| e.to_string())?;
        let emetteur = Issuer::from_ca_cert_pem(&autorite_pem, k).map_err(|e| e.to_string())?;
        Ok(Pki { empreinte: hexa(&sha256(&autorite)), autorite, autorite_pem, emetteur })
    }

    /// Certificat du serveur, recréé s'il va expirer ou si une adresse a changé.
    pub fn certificat_serveur(&self, dossier: &Path, config: &Config) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), String> {
        let (cert, cle, info) = (dossier.join("serveur.pem"), dossier.join("serveur.cle"), dossier.join("serveur.noms"));
        let mut noms: Vec<String> = vec![NOM_TLS.into(), "localhost".into(), nom_machine()];
        noms.extend(config.noms.iter().cloned());
        noms.extend(adresses_locales().iter().map(|a| a.to_string()));
        noms.push("127.0.0.1".into());
        noms.retain(|n| !n.is_empty());
        noms.dedup();
        let (expire, anciens) = std::fs::read_to_string(&info)
            .ok()
            .and_then(|t| t.split_once('\n').map(|(e, n)| (e.parse::<i64>().unwrap_or(0), n.to_string())))
            .unwrap_or_default();
        let voulus = noms.join(",");
        if !cert.exists() || !cle.exists() || anciens != voulus || expire - maintenant_ms() < 30 * JOUR {
            let mut p = CertificateParams::default();
            p.subject_alt_names = noms
                .iter()
                .filter_map(|n| match n.parse() {
                    Ok(ip) => Some(SanType::IpAddress(ip)),
                    Err(_) => n.as_str().try_into().ok().map(SanType::DnsName),
                })
                .collect();
            let mut n = DistinguishedName::new();
            n.push(DnType::CommonName, "Serveur Nexlog");
            p.distinguished_name = n;
            p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
            p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
            p.use_authority_key_identifier_extension = true;
            p.not_before = date(maintenant_ms() - 2 * JOUR);
            let expire = maintenant_ms() + DUREE_SERVEUR;
            p.not_after = date(expire);
            p.serial_number = Some(serie()?);
            let k = KeyPair::generate().map_err(|e| e.to_string())?;
            let c = p.signed_by(&k, &self.emetteur).map_err(|e| e.to_string())?;
            let err = |e: std::io::Error| format!("certificats : {e}");
            ecrire_prive(&cle, k.serialize_pem().as_bytes()).map_err(err)?;
            std::fs::write(&cert, c.pem()).map_err(err)?;
            std::fs::write(&info, format!("{expire}\n{voulus}")).map_err(err)?;
        }
        let c = CertificateDer::from_pem_file(&cert).map_err(|e| e.to_string())?;
        let k = PrivateKeyDer::from_pem_file(&cle).map_err(|e| e.to_string())?;
        Ok((vec![c, self.autorite.clone()], k))
    }

    /// Signe la demande d'un agent. Seule sa clé publique est reprise : le nom et
    /// les usages du certificat sont imposés par le serveur.
    /// Renvoie (certificat PEM, empreinte, date d'expiration).
    pub fn signer_agent(&self, csr_pem: &str, nom: &str) -> Result<(String, String, i64), String> {
        let mut csr = CertificateSigningRequestParams::from_pem(csr_pem).map_err(|_| "demande de certificat illisible")?;
        let expire = maintenant_ms() + DUREE_AGENT;
        let mut p = CertificateParams::default();
        let mut n = DistinguishedName::new();
        n.push(DnType::CommonName, format!("Agent Nexlog {nom}"));
        p.distinguished_name = n;
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        p.use_authority_key_identifier_extension = true;
        p.not_before = date(maintenant_ms() - 2 * JOUR);
        p.not_after = date(expire);
        p.serial_number = Some(serie()?);
        csr.params = p;
        let c = csr.signed_by(&self.emetteur).map_err(|e| e.to_string())?;
        Ok((c.pem(), hexa(&sha256(c.der())), expire))
    }
}

/// Certificat fourni par l'entreprise.
pub fn certificat_externe(cert: &Path, cle: &Path) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), String> {
    let c = CertificateDer::pem_file_iter(cert)
        .map_err(|e| format!("{} : {e}", cert.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("{} : {e}", cert.display()))?;
    let k = PrivateKeyDer::from_pem_file(cle).map_err(|e| format!("{} : {e}", cle.display()))?;
    Ok((c, k))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn autorite_serveur_et_agent() {
        let d = std::env::temp_dir().join(format!("nexlog-pki-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let p = Pki::ouvrir(&d).unwrap();
        let q = Pki::ouvrir(&d).unwrap();
        assert_eq!(p.empreinte, q.empreinte, "l'autorité est conservée d'un démarrage à l'autre");
        let config = Config::default();
        let (c1, _) = p.certificat_serveur(&d, &config).unwrap();
        let (c2, _) = p.certificat_serveur(&d, &config).unwrap();
        assert_eq!(c1, c2, "pas de nouveau certificat sans raison");
        let mut autre = config.clone();
        autre.noms.push("nexlog.exemple.fr".into());
        assert_ne!(p.certificat_serveur(&d, &autre).unwrap().0, c1, "un nouveau nom demande un nouveau certificat");

        let k = KeyPair::generate().unwrap();
        // Un agent malhonnête qui se dirait « serveur » n'obtient qu'un certificat d'agent.
        let mut demande = CertificateParams::new(vec![NOM_TLS.to_string()]).unwrap();
        demande.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let csr = demande.serialize_request(&k).unwrap().pem().unwrap();
        let (pem, empreinte, _) = p.signer_agent(&csr, "PC-1").unwrap();
        let der = CertificateDer::from_pem_slice(pem.as_bytes()).unwrap();
        assert_eq!(hexa(&sha256(&der)), empreinte);
        let mut racines = rustls::RootCertStore::empty();
        racines.add(p.autorite.clone()).unwrap();
        let v = rustls::client::WebPkiServerVerifier::builder_with_provider(racines.into(), std::sync::Arc::new(crate::reseau::fournisseur()))
            .build()
            .unwrap();
        use rustls::client::danger::ServerCertVerifier;
        let refus = v.verify_server_cert(&der, &[], &NOM_TLS.try_into().unwrap(), &[], rustls::pki_types::UnixTime::now());
        assert!(refus.is_err(), "un agent ne peut pas se faire passer pour le serveur");
        assert!(v.verify_server_cert(&c1[0], &[], &NOM_TLS.try_into().unwrap(), &[], rustls::pki_types::UnixTime::now()).is_ok());
        let _ = std::fs::remove_dir_all(&d);
    }
}
