//! Fichier de configuration du serveur. Il ne contient que ce qui est nécessaire
//! au démarrage : tout le reste se règle dans l'interface.

use serde::Deserialize;
use std::path::{Path, PathBuf};

#[derive(Deserialize, Clone, Debug)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Dossier de la base, des certificats et des archives.
    pub donnees: PathBuf,
    /// Règles ajoutées par l'équipe (fichiers .yml).
    pub regles: PathBuf,
    /// Noms ou adresses sous lesquels le serveur est joignable, en plus de ceux
    /// qu'il découvre tout seul.
    pub noms: Vec<String>,
    /// Programmes d'installation des agents, proposés au téléchargement.
    pub paquets: PathBuf,
    pub web: Web,
    pub agents: Agents,
}

#[derive(Deserialize, Clone, Debug)]
#[serde(default, deny_unknown_fields)]
pub struct Web {
    pub ecoute: String,
    /// Renvoie http:// vers https://. Vide pour désactiver.
    pub redirection: String,
    /// Certificat de l'entreprise, à la place de celui de Nexlog.
    pub certificat: Option<PathBuf>,
    pub cle: Option<PathBuf>,
}

#[derive(Deserialize, Clone, Debug)]
#[serde(default, deny_unknown_fields)]
pub struct Agents {
    pub ecoute: String,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            donnees: "/var/lib/nexlog".into(),
            regles: "/etc/nexlog/regles".into(),
            noms: vec![],
            paquets: "/usr/share/nexlog/agents".into(),
            web: Web::default(),
            agents: Agents::default(),
        }
    }
}
impl Default for Web {
    fn default() -> Self {
        Web { ecoute: "0.0.0.0:443".into(), redirection: "0.0.0.0:80".into(), certificat: None, cle: None }
    }
}
impl Default for Agents {
    fn default() -> Self {
        Agents { ecoute: "0.0.0.0:8443".into() }
    }
}

impl Config {
    /// Un fichier absent n'est pas une erreur : les valeurs par défaut suffisent.
    pub fn charger(chemin: &Path) -> Result<Config, String> {
        match std::fs::read_to_string(chemin) {
            Ok(t) => toml::from_str(&t).map_err(|e| format!("{} : {}", chemin.display(), e.message())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
            Err(e) => Err(format!("{} : {e}", chemin.display())),
        }
    }
    pub fn base(&self) -> PathBuf {
        self.donnees.join("nexlog.db")
    }
    pub fn port_web(&self) -> u16 {
        self.web.ecoute.rsplit(':').next().and_then(|p| p.parse().ok()).unwrap_or(443)
    }
    pub fn port_agents(&self) -> u16 {
        self.agents.ecoute.rsplit(':').next().and_then(|p| p.parse().ok()).unwrap_or(8443)
    }
}

/// Adresses IP de la machine, sans la boucle locale.
pub fn adresses_locales() -> Vec<std::net::IpAddr> {
    use std::net::IpAddr;
    let mut v: Vec<IpAddr> = vec![];
    // SAFETY : getifaddrs remplit une liste chaînée valide jusqu'à freeifaddrs.
    unsafe {
        let mut liste: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut liste) != 0 {
            return v;
        }
        let mut p = liste;
        while !p.is_null() {
            let a = (*p).ifa_addr;
            if !a.is_null() {
                match (*a).sa_family as i32 {
                    libc::AF_INET => {
                        let s = &*(a as *const libc::sockaddr_in);
                        v.push(IpAddr::V4(u32::from_be(s.sin_addr.s_addr).into()));
                    }
                    libc::AF_INET6 => {
                        let s = &*(a as *const libc::sockaddr_in6);
                        v.push(IpAddr::V6(s.sin6_addr.s6_addr.into()));
                    }
                    _ => {}
                }
            }
            p = (*p).ifa_next;
        }
        libc::freeifaddrs(liste);
    }
    v.retain(|a| match a {
        IpAddr::V4(a) => !a.is_loopback() && !a.is_link_local(),
        IpAddr::V6(a) => !a.is_loopback() && (a.segments()[0] & 0xffc0) != 0xfe80,
    });
    // IPv4 d'abord, et les adresses de ponts virtuels (Docker) en dernier.
    v.sort_by_key(|a| match a {
        IpAddr::V4(x) if x.octets()[0] == 172 && x.octets()[1] == 17 => 1,
        IpAddr::V4(_) => 0,
        IpAddr::V6(_) => 2,
    });
    v.dedup();
    v
}

pub fn nom_machine() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname").map(|s| s.trim().to_string()).unwrap_or_else(|_| "nexlog".into())
}
