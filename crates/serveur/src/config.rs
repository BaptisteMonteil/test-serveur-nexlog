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
