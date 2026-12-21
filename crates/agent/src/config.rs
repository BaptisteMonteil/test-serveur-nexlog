//! Emplacements et configuration de l'agent.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Adresse du serveur Nexlog, par exemple « 192.168.1.10:8443 ».
    pub serveur: String,
    /// Contrôle des fichiers sensibles et des programmes au démarrage.
    #[serde(default = "oui")]
    pub integrite: bool,
    /// Secondes entre deux contrôles d'intégrité.
    #[serde(default = "trente")]
    pub intervalle_integrite: u64,
    /// Linux : programmes supplémentaires à suivre dans le journal système.
    #[serde(default)]
    pub programmes: Vec<String>,
    /// Linux : fichiers texte supplémentaires à suivre.
    #[serde(default)]
    pub fichiers: Vec<PathBuf>,
}

fn oui() -> bool {
    true
}
fn trente() -> u64 {
    30
}

impl Config {
    pub fn nouvelle(serveur: String) -> Config {
        Config { serveur, integrite: true, intervalle_integrite: 30, programmes: vec![], fichiers: vec![] }
    }
}

/// Dossier de l'agent : configuration, certificat, position de lecture.
pub fn dossier() -> PathBuf {
    if let Some(d) = std::env::var_os("NEXLOG_AGENT_DOSSIER") {
        return d.into();
    }
    #[cfg(windows)]
    {
        let base = std::env::var_os("ProgramData").map(PathBuf::from).unwrap_or_else(|| "C:\\ProgramData".into());
        base.join("Nexlog").join("Agent")
    }
    #[cfg(not(windows))]
    {
        "/var/lib/nexlog-agent".into()
    }
}

pub fn charger() -> Result<Config, String> {
    let f = dossier().join("agent.toml");
    let t = std::fs::read_to_string(&f).map_err(|e| format!("{} : {e}. Cette machine est-elle enregistrée (nexlog-agent enroler) ?", f.display()))?;
    toml::from_str(&t).map_err(|e| format!("{} : {}", f.display(), e.message()))
}

/// Écrit un fichier en entier ou pas du tout : une coupure de courant ne laisse
/// jamais une moitié de fichier.
pub fn ecrire(nom: &str, contenu: &[u8], secret: bool) -> std::io::Result<()> {
    use std::io::Write;
    let d = dossier();
    std::fs::create_dir_all(&d)?;
    let (tmp, fin) = (d.join(format!("{nom}.tmp")), d.join(nom));
    let mut o = std::fs::OpenOptions::new();
    o.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(if secret { 0o600 } else { 0o640 });
    }
    #[cfg(not(unix))]
    let _ = secret; // sous Windows, le dossier entier est protégé à l'installation
    let mut f = o.open(&tmp)?;
    f.write_all(contenu)?;
    if secret {
        f.sync_all()?;
    }
    drop(f);
    std::fs::rename(tmp, fin)
}
