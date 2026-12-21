//! Ce que l'agent dit de la machine et de lui-même.

use nexlog_commun::EtatAgent;

pub fn decrire(demarre: i64) -> EtatAgent {
    let (memoire_ko, cpu_ms) = systeme::consommation();
    EtatAgent {
        nom: systeme::nom(),
        version: env!("CARGO_PKG_VERSION").into(),
        os: std::env::consts::OS.into(),
        systeme: systeme::version(),
        arch: std::env::consts::ARCH.into(),
        role: if systeme::est_serveur() { "serveur" } else { "poste" }.into(),
        demarre,
        memoire_ko,
        cpu_ms,
        sources: vec![],
        admins: systeme::admins(),
        arret: None,
    }
}

/// Identifiant stable de la machine. Haché : l'identifiant d'origine n'a pas à
/// circuler sur le réseau.
pub fn identifiant() -> String {
    let brut = systeme::identifiant();
    nexlog_commun::hexa(&nexlog_commun::sha256(format!("nexlog:{brut}").as_bytes())[..16])
}

#[cfg(unix)]
mod systeme {
    use std::fs::read_to_string;

    pub fn nom() -> String {
        read_to_string("/proc/sys/kernel/hostname").map(|s| s.trim().to_string()).unwrap_or_else(|_| "linux".into())
    }
    pub fn version() -> String {
        read_to_string("/etc/os-release")
            .ok()
            .and_then(|t| t.lines().find_map(|l| l.strip_prefix("PRETTY_NAME=")).map(|v| v.trim_matches('"').to_string()))
            .unwrap_or_else(|| "Linux".into())
    }
    pub fn identifiant() -> String {
        read_to_string("/etc/machine-id").map(|s| s.trim().to_string()).ok().filter(|s| !s.is_empty()).unwrap_or_else(nom)
    }
    /// Un écran de connexion graphique ou une batterie : c'est un poste de travail.
    pub fn est_serveur() -> bool {
        let graphique = std::path::Path::new("/etc/systemd/system/display-manager.service").exists();
        let batterie = std::fs::read_dir("/sys/class/power_supply").map(|d| d.flatten().any(|f| f.file_name().to_string_lossy().starts_with("BAT"))).unwrap_or(false);
        !graphique && !batterie
    }
    pub fn admins() -> Vec<String> {
        let mut v: Vec<String> = vec![];
        for l in read_to_string("/etc/group").unwrap_or_default().lines() {
            let c: Vec<&str> = l.split(':').collect();
            if c.len() == 4 && matches!(c[0], "sudo" | "wheel" | "admin") {
                v.extend(c[3].split(',').filter(|s| !s.is_empty()).map(String::from));
            }
        }
        v.push("root".into());
        v.sort();
        v.dedup();
        v.truncate(50);
        v
    }
    pub fn consommation() -> (u64, u64) {
        let ko = read_to_string("/proc/self/status")
            .ok()
            .and_then(|t| t.lines().find(|l| l.starts_with("VmRSS:")).and_then(|l| l.split_whitespace().nth(1)?.parse().ok()))
            .unwrap_or(0);
        // SAFETY : structure remplie par getrusage.
        let ms = unsafe {
            let mut u: libc::rusage = std::mem::zeroed();
            libc::getrusage(libc::RUSAGE_SELF, &mut u);
            let t = |x: libc::timeval| x.tv_sec as u64 * 1000 + x.tv_usec as u64 / 1000;
            t(u.ru_utime) + t(u.ru_stime)
        };
        (ko, ms)
    }
}

#[cfg(windows)]
mod systeme {
    pub use crate::windows::machine::*;
}
