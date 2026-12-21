//! Messages de l'agent. Sous Linux, systemd les range dans le journal. Un
//! service Windows n'a pas de sortie : ils vont dans un petit fichier.

#[cfg(windows)]
use std::io::Write;
#[cfg(windows)]
use std::sync::{Mutex, OnceLock};

#[cfg(windows)]
static FICHIER: OnceLock<Mutex<std::fs::File>> = OnceLock::new();

/// Service Windows : écrire dans `agent.log`, limité à 512 Kio (plus une copie).
#[cfg(windows)]
pub fn vers_fichier() {
    let d = crate::config::dossier();
    let f = d.join("agent.log");
    if std::fs::metadata(&f).map(|m| m.len() > 512 * 1024).unwrap_or(false) {
        let _ = std::fs::rename(&f, d.join("agent.ancien.log"));
    }
    if let Ok(x) = std::fs::OpenOptions::new().create(true).append(true).open(f) {
        let _ = FICHIER.set(Mutex::new(x));
    }
}

pub fn dire(erreur: bool, m: &str) {
    #[cfg(windows)]
    if let Some(f) = FICHIER.get() {
        let t = nexlog_commun::maintenant_ms() / 1000;
        let (j, s) = (t / 86_400, t % 86_400);
        // Date civile à partir du nombre de jours (algorithme de H. Hinnant).
        let z = j + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z.rem_euclid(146_097);
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let (jour, mois) = (doy - (153 * mp + 2) / 5 + 1, if mp < 10 { mp + 3 } else { mp - 9 });
        let an = yoe + era * 400 + (mois <= 2) as i64;
        if let Ok(mut f) = f.lock() {
            let _ = writeln!(f, "{an:04}-{mois:02}-{jour:02} {:02}:{:02}:{:02} UTC {}{m}", s / 3600, s / 60 % 60, s % 60, if erreur { "! " } else { "" });
        }
        return;
    }
    if erreur {
        eprintln!("{m}");
    } else {
        println!("{m}");
    }
}

#[macro_export]
macro_rules! info { ($($t:tt)*) => { $crate::trace::dire(false, &format!($($t)*)) } }
#[macro_export]
macro_rules! souci { ($($t:tt)*) => { $crate::trace::dire(true, &format!($($t)*)) } }
