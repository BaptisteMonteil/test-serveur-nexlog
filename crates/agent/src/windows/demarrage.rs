//! Programmes lancés à chaque démarrage : la cachette préférée des virus
//! courants, qui n'ont pas besoin des droits d'administrateur pour s'y inscrire.

use super::registre::ouvrir;
use crate::integrite::{Demarrage, Lieu};
use windows_sys::Win32::System::Registry::{HKEY, HKEY_LOCAL_MACHINE, HKEY_USERS};

const RUN: [&str; 4] = [
    "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
    "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
    "Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run",
    "Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
];

fn ruche(racine: HKEY, prefixe: &str, nom: &str) -> Vec<Demarrage> {
    let mut v = vec![];
    for r in RUN {
        if let Some(k) = ouvrir(racine, &format!("{prefixe}{r}")) {
            v.extend(k.valeurs().into_iter().map(|(n, c)| Demarrage { nom: n, commande: c, emplacement: format!("{nom}\\{r}") }));
        }
    }
    v
}

fn dossier(d: &std::path::Path) -> Option<Vec<Demarrage>> {
    let l = match std::fs::read_dir(d) {
        Ok(l) => l,
        // Dossier absent mais visible : vide. Accès refusé : inconnu.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some(vec![]),
        Err(_) => return None,
    };
    let v = l.flatten().filter(|f| !f.file_name().eq_ignore_ascii_case("desktop.ini"));
    Some(v.map(|f| Demarrage { nom: f.file_name().to_string_lossy().into(), commande: f.path().to_string_lossy().into(), emplacement: d.to_string_lossy().into() }).collect())
}

/// Tous les endroits lisibles, même vides : un endroit vu vide une première fois
/// permet de reconnaître un ajout ensuite.
pub fn lister() -> Vec<Lieu> {
    let mut v = vec![Lieu { cle: "HKLM".into(), entrees: ruche(HKEY_LOCAL_MACHINE, "", "HKLM") }];
    if let Some(u) = ouvrir(HKEY_USERS, "") {
        // Seuls les profils des personnes connectées sont chargés.
        for sid in u.sous_cles().into_iter().filter(|s| (s.starts_with("S-1-5-21-") || s.starts_with("S-1-12-")) && !s.ends_with("_Classes")) {
            if ouvrir(HKEY_USERS, &format!("{sid}\\Software")).is_some() {
                let compte = super::machine::nom_du_sid(&sid).unwrap_or_else(|| sid.clone());
                v.push(Lieu { entrees: ruche(HKEY_USERS, &format!("{sid}\\"), &format!("HKU\\{compte}")), cle: sid });
            }
        }
    }
    const MENU: &str = "Microsoft\\Windows\\Start Menu\\Programs\\Startup";
    let mut dossiers = vec![];
    if let Some(p) = std::env::var_os("ProgramData") {
        dossiers.push(std::path::PathBuf::from(p).join(MENU));
    }
    let lecteur = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
    if let Ok(l) = std::fs::read_dir(format!("{lecteur}\\Users")) {
        dossiers.extend(l.flatten().filter(|f| f.file_type().is_ok_and(|t| t.is_dir())).map(|f| f.path().join("AppData\\Roaming").join(MENU)));
    }
    v.extend(dossiers.into_iter().filter_map(|d| dossier(&d).map(|entrees| Lieu { cle: d.to_string_lossy().into(), entrees })));
    v
}
