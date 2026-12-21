//! Lecture des journaux et intégration à Windows.

pub mod demarrage;
pub mod droits;
pub mod evenements;
pub mod machine;
pub mod registre;
pub mod service;

/// Texte Rust vers texte Windows (UTF-16 terminé par zéro).
pub fn large(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

/// Texte Windows terminé par zéro vers texte Rust.
///
/// # Safety
/// `p` doit pointer vers une chaîne UTF-16 valide, terminée par zéro.
pub unsafe fn depuis_large(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut n = 0;
    while *p.add(n) != 0 && n < 32_768 {
        n += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
}
