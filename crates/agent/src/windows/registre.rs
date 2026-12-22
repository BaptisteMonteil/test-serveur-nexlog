//! Lecture du registre.

use super::large;
use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::System::Registry::*;

pub struct Cle(HKEY);

impl Drop for Cle {
    fn drop(&mut self) {
        // SAFETY : poignée ouverte par RegOpenKeyExW et fermée une seule fois.
        unsafe {
            RegCloseKey(self.0);
        }
    }
}

pub fn ouvrir(racine: HKEY, chemin: &str) -> Option<Cle> {
    let nom = large(chemin);
    // D'abord avec les droits habituels. La lecture « de sauvegarde » ouvre aussi les
    // profils des utilisateurs, mais Windows la refuse à qui n'en a pas le privilège.
    [0, REG_OPTION_BACKUP_RESTORE].into_iter().find_map(|option| {
        let mut h: HKEY = std::ptr::null_mut();
        // SAFETY : chaîne terminée par zéro, `h` rempli en cas de succès.
        let r = unsafe { RegOpenKeyExW(racine, nom.as_ptr(), option, KEY_READ | KEY_WOW64_64KEY, &mut h) };
        (r == ERROR_SUCCESS).then_some(Cle(h))
    })
}

fn texte(octets: &[u8]) -> String {
    let u: Vec<u16> = octets.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    String::from_utf16_lossy(&u).trim_end_matches('\0').to_string()
}

impl Cle {
    pub fn texte(&self, nom: &str) -> Option<String> {
        let (mut t, mut n, mut genre) = (vec![0u8; 4096], 4096u32, 0u32);
        // SAFETY : `n` donne la taille du tampon, la fonction n'écrit pas au-delà.
        let r = unsafe { RegQueryValueExW(self.0, large(nom).as_ptr(), std::ptr::null(), &mut genre, t.as_mut_ptr(), &mut n) };
        (r == ERROR_SUCCESS && matches!(genre, REG_SZ | REG_EXPAND_SZ)).then(|| {
            t.truncate(n as usize);
            texte(&t)
        })
    }

    /// Toutes les valeurs texte : (nom, contenu).
    pub fn valeurs(&self) -> Vec<(String, String)> {
        let mut v = vec![];
        for i in 0..500 {
            let (mut nom, mut nl) = (vec![0u16; 1024], 1024u32);
            let (mut t, mut tl, mut genre) = (vec![0u8; 8192], 8192u32, 0u32);
            // SAFETY : tailles des tampons transmises avec les pointeurs.
            let r = unsafe { RegEnumValueW(self.0, i, nom.as_mut_ptr(), &mut nl, std::ptr::null(), &mut genre, t.as_mut_ptr(), &mut tl) };
            if r != ERROR_SUCCESS {
                break;
            }
            if matches!(genre, REG_SZ | REG_EXPAND_SZ) {
                v.push((String::from_utf16_lossy(&nom[..nl as usize]), texte(&t[..tl as usize])));
            }
        }
        v
    }

    pub fn sous_cles(&self) -> Vec<String> {
        let mut v = vec![];
        for i in 0..2000 {
            let (mut nom, mut nl) = (vec![0u16; 512], 512u32);
            // SAFETY : idem.
            let r = unsafe { RegEnumKeyExW(self.0, i, nom.as_mut_ptr(), &mut nl, std::ptr::null(), std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut()) };
            if r != ERROR_SUCCESS {
                break;
            }
            v.push(String::from_utf16_lossy(&nom[..nl as usize]));
        }
        v
    }
}
