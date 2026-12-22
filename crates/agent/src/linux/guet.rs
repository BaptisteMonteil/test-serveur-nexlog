//! Le noyau prévient dès qu'un dossier surveillé change (inotify) : une clé
//! d'accès ajoutée est vue dans la seconde, sans rien relire entre-temps.

use std::collections::BTreeMap;
use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::time::Duration;

const APPARAIT: u32 = libc::IN_CREATE | libc::IN_MOVED_TO;
const TOUT: u32 = APPARAIT | libc::IN_CLOSE_WRITE | libc::IN_DELETE | libc::IN_MOVED_FROM | libc::IN_ATTRIB;

pub struct Guet(OwnedFd);

/// Les dossiers à suivre, et ce qui nous y intéresse. Un dossier encore absent
/// (`~/.ssh`) est attendu depuis son parent.
fn dossiers(motifs: &[(&str, &str)]) -> BTreeMap<PathBuf, u32> {
    let mut v = BTreeMap::new();
    let mut ajouter = |d: PathBuf, m: u32| *v.entry(d).or_insert(0) |= m;
    for (motif, _) in motifs {
        let Some((parent, _)) = motif.rsplit_once('/') else { continue };
        if let Some(i) = parent.find('*') {
            ajouter(PathBuf::from(&parent[..i]), APPARAIT);
        }
        for d in crate::integrite::developper(parent) {
            if d.is_dir() {
                ajouter(d, TOUT);
            } else if let Some(p) = d.parent().filter(|p| p.is_dir()) {
                ajouter(p.into(), APPARAIT);
            }
        }
    }
    v
}

impl Guet {
    pub fn nouveau() -> Option<Guet> {
        // SAFETY : renvoie un descripteur neuf, dont nous devenons propriétaires.
        let d = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        // SAFETY : descripteur valide, ouvert à la ligne précédente.
        (d >= 0).then(|| Guet(unsafe { OwnedFd::from_raw_fd(d) }))
    }

    /// À rappeler après chaque passage : de nouveaux dossiers ont pu apparaître.
    /// Renvoie faux si aucun dossier n'a pu être suivi.
    pub fn suivre(&self, motifs: &[(&str, &str)]) -> bool {
        let mut suivis = 0;
        for (d, masque) in dossiers(motifs) {
            let Ok(c) = CString::new(d.as_os_str().as_bytes()) else { continue };
            // SAFETY : descripteur ouvert, chemin terminé par zéro.
            suivis += (unsafe { libc::inotify_add_watch(self.0.as_raw_fd(), c.as_ptr(), masque | libc::IN_ONLYDIR) } >= 0) as usize;
        }
        suivis > 0
    }

    /// Attend un changement, ou la fin du délai. Laisse une rafale se terminer.
    pub fn attendre(&self, delai: Duration) {
        let mut p = libc::pollfd { fd: self.0.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        // SAFETY : une seule structure, valide pendant l'appel.
        if unsafe { libc::poll(&mut p, 1, delai.as_millis().min(i32::MAX as u128) as i32) } <= 0 {
            return;
        }
        std::thread::sleep(Duration::from_millis(400));
        let mut tampon = [0u8; 4096];
        // Le détail ne sert pas : la ronde regarde elle-même ce qui a changé.
        // SAFETY : la taille du tampon accompagne le pointeur.
        while unsafe { libc::read(self.0.as_raw_fd(), tampon.as_mut_ptr() as *mut _, tampon.len()) } > 0 {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn reveil_immediat() {
        let d = std::env::temp_dir().join(format!("nexlog-guet-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("home/lea")).unwrap();
        let cle = format!("{}/home/*/.ssh/authorized_keys", d.display());
        let motifs = [(cle.as_str(), "clés")];
        let g = Guet::nouveau().unwrap();
        assert!(g.suivre(&motifs));
        let t = Instant::now();
        g.attendre(Duration::from_millis(150));
        assert!(t.elapsed() >= Duration::from_millis(140), "rien n'a bougé : attend tout le délai");
        // Le dossier .ssh apparaît, puis la clé.
        for (chemin, dossier) in [("home/lea/.ssh", true), ("home/lea/.ssh/authorized_keys", false)] {
            let f = d.join(chemin);
            let t = Instant::now();
            let h = std::thread::spawn(move || if dossier { std::fs::create_dir(f).unwrap() } else { std::fs::write(f, "ssh-ed25519 A x").unwrap() });
            g.attendre(Duration::from_secs(20));
            h.join().unwrap();
            assert!(t.elapsed() < Duration::from_secs(5), "{chemin}");
            assert!(g.suivre(&motifs));
        }
        let _ = std::fs::remove_dir_all(&d);
    }
}
