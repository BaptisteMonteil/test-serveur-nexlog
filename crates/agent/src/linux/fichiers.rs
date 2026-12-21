//! Suivi de fichiers texte : solution de repli sans journald, et fichiers
//! supplémentaires choisis dans la configuration.

use crate::etat::{Element, Marque, Positions};
use crate::filtre::Filtre;
use nexlog_commun::{maintenant_ms, EtatSource, EvenementBrut, Source};
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc::SyncSender;
use std::time::Duration;

const MORCEAU: usize = 256 * 1024;

/// Fichiers d'authentification habituels.
pub const HABITUELS: &[&str] = &["/var/log/auth.log", "/var/log/secure"];

struct Suivi {
    chemin: PathBuf,
    inode: u64,
    position: u64,
    signale: bool,
}

/// « 2026-12-21T23:54:29.617+01:00 host sshd[12]: message »
/// ou « Dec 21 23:54:29 host sshd[12]: message » (heure locale, sans année).
pub fn ligne(l: &str) -> Option<(i64, String, String)> {
    let (ts, reste) = if l.as_bytes().first()?.is_ascii_digit() {
        let (d, r) = l.split_once(' ')?;
        (crate::xml::date_iso(d)?, r)
    } else {
        (date_ancienne(l.get(..15)?)?, l.get(16..)?)
    };
    let (_hote, reste) = reste.split_once(' ')?;
    let (programme, message) = reste.split_once(": ")?;
    let programme = programme.split('[').next()?.trim();
    (!programme.contains(' ')).then(|| (ts, programme.to_string(), message.to_string()))
}

fn date_ancienne(d: &str) -> Option<i64> {
    const MOIS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let m = MOIS.iter().position(|m| d.starts_with(m))? as i32;
    let n = |a: usize, b: usize| d.get(a..b)?.trim().parse::<i32>().ok();
    // SAFETY : structures initialisées puis lues par les fonctions de la libc.
    unsafe {
        let t = libc::time(std::ptr::null_mut());
        let mut ici: libc::tm = std::mem::zeroed();
        libc::localtime_r(&t, &mut ici);
        let mut x: libc::tm = std::mem::zeroed();
        x.tm_year = ici.tm_year;
        x.tm_mon = m;
        x.tm_mday = n(4, 6)?;
        x.tm_hour = n(7, 9)?;
        x.tm_min = n(10, 12)?;
        x.tm_sec = n(13, 15)?;
        x.tm_isdst = -1;
        let mut s = libc::mktime(&mut x);
        // Une ligne de décembre lue en janvier appartient à l'année passée.
        if s > t + 86_400 {
            x.tm_year -= 1;
            x.tm_isdst = -1;
            s = libc::mktime(&mut x);
        }
        (s >= 0).then_some(s as i64 * 1000)
    }
}

impl Suivi {
    fn lire(&mut self, tx: &SyncSender<Element>, f: &mut Filtre, brut: bool) -> std::io::Result<bool> {
        let mut h = std::fs::File::open(&self.chemin)?;
        let m = h.metadata()?;
        if m.ino() != self.inode || m.len() < self.position {
            // Fichier remplacé (rotation) ou vidé : reprendre au début.
            self.inode = m.ino();
            self.position = 0;
        }
        if m.len() == self.position {
            return Ok(true);
        }
        h.seek(SeekFrom::Start(self.position))?;
        let mut t = vec![0u8; MORCEAU.min((m.len() - self.position) as usize)];
        let n = h.read(&mut t)?;
        // Ne traiter que des lignes complètes, sauf ligne démesurée.
        let fin = match t[..n].iter().rposition(|c| *c == b'\n') {
            Some(i) => i + 1,
            None if n == MORCEAU => n,
            None => return Ok(true),
        };
        let mut debut = 0;
        let nom = self.chemin.to_string_lossy().to_string();
        while debut < fin {
            let l = t[debut..fin].iter().position(|c| *c == b'\n').map(|i| debut + i + 1).unwrap_or(fin);
            let texte = String::from_utf8_lossy(&t[debut..l]).trim_end().to_string();
            self.position += (l - debut) as u64;
            debut = l;
            let marque = Marque::Fichier(nom.clone(), self.inode, self.position);
            let analyse = ligne(&texte);
            let garder = match &analyse {
                Some((_, p, m)) => brut || (super::PROGRAMMES.contains(&p.as_str()) && f.linux(p, m)),
                None => brut && !texte.is_empty(),
            };
            if !garder {
                continue;
            }
            let (ts, p, m) = analyse.unwrap_or_else(|| (maintenant_ms(), self.chemin.file_name().unwrap_or_default().to_string_lossy().to_string(), texte));
            let e = EvenementBrut::nouveau(Source::Fichier, ts).origine(p).message(m).position(format!("{}:{nom}", self.inode), self.position);
            if tx.send(Element::Evenement(e, marque)).is_err() {
                return Ok(false);
            }
        }
        // Position atteinte même si aucune ligne n'était utile.
        Ok(tx.send(Element::Avance(Marque::Fichier(nom, self.inode, self.position))).is_ok())
    }
}

/// `brut` : transmettre toutes les lignes (fichiers ajoutés par l'utilisateur).
pub fn tourner(chemins: Vec<(PathBuf, bool)>, positions: &Positions, tx: &SyncSender<Element>) {
    let mut suivis: Vec<(Suivi, bool)> = chemins
        .into_iter()
        .map(|(c, brut)| {
            let nom = c.to_string_lossy().to_string();
            let (inode, position) = positions.fichiers.get(&nom).copied().unwrap_or_else(|| {
                // Première fois : commencer à la fin, l'historique n'intéresse personne.
                std::fs::metadata(&c).map(|m| (m.ino(), m.len())).unwrap_or((0, 0))
            });
            (Suivi { chemin: c, inode, position, signale: false }, brut)
        })
        .collect();
    let mut f = Filtre::default();
    loop {
        for (s, brut) in &mut suivis {
            let r = s.lire(tx, &mut f, *brut);
            let (ok, detail) = match &r {
                Ok(false) => return,
                Ok(true) => (true, String::new()),
                Err(e) => (false, e.to_string()),
            };
            if ok != s.signale || (!ok && s.position == 0 && !s.signale) {
                if ok != s.signale {
                    s.signale = ok;
                    let _ = tx.send(Element::Source(EtatSource { nom: s.chemin.to_string_lossy().to_string(), ok, detail }));
                }
            }
        }
        std::thread::sleep(Duration::from_secs(2));
    }
}

pub fn existe(p: &Path) -> bool {
    std::fs::File::open(p).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deux_formats_de_date() {
        let (ts, p, m) = ligne("2026-12-21T23:54:29.617+01:00 srv sshd[812]: Failed password for root from 1.2.3.4 port 2 ssh2").unwrap();
        assert_eq!((ts, p.as_str()), (1797893669617, "sshd"));
        assert!(m.starts_with("Failed password"));
        let (ts, p, _) = ligne("Jan  5 08:04:09 srv sudo:     bob : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls").unwrap();
        assert_eq!(p, "sudo");
        assert!(ts > 0 && ts <= maintenant_ms() + 86_400_000);
        assert!(ligne("n'importe quoi").is_none());
        assert!(ligne("").is_none());
        assert!(ligne("é").is_none());
    }

    #[test]
    fn suivi_avec_rotation() {
        let d = std::env::temp_dir().join(format!("nexlog-fich-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let f = d.join("auth.log");
        let l = |n: u32| format!("2026-12-21T10:00:0{n}+01:00 srv sshd[1]: Failed password for u{n} from 1.2.3.4 port 2 ssh2\n");
        std::fs::write(&f, l(1)).unwrap();
        let (tx, rx) = std::sync::mpsc::sync_channel(100);
        let mut s = Suivi { chemin: f.clone(), inode: std::fs::metadata(&f).unwrap().ino(), position: 0, signale: false };
        let mut fi = Filtre::default();
        s.lire(&tx, &mut fi, false).unwrap();
        // Ligne incomplète : attendre la suite.
        std::fs::write(&f, l(1) + &l(2)[..40]).unwrap();
        s.lire(&tx, &mut fi, false).unwrap();
        std::fs::write(&f, l(1) + &l(2)).unwrap();
        s.lire(&tx, &mut fi, false).unwrap();
        // Rotation : nouveau fichier.
        std::fs::rename(&f, d.join("auth.log.1")).unwrap();
        std::fs::write(&f, l(3)).unwrap();
        s.lire(&tx, &mut fi, false).unwrap();
        drop(tx);
        let v: Vec<String> = rx.iter().filter_map(|e| match e { Element::Evenement(e, _) => Some(e.message.to_string()), _ => None }).collect();
        assert_eq!(v.len(), 3, "{v:?}");
        assert!(v[2].contains("u3"));
        let _ = std::fs::remove_dir_all(&d);
    }
}
