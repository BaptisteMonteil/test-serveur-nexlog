//! Lecture directe du journal système (journald) avec la bibliothèque du
//! système, chargée à la demande. Pas de programme `journalctl` à lancer, et
//! journald ne réveille l'agent que pour les programmes qui l'intéressent.

use super::{Usb, PROGRAMMES, SERVICES};
use crate::etat::{Element, Marque};
use crate::filtre::Filtre;
use nexlog_commun::{EtatSource, EvenementBrut, Source};
use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::sync::mpsc::SyncSender;

type Journal = *mut c_void;

/// Fonctions de libsystemd utilisées ici.
struct Biblio {
    ouvrir: unsafe extern "C" fn(*mut Journal, c_int) -> c_int,
    fermer: unsafe extern "C" fn(Journal),
    filtre: unsafe extern "C" fn(Journal, *const c_void, usize) -> c_int,
    ou: unsafe extern "C" fn(Journal) -> c_int,
    fin: unsafe extern "C" fn(Journal) -> c_int,
    precedent: unsafe extern "C" fn(Journal) -> c_int,
    suivant: unsafe extern "C" fn(Journal) -> c_int,
    aller: unsafe extern "C" fn(Journal, *const c_char) -> c_int,
    au_repere: unsafe extern "C" fn(Journal, *const c_char) -> c_int,
    champ: unsafe extern "C" fn(Journal, *const c_char, *mut *const c_void, *mut usize) -> c_int,
    date: unsafe extern "C" fn(Journal, *mut u64) -> c_int,
    repere: unsafe extern "C" fn(Journal, *mut *mut c_char) -> c_int,
    attendre: unsafe extern "C" fn(Journal, u64) -> c_int,
    taille_max: unsafe extern "C" fn(Journal, usize) -> c_int,
}

fn charger() -> Result<Biblio, String> {
    // SAFETY : les signatures ci-dessus sont celles de sd-journal(3), stables
    // depuis systemd 187. La bibliothèque n'est jamais déchargée.
    unsafe {
        let h = libc::dlopen(c"libsystemd.so.0".as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL);
        if h.is_null() {
            return Err("libsystemd.so.0 est absente".into());
        }
        macro_rules! f {
            ($n:literal) => {{
                let p = libc::dlsym(h, $n.as_ptr());
                if p.is_null() {
                    return Err(format!("libsystemd : {:?} est absente", $n));
                }
                std::mem::transmute(p)
            }};
        }
        Ok(Biblio {
            ouvrir: f!(c"sd_journal_open"),
            fermer: f!(c"sd_journal_close"),
            filtre: f!(c"sd_journal_add_match"),
            ou: f!(c"sd_journal_add_disjunction"),
            fin: f!(c"sd_journal_seek_tail"),
            precedent: f!(c"sd_journal_previous"),
            suivant: f!(c"sd_journal_next"),
            aller: f!(c"sd_journal_seek_cursor"),
            au_repere: f!(c"sd_journal_test_cursor"),
            champ: f!(c"sd_journal_get_data"),
            date: f!(c"sd_journal_get_realtime_usec"),
            repere: f!(c"sd_journal_get_cursor"),
            attendre: f!(c"sd_journal_wait"),
            taille_max: f!(c"sd_journal_set_data_threshold"),
        })
    }
}

struct Lecteur {
    b: Biblio,
    j: Journal,
}

impl Drop for Lecteur {
    fn drop(&mut self) {
        // SAFETY : `j` vient de sd_journal_open et n'est fermé qu'ici.
        unsafe { (self.b.fermer)(self.j) }
    }
}

fn verifier(r: c_int, quoi: &str) -> Result<c_int, String> {
    if r < 0 {
        Err(format!("{quoi} : {}", std::io::Error::from_raw_os_error(-r)))
    } else {
        Ok(r)
    }
}

impl Lecteur {
    fn ouvrir(en_plus: &[String]) -> Result<Lecteur, String> {
        let b = charger()?;
        let mut j: Journal = std::ptr::null_mut();
        // SAFETY : `j` est rempli par la bibliothèque, dont on vérifie le retour.
        unsafe {
            verifier((b.ouvrir)(&mut j, 1 /* SD_JOURNAL_LOCAL_ONLY */), "ouverture du journal système")?;
            let l = Lecteur { b, j };
            // Les lignes très longues sont tronquées par la bibliothèque.
            (l.b.taille_max)(j, 4096);
            let ajouter = |c: &str, v: &str| {
                let t = format!("{c}={v}");
                verifier((l.b.filtre)(j, t.as_ptr() as *const c_void, t.len()), "filtre du journal")
            };
            for p in PROGRAMMES.iter().copied().chain(en_plus.iter().map(|s| s.as_str())) {
                ajouter("SYSLOG_IDENTIFIER", p)?;
            }
            (l.b.ou)(j);
            for s in SERVICES {
                ajouter("UNIT", &format!("{s}.service"))?;
            }
            (l.b.ou)(j);
            ajouter("_KERNEL_SUBSYSTEM", "usb")?;
            Ok(l)
        }
    }

    fn lire(&self, champ: &CStr) -> String {
        let (mut p, mut n): (*const c_void, usize) = (std::ptr::null(), 0);
        // SAFETY : la zone rendue reste valide jusqu'au prochain appel ; on la copie tout de suite.
        unsafe {
            if (self.b.champ)(self.j, champ.as_ptr(), &mut p, &mut n) < 0 || p.is_null() {
                return String::new();
            }
            let o = std::slice::from_raw_parts(p as *const u8, n);
            let v = o.iter().position(|c| *c == b'=').map(|i| &o[i + 1..]).unwrap_or(o);
            String::from_utf8_lossy(v).into_owned()
        }
    }

    fn repere(&self) -> Option<String> {
        let mut p: *mut c_char = std::ptr::null_mut();
        // SAFETY : la chaîne est allouée par la bibliothèque et libérée ici.
        unsafe {
            if (self.b.repere)(self.j, &mut p) < 0 || p.is_null() {
                return None;
            }
            let s = CStr::from_ptr(p).to_string_lossy().into_owned();
            libc::free(p as *mut c_void);
            Some(s)
        }
    }

    /// Se place juste après le dernier événement transmis, ou à la fin.
    fn placer(&self, repere: &str) -> Result<(), String> {
        // SAFETY : `j` est ouvert ; les chaînes sont terminées par zéro.
        unsafe {
            if let (false, Ok(c)) = (repere.is_empty(), CString::new(repere)) {
                verifier((self.b.aller)(self.j, c.as_ptr()), "reprise du journal")?;
                if (self.b.suivant)(self.j) > 0 && (self.b.au_repere)(self.j, c.as_ptr()) <= 0 {
                    // Le repère n'existe plus (journal purgé) : ne pas sauter l'entrée trouvée.
                    (self.b.precedent)(self.j);
                }
                return Ok(());
            }
            verifier((self.b.fin)(self.j), "fin du journal")?;
            (self.b.precedent)(self.j);
            Ok(())
        }
    }
}

/// « s=<série>;i=<numéro>;… » : la série identifie le journal, le numéro croît.
fn numero(repere: &str) -> (String, u64) {
    let v = |c: &str| repere.split(';').find_map(|p| p.strip_prefix(c));
    (v("s=").unwrap_or("").chars().take(16).collect(), v("i=").and_then(|h| u64::from_str_radix(h, 16).ok()).unwrap_or(0))
}

pub fn tourner(repere: &str, en_plus: &[String], tx: &SyncSender<Element>) -> Result<(), String> {
    let l = Lecteur::ouvrir(en_plus)?;
    l.placer(repere)?;
    let _ = tx.send(Element::Source(EtatSource { nom: "Journal système".into(), ok: true, detail: String::new() }));
    let mut f = Filtre::default();
    let mut usb = Usb::default();
    let mut ignores = 0u32;
    loop {
        // SAFETY : `l.j` reste ouvert pendant toute la boucle.
        let n = verifier(unsafe { (l.b.suivant)(l.j) }, "lecture du journal")?;
        if n == 0 {
            // SAFETY : idem. Attend sans limite : aucun réveil inutile.
            verifier(unsafe { (l.b.attendre)(l.j, u64::MAX) }, "attente du journal")?;
            continue;
        }
        let Some(r) = l.repere() else { continue };
        let programme = l.lire(c"SYSLOG_IDENTIFIER");
        let message = l.lire(c"MESSAGE");
        let mut us = 0u64;
        // SAFETY : `us` est rempli par la bibliothèque.
        unsafe { (l.b.date)(l.j, &mut us) };
        let (serie, i) = numero(&r);
        let mut e = EvenementBrut::nouveau(Source::Journal, (us / 1000) as i64).position(serie, i);
        if programme == "kernel" {
            match usb.ligne(&message) {
                Some((a, b, c)) => e = e.origine("kernel").champ("usb", "stockage").champ("fabricant", a).champ("produit", b).champ("serie", c),
                None => continue,
            }
        } else if f.linux(&programme, &message) && !message.is_empty() {
            let unite = if programme == "systemd" { l.lire(c"UNIT") } else { String::new() };
            e = e.origine(programme).message(message);
            if !unite.is_empty() {
                // Le nom du service figure déjà dans le message dans presque tous
                // les cas ; ne l'ajouter que s'il manque.
                if !e.message.contains(unite.as_str()) {
                    e.message = format!("{unite}: {}", e.message).into();
                }
            }
        } else {
            // Avancer de temps en temps, même sans rien d'utile à transmettre.
            ignores += 1;
            if ignores >= 200 {
                ignores = 0;
                if tx.send(Element::Avance(Marque::Journal(r))).is_err() {
                    return Ok(());
                }
            }
            continue;
        }
        if tx.send(Element::Evenement(e, Marque::Journal(r))).is_err() {
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn numero_du_repere() {
        let (s, i) = numero("s=739ad463348b4ceca5a9e69c95a3c93f;i=4ece7;b=6c7c6013a26343b29e964691ff25d04c;m=4fc72436e;t=4c508a72423d9;x=d3e5610681098c10");
        assert_eq!((s.as_str(), i), ("739ad463348b4cec", 0x4ece7));
        assert_eq!(numero("n'importe quoi"), (String::new(), 0));
    }
}
