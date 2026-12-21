//! Abonnement aux journaux d'événements. Windows filtre lui-même les numéros
//! demandés et ne réveille l'agent que lorsqu'il y a quelque chose à lire.

use super::large;
use super::machine::nom_du_sid;
use crate::etat::{Element, Marque, Positions};
use crate::filtre::{Filtre, CANAUX};
use crate::{souci, xml};
use nexlog_commun::EtatSource;
use std::collections::HashMap;
use std::sync::mpsc::SyncSender;
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::System::EventLog::*;
use windows_sys::Win32::System::Threading::{CreateEventW, ResetEvent, WaitForMultipleObjects, INFINITE};

struct Canal {
    court: &'static str,
    abonnement: EVT_HANDLE,
}

/// Requête structurée : numéros voulus, par groupes de 20 (limite de Windows),
/// moins les ouvertures de session des services, très nombreuses.
fn requete(canal: &str, codes: &[u32]) -> String {
    let mut q = String::from("<QueryList><Query Id=\"0\">");
    for g in codes.chunks(20) {
        let ou: Vec<String> = g.iter().map(|c| format!("EventID={c}")).collect();
        q += &format!("<Select Path=\"{canal}\">*[System[({})]]</Select>", ou.join(" or "));
    }
    if canal == "Security" {
        q += "<Suppress Path=\"Security\">*[System[(EventID=4624)]] and *[EventData[Data[@Name='LogonType']='5' or Data[@Name='LogonType']='0' or Data[@Name='TargetUserSid']='S-1-5-18']]</Suppress>";
    }
    q + "</Query></QueryList>"
}

fn abonner(canal: &str, codes: &[u32], apres: Option<u64>, signal: HANDLE) -> Result<EVT_HANDLE, u32> {
    // SAFETY : chaînes terminées par zéro ; le signet est fermé après usage.
    unsafe {
        let q = large(&requete(canal, codes));
        let signet = match apres {
            Some(n) => {
                let x = format!("<BookmarkList><Bookmark Channel='{canal}' RecordId='{n}' IsCurrent='true'/></BookmarkList>");
                EvtCreateBookmark(large(&x).as_ptr())
            }
            None => 0,
        };
        let mode = if signet != 0 { EvtSubscribeStartAfterBookmark } else { EvtSubscribeToFutureEvents };
        let h = EvtSubscribe(0, signal, std::ptr::null(), q.as_ptr(), signet, std::ptr::null(), None, mode as u32);
        let e = GetLastError();
        if signet != 0 {
            EvtClose(signet);
        }
        if h == 0 {
            Err(e)
        } else {
            Ok(h)
        }
    }
}

/// Texte XML d'un événement.
fn rendre(h: EVT_HANDLE, tampon: &mut Vec<u16>) -> Option<String> {
    let (mut utilise, mut proprietes) = (0u32, 0u32);
    // SAFETY : la taille du tampon est transmise en octets ; agrandi si besoin.
    unsafe {
        for _ in 0..2 {
            let ok = EvtRender(0, h, EvtRenderEventXml as u32, (tampon.len() * 2) as u32, tampon.as_mut_ptr() as _, &mut utilise, &mut proprietes);
            if ok != 0 {
                return Some(String::from_utf16_lossy(&tampon[..(utilise as usize / 2).saturating_sub(1)]));
            }
            if GetLastError() != ERROR_INSUFFICIENT_BUFFER {
                return None;
            }
            tampon.resize(utilise as usize / 2 + 1, 0);
        }
    }
    None
}

fn raison(e: u32) -> String {
    match e {
        ERROR_EVT_CHANNEL_NOT_FOUND => "absent de cette machine (facultatif)".into(),
        ERROR_ACCESS_DENIED => "accès refusé : l'agent doit tourner comme service".into(),
        e => std::io::Error::from_raw_os_error(e as i32).to_string(),
    }
}

pub fn tourner(p: &Positions, tx: &SyncSender<Element>) {
    let mut canaux: Vec<Canal> = vec![];
    let mut signaux: Vec<HANDLE> = vec![];
    let mut filtre = Filtre::default();
    for (nom, court, codes) in CANAUX {
        // SAFETY : événement à réarmement manuel, initialement signalé, comme
        // l'exige le mode « à la demande » de EvtSubscribe.
        let s = unsafe { CreateEventW(std::ptr::null(), 1, 1, std::ptr::null()) };
        let r = abonner(nom, codes, p.canaux.get(*court).copied(), s);
        let _ = tx.send(Element::Source(match &r {
            Ok(_) => EtatSource { nom: court.to_string(), ok: true, detail: String::new() },
            Err(e) => EtatSource { nom: court.to_string(), ok: false, detail: raison(*e) },
        }));
        match r {
            Ok(h) => {
                filtre.sysmon |= *court == "Sysmon";
                canaux.push(Canal { court, abonnement: h });
                signaux.push(s);
            }
            Err(e) => {
                if e != ERROR_EVT_CHANNEL_NOT_FOUND {
                    souci!("journal {nom} : {}", raison(e));
                }
                // SAFETY : poignée créée juste au-dessus, plus utilisée.
                unsafe { CloseHandle(s) };
            }
        }
    }
    if canaux.is_empty() {
        souci!("aucun journal Windows accessible");
        return;
    }

    let mut noms: HashMap<String, Option<String>> = HashMap::new();
    let mut nommer = |s: &str| -> Option<String> {
        if noms.len() > 500 {
            noms.clear();
        }
        noms.entry(s.to_string()).or_insert_with(|| nom_du_sid(s)).clone()
    };
    let mut tampon: Vec<u16> = vec![0; 8192];
    loop {
        // SAFETY : tableau de poignées valides, au plus 64.
        let r = unsafe { WaitForMultipleObjects(signaux.len() as u32, signaux.as_ptr(), 0, INFINITE) };
        if r == WAIT_FAILED {
            souci!("attente des journaux : {}", std::io::Error::last_os_error());
            std::thread::sleep(std::time::Duration::from_secs(5));
            continue;
        }
        let k = (r - WAIT_OBJECT_0) as usize;
        let Some(c) = canaux.get(k) else { continue };
        if !vider(c, signaux[k], &mut filtre, &mut nommer, &mut tampon, tx) {
            return;
        }
        if tampon.len() > 256 * 1024 {
            tampon = vec![0; 8192];
        }
    }
}

/// Lit tout ce qui attend dans un canal. Faux si l'agent s'arrête.
fn vider(c: &Canal, signal: HANDLE, filtre: &mut Filtre, nommer: &mut dyn FnMut(&str) -> Option<String>, tampon: &mut Vec<u16>, tx: &SyncSender<Element>) -> bool {
    let mut ignores: Option<u64> = None;
    loop {
        let mut h: [EVT_HANDLE; 32] = [0; 32];
        let mut n = 0u32;
        // SAFETY : `h` peut recevoir 32 poignées, toutes fermées ci-dessous.
        let ok = unsafe { EvtNext(c.abonnement, h.len() as u32, h.as_mut_ptr(), 1000, 0, &mut n) };
        if ok == 0 {
            // SAFETY : lecture du code d'erreur du même fil ; réarme le signal.
            let e = unsafe { GetLastError() };
            unsafe { ResetEvent(signal) };
            if e != ERROR_NO_MORE_ITEMS && e != ERROR_TIMEOUT {
                souci!("lecture du journal {} : {}", c.court, raison(e));
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
            // Avancer la position même si rien n'était utile.
            return match ignores {
                Some(n) => tx.send(Element::Avance(Marque::Canal(c.court.into(), n))).is_ok(),
                None => true,
            };
        }
        for x in &h[..n as usize] {
            let lu = rendre(*x, tampon).and_then(|t| xml::lire(&t));
            // SAFETY : poignée reçue de EvtNext, fermée une seule fois.
            unsafe { EvtClose(*x) };
            let Some(e) = lu else { continue };
            let numero = e.numero;
            match filtre.windows(e, c.court, nommer) {
                Some(b) => {
                    ignores = None;
                    if tx.send(Element::Evenement(b, Marque::Canal(c.court.into(), numero))).is_err() {
                        return false;
                    }
                }
                None => ignores = Some(numero),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn requetes_acceptees_par_windows() {
        for (nom, court, codes) in CANAUX {
            // SAFETY : événement fermé en fin de programme de test.
            let s = unsafe { CreateEventW(std::ptr::null(), 1, 1, std::ptr::null()) };
            match abonner(nom, codes, None, s) {
                Ok(h) => unsafe {
                    EvtClose(h);
                },
                Err(e) => assert!(matches!(e, ERROR_EVT_CHANNEL_NOT_FOUND | ERROR_ACCESS_DENIED), "{court} : {}", raison(e)),
            }
        }
    }
}
