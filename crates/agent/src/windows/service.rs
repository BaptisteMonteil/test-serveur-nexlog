//! Fonctionnement comme service Windows.

use super::large;
use crate::etat::Element;
use crate::{souci, trace};
use std::ffi::c_void;
use std::sync::mpsc::{sync_channel, SyncSender};
use std::sync::{Mutex, OnceLock};
use windows_sys::Win32::Foundation::{ERROR_CALL_NOT_IMPLEMENTED, NO_ERROR};
use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;
use windows_sys::Win32::System::Services::*;

const NOM: &str = "NexlogAgent";

struct Commandes {
    arret: SyncSender<bool>,
    reveil: SyncSender<Element>,
}
static COMMANDES: OnceLock<Mutex<Commandes>> = OnceLock::new();
static POIGNEE: OnceLock<usize> = OnceLock::new();

fn demander_arret(machine: bool) {
    if let Some(c) = COMMANDES.get() {
        if let Ok(c) = c.lock() {
            let _ = c.arret.try_send(machine);
            let _ = c.reveil.try_send(Element::Reveil);
        }
    }
}

fn annoncer(etat: u32, delai_ms: u32) {
    let Some(h) = POIGNEE.get() else { return };
    let s = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: etat,
        dwControlsAccepted: if etat == SERVICE_RUNNING { SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_PRESHUTDOWN } else { 0 },
        dwWin32ExitCode: NO_ERROR,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: delai_ms,
    };
    // SAFETY : poignée rendue par RegisterServiceCtrlHandlerExW.
    unsafe {
        SetServiceStatus(*h as _, &s);
    }
}

unsafe extern "system" fn controle(code: u32, _: u32, _: *mut c_void, _: *mut c_void) -> u32 {
    match code {
        SERVICE_CONTROL_STOP => {
            annoncer(SERVICE_STOP_PENDING, 15_000);
            demander_arret(false);
            NO_ERROR
        }
        SERVICE_CONTROL_SHUTDOWN | SERVICE_CONTROL_PRESHUTDOWN => {
            annoncer(SERVICE_STOP_PENDING, 15_000);
            demander_arret(true);
            NO_ERROR
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR,
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}

unsafe extern "system" fn principal(_: u32, _: *mut *mut u16) {
    let h = RegisterServiceCtrlHandlerExW(large(NOM).as_ptr(), Some(controle), std::ptr::null());
    if h.is_null() {
        return;
    }
    let _ = POIGNEE.set(h as usize);
    annoncer(SERVICE_START_PENDING, 10_000);
    trace::vers_fichier();
    let (ta, ra) = sync_channel::<bool>(1);
    let (tx, rx) = sync_channel::<Element>(super::super::FILE);
    let _ = COMMANDES.set(Mutex::new(Commandes { arret: ta, reveil: tx.clone() }));
    annoncer(SERVICE_RUNNING, 0);
    if let Err(e) = crate::surveiller(tx, rx, ra) {
        souci!("arrêt : {e}");
    }
    annoncer(SERVICE_STOPPED, 0);
}

/// Appelé par le gestionnaire de services.
pub fn lancer() -> Result<(), String> {
    let mut nom = large(NOM);
    let table = [SERVICE_TABLE_ENTRYW { lpServiceName: nom.as_mut_ptr(), lpServiceProc: Some(principal) }, SERVICE_TABLE_ENTRYW { lpServiceName: std::ptr::null_mut(), lpServiceProc: None }];
    // SAFETY : table terminée par une entrée vide, comme demandé.
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        return Err("cette commande est réservée au gestionnaire de services Windows. Pour un essai à la main : nexlog-agent demarrer".into());
    }
    Ok(())
}

unsafe extern "system" fn ctrl_c(_: u32) -> i32 {
    demander_arret(false);
    // Laisser le temps d'envoyer le dernier lot avant la fermeture de la fenêtre.
    std::thread::sleep(std::time::Duration::from_secs(3));
    1
}

pub fn attendre_ctrl_c(ta: SyncSender<bool>, tx: SyncSender<Element>) {
    let _ = COMMANDES.set(Mutex::new(Commandes { arret: ta, reveil: tx }));
    // SAFETY : fonction de rappel valable pendant toute la vie du programme.
    unsafe {
        SetConsoleCtrlHandler(Some(ctrl_c), 1);
    }
}
