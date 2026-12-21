//! Droits du service. L'agent tourne sous son propre compte (NT SERVICE\NexlogAgent),
//! sans être administrateur. Un seul droit lui est ajouté : lire les profils des
//! utilisateurs, où les virus courants s'inscrivent pour redémarrer. Au lancement,
//! il abandonne tous les autres privilèges que Windows donne aux services.

use super::large;
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_SUCCESS, HANDLE, LUID};
use windows_sys::Win32::Security::Authentication::Identity::*;
use windows_sys::Win32::Security::*;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

const COMPTE: &str = "NT SERVICE\\NexlogAgent";
const LECTURE: &str = "SeBackupPrivilege";
const GARDES: [&str; 2] = [LECTURE, "SeChangeNotifyPrivilege"];

/// À l'installation : donne (ou retire) au compte du service le droit de lecture.
pub fn accorder(oui: bool) -> Result<(), String> {
    let erreur = |e: u32| std::io::Error::from_raw_os_error(e as i32).to_string();
    // SAFETY : tampons locaux dont la taille accompagne le pointeur ; la poignée
    // est refermée avant de sortir.
    unsafe {
        let (mut sid, mut n) = ([0u8; 68], 68u32);
        let (mut dom, mut dn, mut genre) = ([0u16; 256], 256u32, 0);
        if LookupAccountNameW(std::ptr::null(), large(COMPTE).as_ptr(), sid.as_mut_ptr() as PSID, &mut n, dom.as_mut_ptr(), &mut dn, &mut genre) == 0 {
            return Err(format!("compte {COMPTE} : {}", std::io::Error::last_os_error()));
        }
        let attributs: LSA_OBJECT_ATTRIBUTES = std::mem::zeroed();
        let mut h: LSA_HANDLE = 0;
        let acces = (POLICY_LOOKUP_NAMES | POLICY_CREATE_ACCOUNT) as u32;
        let r = LsaNtStatusToWinError(LsaOpenPolicy(std::ptr::null(), &attributs, acces, &mut h));
        if r != ERROR_SUCCESS {
            return Err(format!("stratégie de sécurité : {}", erreur(r)));
        }
        let mut t = large(LECTURE);
        let droit = LSA_UNICODE_STRING { Length: ((t.len() - 1) * 2) as u16, MaximumLength: (t.len() * 2) as u16, Buffer: t.as_mut_ptr() };
        let s = sid.as_mut_ptr() as PSID;
        let r = LsaNtStatusToWinError(if oui { LsaAddAccountRights(h, s, &droit, 1) } else { LsaRemoveAccountRights(h, s, false, &droit, 1) });
        LsaClose(h);
        if r != ERROR_SUCCESS {
            return Err(format!("droit de lecture : {}", erreur(r)));
        }
    }
    Ok(())
}

fn numero(nom: &str) -> Option<LUID> {
    let mut l = LUID { LowPart: 0, HighPart: 0 };
    // SAFETY : chaîne terminée par zéro, structure de taille fixe.
    (unsafe { LookupPrivilegeValueW(std::ptr::null(), large(nom).as_ptr(), &mut l) } != 0).then_some(l)
}

/// Au lancement : ne garder que ce qui sert. Vrai si les profils sont lisibles.
pub fn reduire() -> bool {
    let gardes: Vec<LUID> = GARDES.iter().filter_map(|n| numero(n)).collect();
    let egal = |a: &LUID, b: &LUID| a.LowPart == b.LowPart && a.HighPart == b.HighPart;
    let mut lisible = false;
    // SAFETY : le tampon, aligné sur 4 octets comme TOKEN_PRIVILEGES, est lu dans
    // la limite du nombre de privilèges annoncé par Windows.
    unsafe {
        let mut jeton: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES, &mut jeton) == 0 {
            return false;
        }
        let (mut t, mut n) = ([0u32; 512], 0u32);
        if GetTokenInformation(jeton, TokenPrivileges, t.as_mut_ptr() as _, std::mem::size_of_val(&t) as u32, &mut n) != 0 {
            let liste = std::slice::from_raw_parts((t.as_ptr() as *const u8).add(4) as *const LUID_AND_ATTRIBUTES, (t[0] as usize).min(100));
            for p in liste {
                let garde = gardes.iter().any(|g| egal(g, &p.Luid));
                let demande = TOKEN_PRIVILEGES { PrivilegeCount: 1, Privileges: [LUID_AND_ATTRIBUTES { Luid: p.Luid, Attributes: if garde { SE_PRIVILEGE_ENABLED } else { SE_PRIVILEGE_REMOVED } }] };
                AdjustTokenPrivileges(jeton, 0, &demande, 0, std::ptr::null_mut(), std::ptr::null_mut());
                lisible |= gardes.first().is_some_and(|g| egal(g, &p.Luid));
            }
        }
        CloseHandle(jeton);
    }
    lisible
}
