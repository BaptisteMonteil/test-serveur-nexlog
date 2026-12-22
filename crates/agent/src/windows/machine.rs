//! Informations sur la machine Windows.

use super::registre::ouvrir;
use super::{depuis_large, large};
use windows_sys::Win32::Foundation::{LocalFree, FILETIME};
use windows_sys::Win32::NetworkManagement::NetManagement::{NetApiBufferFree, NetLocalGroupGetMembers, LOCALGROUP_MEMBERS_INFO_3};
use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
use windows_sys::Win32::Security::{LookupAccountSidW, PSID, SID_NAME_USE};
use windows_sys::Win32::System::ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows_sys::Win32::System::Registry::HKEY_LOCAL_MACHINE;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};

pub fn nom() -> String {
    ouvrir(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters")
        .and_then(|k| k.texte("Hostname"))
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("COMPUTERNAME").ok())
        .unwrap_or_else(|| "windows".into())
}

pub fn version() -> String {
    let Some(k) = ouvrir(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion") else { return "Windows".into() };
    let build = k.texte("CurrentBuild").unwrap_or_default();
    let mut nom = k.texte("ProductName").unwrap_or_else(|| "Windows".into());
    // Windows 11 se présente encore comme « Windows 10 » dans le registre.
    if build.parse::<u32>().unwrap_or(0) >= 22_000 {
        nom = nom.replace("Windows 10", "Windows 11");
    }
    format!("{nom} {} (build {build})", k.texte("DisplayVersion").unwrap_or_default())
}

pub fn identifiant() -> String {
    ouvrir(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Cryptography").and_then(|k| k.texte("MachineGuid")).unwrap_or_else(nom)
}

pub fn est_serveur() -> bool {
    // « Client » sur un poste, « Server » ou « Server Core » sur un serveur.
    ouvrir(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion").and_then(|k| k.texte("InstallationType")).is_some_and(|t| t.starts_with("Server"))
}

/// Nom d'un compte ou d'un groupe à partir de son identifiant (SID).
pub fn nom_du_sid(sid: &str) -> Option<String> {
    let mut p: PSID = std::ptr::null_mut();
    // SAFETY : `p` est alloué par Windows et libéré avant de sortir ; les tailles
    // des tampons accompagnent les pointeurs.
    unsafe {
        if ConvertStringSidToSidW(large(sid).as_ptr(), &mut p) == 0 {
            return None;
        }
        let (mut n, mut nl, mut d, mut dl) = ([0u16; 256], 256u32, [0u16; 256], 256u32);
        let mut genre: SID_NAME_USE = 0;
        let r = LookupAccountSidW(std::ptr::null(), p, n.as_mut_ptr(), &mut nl, d.as_mut_ptr(), &mut dl, &mut genre);
        LocalFree(p as _);
        (r != 0).then(|| {
            let (d, n) = (String::from_utf16_lossy(&d[..dl as usize]), String::from_utf16_lossy(&n[..nl as usize]));
            if d.is_empty() {
                n
            } else {
                format!("{d}\\{n}")
            }
        })
    }
}

/// Membres du groupe Administrateurs, quel que soit son nom dans la langue installée.
pub fn admins() -> Vec<String> {
    let Some(groupe) = nom_du_sid("S-1-5-32-544") else { return vec![] };
    let groupe = groupe.rsplit('\\').next().unwrap_or("").to_string();
    let mut v = vec![];
    // SAFETY : la liste est allouée par Windows, lue dans les limites annoncées,
    // puis libérée.
    unsafe {
        let (mut p, mut lus, mut total): (*mut u8, u32, u32) = (std::ptr::null_mut(), 0, 0);
        let r = NetLocalGroupGetMembers(std::ptr::null(), large(&groupe).as_ptr(), 3, &mut p, 65_536, &mut lus, &mut total, std::ptr::null_mut());
        if r == 0 && !p.is_null() {
            for x in std::slice::from_raw_parts(p as *const LOCALGROUP_MEMBERS_INFO_3, lus as usize) {
                let n = depuis_large(x.lgrmi3_domainandname);
                v.push(n.rsplit('\\').next().unwrap_or("").to_string());
            }
        }
        if !p.is_null() {
            NetApiBufferFree(p as _);
        }
    }
    v.retain(|n| !n.is_empty());
    v.sort();
    v.dedup();
    v.truncate(50);
    v
}

pub fn consommation() -> (u64, u64) {
    // SAFETY : structures de taille fixe remplies par Windows pour le processus courant.
    unsafe {
        let h = GetCurrentProcess();
        let mut m: PROCESS_MEMORY_COUNTERS = std::mem::zeroed();
        m.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
        let ko = if K32GetProcessMemoryInfo(h, &mut m, m.cb) != 0 { m.WorkingSetSize as u64 / 1024 } else { 0 };
        let z = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
        let (mut a, mut b, mut noyau, mut util) = (z, z, z, z);
        let ms = if GetProcessTimes(h, &mut a, &mut b, &mut noyau, &mut util) != 0 {
            let t = |f: FILETIME| ((f.dwHighDateTime as u64) << 32 | f.dwLowDateTime as u64) / 10_000;
            t(noyau) + t(util)
        } else {
            0
        };
        (ko, ms)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn description_lue_dans_le_registre() {
        let k = ouvrir(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion").expect("clé CurrentVersion");
        let genre = k.texte("InstallationType");
        println!("InstallationType {genre:?}, serveur {}, {}, {}", est_serveur(), version(), nom());
        assert_eq!(genre.expect("InstallationType").starts_with("Server"), est_serveur());
        assert!(version().contains("build") && !identifiant().is_empty() && !admins().is_empty());
        // Le groupe Administrateurs, dans la langue de cette machine.
        assert!(nom_du_sid("S-1-5-32-544").is_some_and(|n| n.contains('\\')));
    }
}
