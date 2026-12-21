//! Premier tri, sur la machine même : ne transmettre que ce qui peut servir.
//! Moins de réseau, moins de stockage, et moins de bruit pour les règles.

use crate::xml::EvenementWindows;
use nexlog_commun::{EvenementBrut, Hache, Source};
use std::collections::HashMap;

const MINUTE: i64 = 60_000;

/// Canaux suivis : (nom complet, nom court, événements retenus).
pub const CANAUX: &[(&str, &str, &[u32])] = &[
    (
        "Security",
        "Security",
        &[
            1102, 4616, 4624, 4625, 4688, 4697, 4698, 4719, 4720, 4722, 4723, 4724, 4725, 4726, 4728, 4729, 4732, 4733, 4740, 4756, 4757, 4767, 4771,
        ],
    ),
    ("System", "System", &[19, 104, 1074, 6005, 6006, 7040, 7045]),
    ("Application", "Application", &[1033, 11707]),
    (
        "Microsoft-Windows-Windows Defender/Operational",
        "Defender",
        &[1006, 1007, 1008, 1116, 1117, 1118, 1119, 5000, 5001, 5010, 5012],
    ),
    ("Microsoft-Windows-PowerShell/Operational", "PowerShell", &[4104]),
    ("Microsoft-Windows-Windows Firewall With Advanced Security/Firewall", "Firewall", &[2003, 2082]),
    ("Microsoft-Windows-Partition/Diagnostic", "Partition", &[1006]),
    ("Microsoft-Windows-TaskScheduler/Operational", "TaskScheduler", &[106]),
    ("Microsoft-Windows-Sysmon/Operational", "Sysmon", &[1]),
];

/// Champs sans intérêt pour la détection.
const INUTILES: &[&str] = &[
    "SubjectLogonId", "TargetLogonId", "LogonGuid", "TransmittedServices", "LmPackageName", "KeyLength", "ImpersonationLevel", "RestrictedAdminMode",
    "RemoteCredentialGuard", "TargetOutboundUserName", "TargetOutboundDomainName", "VirtualAccount", "TargetLinkedLogonId", "ElevatedToken", "MandatoryLabel",
    "TokenElevationType", "ProcessId", "NewProcessId", "ClientProcessId", "ClientProcessStartKey", "ParentProcessId", "RpcCallClientLocality", "FQDN",
    "PrivilegeList", "DisplayName", "UserPrincipalName", "HomeDirectory", "HomePath", "ScriptPath", "ProfilePath", "UserWorkstations", "PasswordLastSet",
    "AccountExpires", "PrimaryGroupId", "AllowedToDelegateTo", "OldUacValue", "NewUacValue", "UserAccountControl", "UserParameters", "SidHistory", "LogonHours",
    "SubjectUserSid", "Product Name", "Product Version", "Detection ID", "Threat ID", "Severity ID", "Category ID", "FWLink", "Status Code", "Status Description",
    "State", "Source ID", "Origin ID", "Execution ID", "Execution Name", "Type ID", "Type Name", "Pre Execution Status", "Action ID", "Error Description",
    "Post Clean Status", "Additional Actions ID", "Additional Actions String", "Security intelligence Version", "Engine Version", "SettingValueSize", "ErrorCode",
    "Origin", "BackupPath", "MessageNumber", "MessageTotal", "ScriptBlockId", "Hashes", "ProcessGuid", "ParentProcessGuid", "LogonId", "RuleName", "FileVersion",
    "Description", "Product", "Company", "TerminalSessionId",
];

/// Programmes dont le lancement mérite d'être transmis (4688 / Sysmon 1).
const PROGRAMMES: &[&str] = &[
    "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe",
    "vssadmin.exe", "wmic.exe", "bcdedit.exe", "wbadmin.exe", "wevtutil.exe", "reg.exe", "ntdsutil.exe", "procdump.exe", "procdump64.exe", "psexec.exe",
    "psexec64.exe", "psexesvc.exe", "whoami.exe", "net.exe", "net1.exe", "nltest.exe", "ipconfig.exe", "systeminfo.exe", "tasklist.exe", "quser.exe",
    "qwinsta.exe", "netstat.exe", "arp.exe", "dsquery.exe", "nslookup.exe", "route.exe", "schtasks.exe", "sc.exe", "netsh.exe", "fodhelper.exe", "installutil.exe",
    "msbuild.exe", "mimikatz.exe", "rubeus.exe", "sharphound.exe",
];

/// Services de protection dont la désactivation compte (7040).
const PROTECTIONS: &[&str] = &[
    "windefend", "sense", "wdnissvc", "mpssvc", "eventlog", "wscsvc", "sepmasterservice", "ekrn", "avast! antivirus", "mbamservice", "nexlogagent",
];

fn compte_systeme(c: &str) -> bool {
    let c = c.rsplit('\\').next().unwrap_or(c);
    c.is_empty()
        || c == "-"
        || c.ends_with('$')
        || ["SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "ANONYMOUS LOGON"].iter().any(|s| s.eq_ignore_ascii_case(c))
        || c.starts_with("DWM-")
        || c.starts_with("UMFD-")
}

fn dernier(p: &str) -> &str {
    p.rsplit(['\\', '/']).next().unwrap_or(p)
}

fn couper(s: &str, n: usize) -> String {
    match s.char_indices().nth(n) {
        Some((i, _)) => format!("{}…", &s[..i]),
        None => s.to_string(),
    }
}

#[derive(Default)]
pub struct Filtre {
    /// Dernier envoi d'un fait identique.
    vus: HashMap<u64, i64>,
    pub sysmon: bool,
}

impl Filtre {
    /// Vrai si un fait identique est déjà parti dans les `duree` dernières millisecondes.
    fn deja_vu(&mut self, cle: u64, ts: i64, duree: i64) -> bool {
        if self.vus.len() > 2000 {
            self.vus.retain(|_, t| ts - *t < 15 * MINUTE);
            if self.vus.len() > 2000 {
                self.vus.clear();
            }
        }
        match self.vus.get(&cle) {
            Some(t) if ts - *t < duree && ts >= *t => true,
            _ => {
                self.vus.insert(cle, ts);
                false
            }
        }
    }

    /// `nommer` traduit un identifiant de compte Windows (SID) en nom.
    pub fn windows(&mut self, mut e: EvenementWindows, court: &'static str, nommer: &mut dyn FnMut(&str) -> Option<String>) -> Option<EvenementBrut<'static>> {
        match (court, e.code) {
            ("Security", 4624) => {
                let (u, ip, t) = (e.champ("TargetUserName"), e.champ("IpAddress"), e.champ("LogonType"));
                if compte_systeme(u) || matches!(t, "0" | "4" | "5") {
                    return None;
                }
                // Un partage de fichiers rouvre sans cesse la même session : une
                // fois toutes les dix minutes suffit, sauf juste après un échec.
                let cle = Hache::default().ajouter("ok").ajouter(u).ajouter(ip).ajouter(t).fin();
                if t == "3" && self.deja_vu(cle, e.ts, 10 * MINUTE) {
                    return None;
                }
            }
            ("Security", 4625) | ("Security", 4771) => {
                if e.code == 4771 && e.champ("TargetUserName").ends_with('$') {
                    return None;
                }
                let u = e.champ("TargetUserName").to_string();
                for t in ["3", "2", "7", "10", "11"] {
                    self.vus.remove(&Hache::default().ajouter("ok").ajouter(&u).ajouter(e.champ("IpAddress")).ajouter(t).fin());
                }
            }
            ("Security", 4616) => {
                // Windows recale l'heure en permanence : ne garder que les grands sauts.
                let d = |c: &str| crate::xml::date_iso(e.champ(c)).unwrap_or(0);
                if (d("NewTime") - d("PreviousTime")).abs() < 5 * MINUTE {
                    return None;
                }
            }
            ("Security", 4688) | ("Sysmon", 1) => {
                if e.code == 4688 && self.sysmon {
                    return None; // Sysmon décrit déjà ce lancement
                }
                let image = if e.code == 1 { "Image" } else { "NewProcessName" };
                let nom = dernier(e.champ(image)).to_ascii_lowercase();
                if !PROGRAMMES.contains(&nom.as_str()) {
                    return None;
                }
                let (cmd, u) = (e.champ("CommandLine"), if e.code == 1 { e.champ("User") } else { e.champ("SubjectUserName") });
                let cle = Hache::default().ajouter("cmd").ajouter(cmd).ajouter(&nom).ajouter(u).fin();
                // Un outil de supervision relance la même commande chaque minute.
                if self.deja_vu(cle, e.ts, if compte_systeme(u) { 60 * MINUTE } else { 2 * MINUTE }) {
                    return None;
                }
                for c in ["CommandLine", "ParentCommandLine"] {
                    if e.champ(c).len() > 2000 {
                        let v = couper(e.champ(c), 2000);
                        e.retirer(c);
                        e.champs.push((c.into(), v));
                    }
                }
            }
            ("Security", 4698) => {
                let x = e.retirer("TaskContent");
                let b = |n: &str| x.split_once(&format!("<{n}>")).and_then(|(_, r)| r.split_once(&format!("</{n}>"))).map(|(v, _)| crate::xml::decoder(v.trim())).unwrap_or_default();
                let cmd = format!("{} {}", b("Command"), b("Arguments"));
                if !cmd.trim().is_empty() {
                    e.champs.push(("Commande".into(), couper(cmd.trim(), 1000)));
                }
            }
            ("Security", 4728 | 4729 | 4732 | 4733 | 4756 | 4757) => {
                // « None » (513) : groupe par défaut de tout nouveau compte.
                if e.champ("TargetSid").ends_with("-513") {
                    return None;
                }
                if let Some(n) = nommer(e.champ("MemberSid")) {
                    e.champs.push(("MemberNom".into(), n));
                }
            }
            ("System", 19) => {
                // Même numéro chez d'autres programmes ; et les définitions de
                // l'antivirus arrivent plusieurs fois par jour.
                if e.fournisseur != "Microsoft-Windows-WindowsUpdateClient" || e.champ("updateTitle").contains("KB2267602") {
                    return None;
                }
            }
            ("System", 104 | 1074 | 6005 | 6006) => {
                if !matches!(e.fournisseur.as_str(), "Microsoft-Windows-Eventlog" | "User32" | "EventLog") {
                    return None;
                }
            }
            ("System", 7040) => {
                if !PROTECTIONS.contains(&e.champ("param4").to_ascii_lowercase().as_str()) {
                    return None;
                }
            }
            ("System", 7045) if e.fournisseur != "Service Control Manager" => return None,
            ("Application", _) => {
                if e.fournisseur != "MsiInstaller" {
                    return None;
                }
                e.champs.truncate(3);
            }
            ("PowerShell", 4104) => {
                let s = e.champ("ScriptBlockText");
                // Seuls les scripts jugés suspects par Windows (niveau 3), sauf les
                // modules de Windows lui-même, que cette analyse signale à tort.
                if e.niveau != 3 || s.contains("__cmdletization") || s.contains("Microsoft.PowerShell.Core\\Export-ModuleMember") || !matches!(e.champ("MessageNumber"), "" | "1") {
                    return None;
                }
                let v = couper(s, 2000);
                let cle = Hache::default().ajouter("ps").ajouter(&v).fin();
                if self.deja_vu(cle, e.ts, 10 * MINUTE) {
                    return None;
                }
                e.retirer("ScriptBlockText");
                e.champs.push(("ScriptBlockText".into(), v));
            }
            ("Firewall", _) if e.champ("SettingType") != "1" => return None,
            ("Partition", _) => {
                if e.champ("BusType") != "7" || matches!(e.champ("Capacity"), "0" | "") {
                    return None;
                }
                e.champs.retain(|(c, _)| matches!(c.as_str(), "BusType" | "Capacity" | "Manufacturer" | "Model" | "SerialNumber"));
            }
            _ => {}
        }
        // Qui est derrière ? Certains journaux ne donnent que l'identifiant.
        let sid = [e.champ("ModifyingUser"), e.sid.as_str()].into_iter().find(|s| s.starts_with("S-1-5-21-") || s.starts_with("S-1-12-")).map(String::from);
        if let Some(n) = sid.and_then(|s| nommer(&s)) {
            if e.champ("SubjectUserName").is_empty() {
                e.champs.push(("Utilisateur".into(), n));
            }
        }
        let mut b = EvenementBrut::nouveau(Source::Windows, e.ts).origine(court).code(e.code).position(court, e.numero);
        for (c, v) in e.champs {
            if !v.is_empty() && v != "-" && v != "%%1793" && !INUTILES.contains(&c.as_str()) {
                b.donnees.mettre(c, v);
            }
        }
        Some(b)
    }

    /// Linux : écarte les lignes sans intérêt des programmes suivis.
    #[cfg_attr(windows, allow(dead_code))]
    pub fn linux(&mut self, programme: &str, message: &str) -> bool {
        let p = programme.trim_end_matches(']');
        let m = message.trim_start();
        match p {
            "sshd" | "sshd-session" | "sshd-auth" => {
                // Détails de protocole : utiles au dépannage, pas à la sécurité.
                !(m.starts_with("Received disconnect")
                    || m.starts_with("Disconnected from user")
                    || m.starts_with("Disconnected from ") && !m.contains("invalid user") && !m.contains("authenticating user")
                    || m.starts_with("Connection from")
                    || m.starts_with("Server listening")
                    || m.starts_with("pam_unix(sshd:auth)")
                    || m.starts_with("PAM ")
                    || m.starts_with("pam_unix(sshd:session): session opened")
                    || m.starts_with("Postponed")
                    || m.starts_with("banner exchange")
                    || m.starts_with("kex_")
                    || m.starts_with("error: kex")
                    || m.starts_with("ssh_dispatch")
                    || m.starts_with("Unable to negotiate"))
            }
            "sudo" | "sudo-rs" | "su" | "su-l" => !m.starts_with("pam_"),
            "login" | "lightdm" | "sddm" | "gdm-password" => m.starts_with("pam_") || m.starts_with("FAILED LOGIN"),
            _ => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xml::lire;

    fn passer(f: &mut Filtre, x: &str, court: &'static str) -> Option<EvenementBrut<'static>> {
        let mut nommer = |s: &str| (s == "S-1-5-21-1326781838-1725453237-3268527573-1003").then(|| "PC\\nx_essai".to_string());
        f.windows(lire(x).unwrap(), court, &mut nommer)
    }

    #[test]
    fn echantillons_reels() {
        let mut f = Filtre::default();
        let e = passer(&mut f, include_str!("../echantillons/4732.xml"), "Security").unwrap();
        assert_eq!(e.donnees.get("MemberNom"), Some("PC\\nx_essai"));
        assert_eq!(e.donnees.get("SubjectLogonId"), None);
        let e = passer(&mut f, include_str!("../echantillons/4698.xml"), "Security").unwrap();
        assert_eq!(e.donnees.get("Commande"), Some("powershell.exe -w hidden -c exit"));
        assert_eq!(e.donnees.get("TaskContent"), None);
        // Module réseau de Windows, signalé à tort comme suspect.
        assert!(passer(&mut f, include_str!("../echantillons/4104.xml"), "PowerShell").is_none());
        // Changement d'heure de 7 minutes : gardé.
        assert!(passer(&mut f, include_str!("../echantillons/4616.xml"), "Security").is_some());
        assert!(passer(&mut f, include_str!("../echantillons/7045.xml"), "System").is_some());
        // taskhostw.exe : programme banal.
        assert!(passer(&mut f, include_str!("../echantillons/4688.xml"), "Security").is_none());
    }

    #[test]
    fn connexions_repetees_condensees() {
        let mut f = Filtre::default();
        let x = include_str!("../echantillons/4624.xml");
        assert!(passer(&mut f, x, "Security").is_some());
        assert!(passer(&mut f, x, "Security").is_none(), "même session de partage : une seule fois");
        // Un échec pour ce compte : la prochaine réussite doit repasser.
        let mut e = lire(include_str!("../echantillons/4625.xml")).unwrap();
        e.ts += 1;
        f.windows(e, "Security", &mut |_| None);
        assert!(passer(&mut f, x, "Security").is_some());
    }

    #[test]
    fn lignes_ssh() {
        let mut f = Filtre::default();
        assert!(f.linux("sshd-session", "Failed password for root from 1.2.3.4 port 1 ssh2"));
        assert!(f.linux("sshd-session", "Disconnected from invalid user bob 1.2.3.4 port 1 [preauth]"));
        assert!(!f.linux("sshd-session", "Disconnected from user bob 1.2.3.4 port 1"));
        assert!(!f.linux("sshd", "Received disconnect from 1.2.3.4 port 1:11: disconnected by user"));
        assert!(f.linux("useradd", "new user: name=bob, UID=1001"));
        assert!(!f.linux("sudo", "pam_unix(sudo:session): session opened for user root(uid=0) by (uid=1000)"));
    }

    #[test]
    fn canaux_bien_formes() {
        for (_, court, codes) in CANAUX {
            assert!(!codes.is_empty() && !court.contains(' '));
        }
    }
}
