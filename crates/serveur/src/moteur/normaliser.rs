//! Transforme un événement brut (texte Linux, champs Windows) en événement
//! normalisé. L'agent reste volontairement simple : améliorer cette lecture ne
//! demande de mettre à jour que le serveur.

use super::evenement::{est_compte_systeme, nom_court, nom_fichier, Action, Evenement, Mode, Texte};
use nexlog_commun::Source;
use std::borrow::Cow;

pub fn normaliser(e: &mut Evenement, source: Source) {
    match source {
        Source::Windows => windows(e),
        Source::Journal | Source::Fichier => linux(e),
        Source::Integrite => integrite(e),
        Source::Agent | Source::Serveur => interne(e),
    }
    // « DOMAINE\paul », « paul@domaine » et « paul » désignent la même personne.
    raccourcir(&mut e.compte);
    raccourcir(&mut e.cible);
    if matches!(e.ip.as_ref(), "127.0.0.1" | "::1" | "0.0.0.0" | "::" | "LOCAL") {
        e.ip = Cow::Borrowed("");
    }
    if let Some(v4) = e.ip.strip_prefix("::ffff:") {
        e.ip = Cow::Owned(v4.to_string());
    }
}

fn raccourcir(c: &mut Texte) {
    let court = nom_court(c);
    if court.len() != c.len() {
        *c = Cow::Owned(court.to_string());
    }
}

/// Découpe un `Cow` sans copier quand il emprunte déjà le texte reçu.
fn tranche<'a>(c: &Texte<'a>, debut: usize, fin: usize) -> Texte<'a> {
    match c {
        Cow::Borrowed(s) => Cow::Borrowed(&s[debut..fin]),
        Cow::Owned(s) => Cow::Owned(s[debut..fin].to_string()),
    }
}

/// Extrait la tranche `sous` (issue de `c`) sous forme de `Cow`.
fn part<'a>(c: &Texte<'a>, sous: &str) -> Texte<'a> {
    let d = sous.as_ptr() as usize - c.as_ptr() as usize;
    tranche(c, d, d + sous.len())
}

fn apres<'t>(t: &'t str, marque: &str) -> Option<&'t str> {
    t.find(marque).map(|i| &t[i + marque.len()..])
}

fn entre<'t>(t: &'t str, a: &str, b: &str) -> Option<&'t str> {
    let r = apres(t, a)?;
    Some(match r.find(b) {
        Some(i) => &r[..i],
        None => r,
    })
}

// ───────────────────────────── Linux ─────────────────────────────

fn linux(e: &mut Evenement) {
    let origine = e.origine.trim_end_matches(']').to_string();
    let base = nom_fichier(&origine);
    let m = e.message.clone();
    let t = m.trim();
    match base {
        "sshd" | "sshd-session" | "sshd-auth" => ssh(e, &m, t),
        "sudo" | "sudo-rs" | "sudo-i" => sudo(e, &m, t),
        "su" | "su-l" | "su-rs" => su(e, &m, t),
        "useradd" | "adduser" | "usermod" | "userdel" | "groupadd" | "groupdel" | "groupmod" | "gpasswd"
        | "passwd" | "chpasswd" | "chage" | "newusers" => comptes_linux(e, &m, t),
        "crontab" => {
            // « (bob) REPLACE (bob) »
            if t.contains(") REPLACE (") {
                e.action = Action::TacheCreee;
                e.compte = part(&m, entre(t, "(", ")").unwrap_or(""));
                e.service = Cow::Borrowed("crontab");
            }
        }
        "pkexec" => {
            // « bob: Executing command [USER=root] … [COMMAND=/usr/bin/true] »
            if let Some(i) = t.find(": Executing command") {
                e.action = Action::ElevationOk;
                e.compte = part(&m, &t[..i]);
                e.cible = part(&m, entre(t, "[USER=", "]").unwrap_or("root"));
                e.commande = part(&m, entre(t, "[COMMAND=", "]").unwrap_or(""));
            }
        }
        "systemd" => systemd(e, t),
        "kernel" => usb(e),
        "clamd" | "clamscan" | "clamonacc" => {
            // « /tmp/eicar.com: Win.Test.EICAR_HDB-1 FOUND »
            if let Some(g) = t.strip_suffix(" FOUND") {
                if let Some(i) = g.rfind(": ") {
                    e.action = Action::AntivirusMenace;
                    e.fichier = part(&m, &g[..i]);
                    e.menace = part(&m, &g[i + 2..]);
                }
            }
        }
        "unattended-upgrade" | "unattended-upgrades" | "apt" | "dnf" | "dnf-automatic" | "PackageKit" | "yum" | "zypper" => {
            e.action = Action::MajSysteme;
        }
        "nexlog-agent" | "nexlog-serveur" => {}
        _ => pam(e, &m, t),
    }
}

fn ssh<'a>(e: &mut Evenement<'a>, m: &Texte<'a>, mut t: &str) {
    e.mode = Mode::Distance;
    e.processus = Cow::Borrowed("sshd");
    // rsyslog condense : « message repeated 3 times: [ Failed password … ] »
    if let Some(r) = t.strip_prefix("message repeated ") {
        if let (Some(n), Some(reste)) = (r.split(' ').next(), entre(r, "[ ", "]")) {
            e.nombre = n.parse().unwrap_or(1).clamp(1, 1000);
            t = reste.trim();
        }
    }
    let proprietaire = m.clone();
    let adresse = |e: &mut Evenement<'a>, reste: &str| {
        // « paul from 192.0.2.4 port 51514 ssh2 » (le nom peut contenir des espaces)
        if let Some(i) = reste.rfind(" from ") {
            e.compte = copie(&proprietaire, reste[..i].trim());
            let r = &reste[i + 6..];
            let fin = r.find(' ').unwrap_or(r.len());
            e.ip = copie(&proprietaire, &r[..fin]);
        }
    };
    if let Some(r) = t.strip_prefix("Failed ") {
        // « Failed password for invalid user admin from … »
        let Some((methode, reste)) = r.split_once(" for ") else { return };
        if methode == "none" {
            return;
        }
        e.action = Action::ConnexionEchec;
        let (existe, reste) = match reste.strip_prefix("invalid user ") {
            Some(x) => (false, x),
            None => (true, reste),
        };
        e.existe = Some(existe);
        e.motif = Cow::Borrowed(match (existe, methode) {
            (false, _) => "ce compte n'existe pas",
            (_, "publickey") => "clé refusée",
            _ => "mot de passe incorrect",
        });
        adresse(e, reste);
    } else if let Some(r) = t.strip_prefix("Accepted ") {
        let Some((methode, reste)) = r.split_once(" for ") else { return };
        e.action = Action::ConnexionOk;
        e.motif = Cow::Borrowed(if methode.starts_with("publickey") { "par clé" } else { "par mot de passe" });
        e.existe = Some(true);
        adresse(e, reste);
    } else if let Some(r) = t.strip_prefix("User ") {
        if t.contains(" not allowed because ") {
            e.action = Action::ConnexionEchec;
            e.motif = Cow::Borrowed("ce compte n'a pas le droit de se connecter à distance");
            e.existe = Some(true);
            adresse(e, r);
        }
    } else if let Some(r) = t.strip_prefix("Invalid user ") {
        // Suivi d'un « Failed password for invalid user » si les mots de passe
        // sont acceptés : compter les deux doublerait les tentatives.
        e.action = Action::ConnexionAbandon;
        e.existe = Some(false);
        adresse(e, r);
    } else if let Some(r) = t
        .strip_prefix("Connection closed by ")
        .or_else(|| t.strip_prefix("Disconnected from "))
        .or_else(|| t.strip_prefix("Connection reset by "))
    {
        // « … invalid user bob 192.0.2.4 port 40022 [preauth] » : personne n'est
        // entré. Bruit de fond habituel d'un serveur SSH bien réglé.
        for (p, existe) in [("invalid user ", false), ("authenticating user ", true)] {
            if let Some(x) = r.strip_prefix(p) {
                e.action = Action::ConnexionAbandon;
                e.existe = Some(existe);
                if let Some(i) = x.find(" port ") {
                    if let Some(j) = x[..i].rfind(' ') {
                        e.compte = copie(m, x[..j].trim());
                        e.ip = copie(m, &x[j + 1..i]);
                    }
                }
                return;
            }
        }
    } else if let Some(r) = t.strip_prefix("pam_unix(sshd:session): session closed for user ") {
        e.action = Action::Deconnexion;
        e.compte = copie(m, r.split(' ').next().unwrap_or(""));
    }
}

/// Comme `part`, mais accepte aussi un texte qui ne vient pas de `c`.
fn copie<'a>(c: &Texte<'a>, sous: &str) -> Texte<'a> {
    let (a, b) = (c.as_ptr() as usize, sous.as_ptr() as usize);
    if b >= a && b + sous.len() <= a + c.len() {
        part(c, sous)
    } else {
        Cow::Owned(sous.to_string())
    }
}

fn sudo<'a>(e: &mut Evenement<'a>, m: &Texte<'a>, t: &str) {
    // « bob : TTY=pts/0 ; PWD=/home/bob ; USER=root ; COMMAND=/usr/bin/apt update »
    if t.starts_with("pam_unix(") || t.starts_with("pam_") {
        return; // résumé par la ligne principale de sudo
    }
    let Some((qui, reste)) = t.split_once(" : ") else { return };
    if qui.contains(' ') {
        return;
    }
    e.compte = copie(m, qui.trim());
    e.cible = copie(m, entre(reste, "USER=", " ;").unwrap_or("root").trim());
    if let Some(c) = apres(reste, "COMMAND=") {
        e.commande = copie(m, c.trim());
    }
    e.action = if reste.contains("incorrect password attempt") || reste.contains("a password is required") {
        e.nombre = reste.split(' ').next().and_then(|n| n.parse().ok()).unwrap_or(1).clamp(1, 100);
        Action::ElevationEchec
    } else if reste.contains("NOT in sudoers") || reste.contains("command not allowed") || reste.contains("NOT authorized") {
        Action::ElevationRefusee
    } else if !e.commande.is_empty() {
        Action::ElevationOk
    } else {
        Action::Autre
    };
}

fn su<'a>(e: &mut Evenement<'a>, m: &Texte<'a>, t: &str) {
    // « (to root) bob on pts/0 » ou « FAILED SU (to root) bob on pts/0 »
    let (echec, r) = match t.strip_prefix("FAILED SU ") {
        Some(r) => (true, r),
        None => (false, t),
    };
    if !r.starts_with("(to ") {
        return;
    }
    e.cible = copie(m, entre(r, "(to ", ")").unwrap_or("root"));
    e.compte = copie(m, entre(r, ") ", " on ").unwrap_or("").trim());
    e.commande = Cow::Borrowed("su");
    e.action = if echec { Action::ElevationEchec } else { Action::ElevationOk };
}

fn comptes_linux<'a>(e: &mut Evenement<'a>, m: &Texte<'a>, t: &str) {
    let entre_quotes = |x: &str| -> Option<(usize, usize)> {
        let i = x.find('\'')?;
        let j = x[i + 1..].find('\'')?;
        Some((i + 1, i + 1 + j))
    };
    if let Some(r) = t.strip_prefix("new user: name=") {
        // « new user: name=bob, UID=1001, GID=1001, home=/home/bob, shell=/bin/bash, from=/dev/pts/0 »
        e.action = Action::CompteCree;
        e.cible = copie(m, r.split(',').next().unwrap_or("").trim());
        let uid = entre(r, "UID=", ",").unwrap_or("");
        let shell = entre(r, "shell=", ",").unwrap_or("");
        if uid == "0" {
            e.action = Action::CompteRootCree;
        }
        // Les logiciels créent des comptes techniques sans accès : c'est normal.
        let systeme = uid.parse::<u32>().map(|u| u > 0 && u < 1000).unwrap_or(false);
        if systeme {
            let sans_acces = shell.contains("nologin") || shell.ends_with("/false");
            e.motif = Cow::Borrowed(if sans_acces { "compte technique" } else { "compte système" });
        }
    } else if t.starts_with("delete user ") {
        e.action = Action::CompteSupprime;
        if let Some((i, j)) = entre_quotes(t) {
            e.cible = copie(m, &t[i..j]);
        }
    } else if let Some(i) = t.find("' to group '") {
        // « add 'bob' to group 'sudo' » ; ignorer « to shadow group », c'est la même action.
        if let Some(d) = t[..i].rfind('\'') {
            e.action = Action::GroupeAjout;
            e.cible = copie(m, &t[d + 1..i]);
            let g = &t[i + 12..];
            e.groupe = copie(m, &g[..g.find('\'').unwrap_or(g.len())]);
        }
    } else if t.starts_with("user ") && t.contains(" added by ") && t.contains(" to group ") {
        // gpasswd : « user bob added by root to group sudo »
        e.action = Action::GroupeAjout;
        e.cible = copie(m, entre(t, "user ", " added by").unwrap_or(""));
        e.compte = copie(m, entre(t, "added by ", " to group").unwrap_or(""));
        e.groupe = copie(m, apres(t, " to group ").unwrap_or("").trim());
    } else if t.starts_with("user ") && t.contains(" removed by ") && t.contains(" from group ") {
        e.action = Action::GroupeRetrait;
        e.cible = copie(m, entre(t, "user ", " removed by").unwrap_or(""));
        e.compte = copie(m, entre(t, "removed by ", " from group").unwrap_or(""));
        e.groupe = copie(m, apres(t, " from group ").unwrap_or("").trim());
    } else if let Some(r) = apres(t, "password changed for ") {
        e.action = Action::MdpChange;
        e.cible = copie(m, r.split(' ').next().unwrap_or(""));
    }
}

fn systemd(e: &mut Evenement, t: &str) {
    // « Stopped ufw.service - Uncomplicated firewall. » ; les anciennes versions ne
    // nomment pas le service, l'agent l'ajoute alors devant : « ufw.service: Stopped … ».
    let (unite, t) = match t.split_once(": ") {
        Some((u, r)) if u.ends_with(".service") && !u.contains(' ') => (u.to_string(), r),
        _ => match t.split(' ').find(|p| p.ends_with(".service")) {
            Some(u) => (u.to_string(), t),
            None => return,
        },
    };
    let nom = unite.trim_end_matches(".service");
    if matches!(nom, "apt-daily-upgrade" | "apt-daily" | "dnf-automatic" | "dnf-automatic-install" | "packagekit" | "unattended-upgrades") {
        e.action = Action::MajSysteme;
        return;
    }
    e.action = if t.starts_with("Stopped ") {
        Action::ServiceArrete
    } else if t.starts_with("Started ") || t.starts_with("Finished ") {
        Action::ServiceDemarre
    } else {
        return;
    };
    e.service = Cow::Owned(nom.to_string());
}

fn usb(e: &mut Evenement) {
    // L'agent assemble les lignes du noyau en un seul événement.
    if e.donnees.get("usb").is_some() {
        e.action = Action::UsbBranche;
        let nom = [e.prendre("fabricant"), e.prendre("produit")].join(" ");
        e.appareil = Cow::Owned(nom.trim().to_string());
    }
}

/// Autres programmes qui ouvrent des sessions via PAM : écran de connexion,
/// console, bureau à distance libre, messagerie…
fn pam<'a>(e: &mut Evenement<'a>, m: &Texte<'a>, t: &str) {
    if let Some(r) = t.strip_prefix("FAILED LOGIN ") {
        e.action = Action::ConnexionEchec;
        e.mode = Mode::Clavier;
        e.compte = copie(m, entre(r, "FOR '", "'").unwrap_or(""));
        e.motif = Cow::Borrowed("mot de passe incorrect");
        return;
    }
    let Some(r) = t.strip_prefix("pam_unix(").or_else(|| t.strip_prefix("pam_sss(")) else { return };
    let Some((quoi, reste)) = r.split_once("): ") else { return };
    let (service, phase) = quoi.split_once(':').unwrap_or((quoi, ""));
    if matches!(service, "cron" | "crond" | "systemd-user" | "sudo" | "sudo-i" | "su" | "su-l" | "runuser" | "runuser-l" | "sshd" | "polkit-1" | "gdm-launch-environment") {
        return;
    }
    let local = service.starts_with("gdm") || matches!(service, "login" | "lightdm" | "sddm" | "kde" | "xdm" | "greetd");
    e.mode = if local { Mode::Clavier } else { Mode::Distance };
    e.processus = Cow::Owned(service.to_string());
    if phase == "session" {
        if let Some(u) = reste.strip_prefix("session opened for user ") {
            e.action = Action::ConnexionOk;
            let fin = u.find(['(', ' ']).unwrap_or(u.len());
            e.compte = copie(m, &u[..fin]);
        }
    } else if phase == "auth" && reste.starts_with("authentication failure") {
        e.action = Action::ConnexionEchec;
        e.motif = Cow::Borrowed("mot de passe incorrect");
        e.ip = copie(m, entre(reste, "rhost=", " ").unwrap_or("").trim());
        // « user= » est le dernier champ ; « ruser= » le précède.
        if let Some(i) = reste.rfind(" user=") {
            e.compte = copie(m, reste[i + 6..].trim());
        }
    }
}

// ───────────────────────────── Windows ─────────────────────────────

/// Codes d'échec d'ouverture de session, tels que Windows les écrit.
fn motif_windows(code: &str) -> (&'static str, Option<bool>) {
    match code.to_ascii_lowercase().as_str() {
        "0xc000006a" | "0x18" => ("mot de passe incorrect", Some(true)),
        "0xc0000064" | "0x6" => ("ce compte n'existe pas", Some(false)),
        "0xc0000234" => ("compte verrouillé", Some(true)),
        "0xc0000072" | "0x12" => ("compte désactivé", Some(true)),
        "0xc000006f" => ("hors des heures autorisées", Some(true)),
        "0xc0000070" => ("poste non autorisé", Some(true)),
        "0xc0000071" | "0x17" => ("mot de passe expiré", Some(true)),
        "0xc0000193" => ("compte expiré", Some(true)),
        "0xc0000224" => ("mot de passe à changer", Some(true)),
        "0xc0000133" => ("horloges désynchronisées", None),
        "0xc000015b" => ("ce type de connexion n'est pas autorisé", Some(true)),
        "0xc0000413" => ("machine non autorisée pour ce compte", Some(true)),
        "0xc000006d" => ("identifiants incorrects", None),
        _ => ("connexion refusée", None),
    }
}

fn mode_windows(t: &str) -> Mode {
    match t {
        "2" | "11" => Mode::Clavier,
        "7" | "13" => Mode::Deverrouillage,
        "10" | "12" => Mode::Distance,
        "3" | "8" => Mode::Reseau,
        "0" | "4" | "5" => Mode::Automatique,
        _ => Mode::Inconnu,
    }
}

/// Groupes qui donnent la maîtrise d'une machine ou du domaine, repérés par
/// leur identifiant : leur nom change avec la langue de Windows.
pub fn groupe_sensible_sid(sid: &str) -> bool {
    matches!(
        sid,
        "S-1-5-32-544" | "S-1-5-32-548" | "S-1-5-32-549" | "S-1-5-32-551" | "S-1-5-32-555" | "S-1-5-32-580"
    ) || (sid.starts_with("S-1-5-21-") && ["-512", "-518", "-519", "-520"].iter().any(|f| sid.ends_with(f)))
}

fn windows(e: &mut Evenement) {
    let canal = e.origine.to_string();
    match (canal.as_str(), e.code) {
        ("Security", c) => securite_windows(e, c),
        ("System", 7045) => {
            e.action = Action::ServiceCree;
            e.service = e.prendre("ServiceName");
            e.fichier = e.prendre("ImagePath");
            e.commande = e.fichier.clone();
            e.compte = e.prendre("Utilisateur");
        }
        ("System", 7040) => {
            // Le libellé (« disabled ») est traduit : seul le nom court est stable.
            let service = e.prendre("param4");
            let nouveau = e.prendre("param3").to_lowercase();
            if nouveau.contains("disab") || nouveau.contains("sactiv") {
                e.action = Action::ServiceDesactive;
                e.service = service;
                e.compte = e.prendre("Utilisateur");
            }
        }
        ("System", 104) => {
            e.action = Action::JournalEfface;
            e.compte = e.prendre("SubjectUserName");
            e.fichier = e.prendre("Channel");
        }
        ("System", 1074) => {
            e.action = Action::SystemeArrete;
            e.compte = e.prendre("param7");
        }
        ("System", 6006) => e.action = Action::SystemeArrete,
        ("System", 6005) => e.action = Action::SystemeDemarre,
        ("System", 19) | ("System", 43) => {
            e.action = Action::MajSysteme;
            e.fichier = e.prendre("updateTitle");
        }
        ("Application", 1033) | ("Application", 11707) => {
            e.action = Action::LogicielInstalle;
            e.fichier = premier_champ(e);
        }
        ("Defender", c) => defender(e, c),
        ("PowerShell", 4104) => {
            e.action = Action::ScriptSuspect;
            e.commande = e.prendre("ScriptBlockText");
            e.fichier = e.prendre("Path");
            e.compte = e.prendre("Utilisateur");
            e.processus = Cow::Borrowed("powershell.exe");
        }
        ("Firewall", 2003) | ("Firewall", 2082) => {
            // SettingType 1 = « pare-feu activé », valeur en hexadécimal.
            if e.donnees.get("SettingType") == Some("1") {
                let coupe = e.donnees.get("SettingValue").map(|v| v.bytes().all(|c| c == b'0')).unwrap_or(false);
                e.action = if coupe { Action::ParefeuDesactive } else { Action::ParefeuActive };
                e.compte = e.prendre("Utilisateur");
                e.processus = Cow::Owned(nom_fichier(&e.prendre("ModifyingApplication")).to_string());
                e.service = Cow::Borrowed(match e.donnees.get("Profiles") {
                    Some("1") => "réseau d'entreprise",
                    Some("2") => "réseau privé",
                    Some("4") => "réseau public",
                    _ => "tous les réseaux",
                });
            }
        }
        ("Partition", 1006) => {
            // BusType 7 = USB ; capacité 0 = débranchement.
            if e.donnees.get("BusType") == Some("7") && e.donnees.get("Capacity").map(|c| c != "0").unwrap_or(false) {
                e.action = Action::UsbBranche;
                let nom = [e.prendre("Manufacturer"), e.prendre("Model")].join(" ");
                e.appareil = Cow::Owned(nom.split_whitespace().filter(|m| *m != "NULL").collect::<Vec<_>>().join(" "));
            }
        }
        ("TaskScheduler", 106) => {
            e.action = Action::TacheCreee;
            e.service = e.prendre("TaskName");
            e.compte = e.prendre("UserContext");
        }
        ("Sysmon", 1) => {
            e.action = Action::ProgrammeLance;
            e.fichier = e.prendre("Image");
            e.processus = Cow::Owned(nom_fichier(&e.fichier).to_string());
            e.commande = e.prendre("CommandLine");
            e.parent = Cow::Owned(nom_fichier(&e.prendre("ParentImage")).to_string());
            e.compte = e.prendre("User");
        }
        _ => {}
    }
}

fn premier_champ<'a>(e: &Evenement<'a>) -> Texte<'a> {
    e.donnees.0.first().map(|(_, v)| v.clone()).unwrap_or(Cow::Borrowed(""))
}

fn securite_windows(e: &mut Evenement, code: u32) {
    match code {
        4624 | 4625 => {
            e.compte = e.prendre("TargetUserName");
            e.ip = e.prendre("IpAddress");
            e.mode = mode_windows(e.donnees.get("LogonType").unwrap_or(""));
            e.processus = Cow::Owned(nom_fichier(&e.prendre("ProcessName")).to_string());
            if code == 4624 {
                if est_compte_systeme(&e.compte) || e.mode == Mode::Automatique {
                    return;
                }
                e.action = Action::ConnexionOk;
                e.existe = Some(true);
            } else {
                e.action = Action::ConnexionEchec;
                // Compte verrouillé : le code utile est dans Status, SubStatus vaut 0.
                let sous = e.donnees.get("SubStatus").filter(|s| *s != "0x0");
                let (motif, existe) = motif_windows(sous.or(e.donnees.get("Status")).unwrap_or(""));
                e.motif = Cow::Borrowed(motif);
                e.existe = existe;
            }
        }
        4771 => {
            e.action = Action::ConnexionEchec;
            e.compte = e.prendre("TargetUserName");
            e.ip = e.prendre("IpAddress");
            e.mode = Mode::Reseau;
            let (motif, existe) = motif_windows(e.donnees.get("Status").unwrap_or(""));
            e.motif = Cow::Borrowed(motif);
            e.existe = existe;
        }
        4740 => {
            e.action = Action::CompteVerrouille;
            e.cible = e.prendre("TargetUserName");
            e.compte = e.cible.clone();
            e.appareil = e.prendre("TargetDomainName");
        }
        4767 => {
            e.action = Action::CompteDeverrouille;
            e.cible = e.prendre("TargetUserName");
            e.compte = e.prendre("SubjectUserName");
        }
        4720 | 4722 | 4723 | 4724 | 4725 | 4726 => {
            e.cible = e.prendre("TargetUserName");
            e.compte = e.prendre("SubjectUserName");
            e.action = match code {
                4720 => Action::CompteCree,
                4722 => Action::CompteActive,
                4723 => Action::MdpChange,
                4724 => Action::MdpReinitialise,
                4725 => Action::CompteDesactive,
                _ => Action::CompteSupprime,
            };
            // Windows crée lui-même ces comptes pendant son installation.
            if code == 4720 && est_compte_systeme(&e.cible) {
                e.motif = Cow::Borrowed("compte technique");
            }
        }
        4728 | 4732 | 4756 | 4729 | 4733 | 4757 => {
            e.action = if matches!(code, 4728 | 4732 | 4756) { Action::GroupeAjout } else { Action::GroupeRetrait };
            e.groupe = e.prendre("TargetUserName");
            e.compte = e.prendre("SubjectUserName");
            // Pour un compte local, Windows ne donne que l'identifiant : l'agent
            // l'a traduit en nom dans « MemberNom ».
            let nom = e.prendre("MemberNom");
            e.cible = if !nom.is_empty() {
                nom
            } else {
                let n = e.prendre("MemberName"); // « CN=Paul,OU=… »
                match n.strip_prefix("CN=") {
                    Some(r) => Cow::Owned(r.split(',').next().unwrap_or("").to_string()),
                    None if !n.is_empty() => n,
                    None => e.prendre("MemberSid"),
                }
            };
        }
        4697 => {
            e.action = Action::ServiceCree;
            e.service = e.prendre("ServiceName");
            e.fichier = e.prendre("ServiceFileName");
            e.commande = e.fichier.clone();
            e.compte = e.prendre("SubjectUserName");
        }
        4698 => {
            e.action = Action::TacheCreee;
            e.service = e.prendre("TaskName");
            e.compte = e.prendre("SubjectUserName");
            e.commande = e.prendre("Commande"); // extrait par l'agent du XML de la tâche
        }
        4719 => {
            e.action = Action::AuditModifie;
            e.compte = e.prendre("SubjectUserName");
            // %%8448 = succès retiré, %%8450 = échec retiré : la surveillance baisse.
            let c = e.donnees.get("AuditPolicyChanges").unwrap_or("");
            let retrait = c.contains("%%8448") || c.contains("%%8450");
            e.motif = Cow::Borrowed(if retrait { "surveillance réduite" } else { "surveillance étendue" });
        }
        1102 => {
            e.action = Action::JournalEfface;
            e.compte = e.prendre("SubjectUserName");
            e.fichier = Cow::Borrowed("Security");
        }
        4616 => {
            e.action = Action::HeureModifiee;
            e.compte = e.prendre("SubjectUserName");
            e.processus = Cow::Owned(nom_fichier(&e.prendre("ProcessName")).to_string());
        }
        4688 => {
            e.action = Action::ProgrammeLance;
            e.fichier = e.prendre("NewProcessName");
            e.processus = Cow::Owned(nom_fichier(&e.fichier).to_string());
            e.commande = e.prendre("CommandLine");
            e.parent = Cow::Owned(nom_fichier(&e.prendre("ParentProcessName")).to_string());
            let cible = e.prendre("TargetUserName");
            e.compte = if cible.is_empty() { e.prendre("SubjectUserName") } else { cible };
        }
        _ => {}
    }
}

fn defender(e: &mut Evenement, code: u32) {
    match code {
        1006 | 1116 => {
            e.action = Action::AntivirusMenace;
        }
        1007 | 1117 => {
            // Un nettoyage qui échoue porte un code d'erreur non nul.
            let echec = e.donnees.get("Error Code").map(|c| !matches!(c, "0x00000000" | "0x0" | "0")).unwrap_or(false);
            e.action = if echec { Action::AntivirusEchec } else { Action::AntivirusNettoye };
        }
        1008 | 1118 | 1119 => e.action = Action::AntivirusEchec,
        5001 | 5010 | 5012 => {
            e.action = Action::AntivirusDesactive;
            e.compte = e.prendre("Utilisateur");
            return;
        }
        5000 | 5009 | 5011 => {
            e.action = Action::AntivirusActive;
            return;
        }
        _ => return,
    }
    e.menace = e.prendre("Threat Name");
    e.compte = e.prendre("Detection User");
    e.processus = Cow::Owned(nom_fichier(&e.prendre("Process Name")).to_string());
    // « file:_C:\Users\paul\eicar.com; containerfile:… »
    let chemin = e.prendre("Path");
    let c = chemin.split(';').next().unwrap_or("").trim();
    let c = c.split_once(":_").map(|(_, r)| r).unwrap_or(c);
    e.fichier = Cow::Owned(c.to_string());
}

// ─────────────────────── Intégrité et événements internes ───────────────────────

fn integrite(e: &mut Evenement) {
    e.fichier = e.prendre("fichier");
    e.compte = e.prendre("compte");
    match e.donnees.get("type").unwrap_or("") {
        "cle_ssh" => {
            e.action = Action::CleSshAjoutee;
            e.cible = e.prendre("cible");
            e.appareil = e.prendre("commentaire");
        }
        "compte_root" => {
            e.action = Action::CompteRootCree;
            e.cible = e.prendre("cible");
        }
        "demarrage_auto" => {
            e.action = Action::DemarrageAuto;
            e.service = e.prendre("nom");
            e.commande = e.prendre("commande");
        }
        _ => {
            e.action = Action::FichierModifie;
            e.groupe = e.prendre("categorie");
            e.motif = e.prendre("changement");
        }
    }
}

fn interne(e: &mut Evenement) {
    e.compte = e.prendre("compte");
    e.ip = e.prendre("ip");
    e.motif = e.prendre("motif");
    e.action = match e.origine.as_ref() {
        "demarrage" => Action::AgentDemarre,
        "arret_machine" => Action::SystemeArrete,
        "arret_service" => Action::AgentArrete,
        "muet" => Action::AgentMuet,
        "console_echec" => {
            e.mode = Mode::Distance;
            Action::ConsoleEchec
        }
        "console_ok" => {
            e.mode = Mode::Distance;
            Action::ConsoleOk
        }
        "test" => Action::TestInstallation,
        _ => Action::Autre,
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use nexlog_commun::EvenementBrut;

    fn linux(origine: &'static str, message: &'static str) -> Evenement<'static> {
        let b = EvenementBrut::nouveau(Source::Journal, 0).origine(origine).message(message);
        let mut e = Evenement::depuis(b, 1, "SRV");
        normaliser(&mut e, Source::Journal);
        e
    }
    fn win(canal: &'static str, code: u32, champs: &[(&'static str, &'static str)]) -> Evenement<'static> {
        let mut b = EvenementBrut::nouveau(Source::Windows, 0).origine(canal).code(code);
        for (c, v) in champs {
            b.donnees.mettre(*c, *v);
        }
        let mut e = Evenement::depuis(b, 1, "PC");
        normaliser(&mut e, Source::Windows);
        e
    }

    #[test]
    fn ssh_echecs_et_succes() {
        let e = linux("sshd-session", "Failed password for invalid user admin from 203.0.113.9 port 4022 ssh2");
        assert_eq!((e.action, e.compte.as_ref(), e.ip.as_ref()), (Action::ConnexionEchec, "admin", "203.0.113.9"));
        assert_eq!(e.existe, Some(false));
        assert!(matches!(e.compte, Cow::Borrowed(_)), "aucune copie attendue");
        let e = linux("sshd", "Accepted publickey for paul from 192.168.1.8 port 5022 ssh2: ED25519 SHA256:abc");
        assert_eq!((e.action, e.compte.as_ref(), e.motif.as_ref()), (Action::ConnexionOk, "paul", "par clé"));
        let e = linux("sshd", "message repeated 3 times: [ Failed password for root from 10.0.0.9 port 22 ssh2]");
        assert_eq!((e.action, e.nombre, e.compte.as_ref()), (Action::ConnexionEchec, 3, "root"));
        let e = linux("sshd", "Connection closed by invalid user test 10.0.0.9 port 40022 [preauth]");
        assert_eq!((e.action, e.compte.as_ref(), e.ip.as_ref()), (Action::ConnexionAbandon, "test", "10.0.0.9"));
        let e = linux("sshd", "User bob from 10.0.0.9 not allowed because not listed in AllowUsers");
        assert_eq!((e.action, e.compte.as_ref(), e.ip.as_ref()), (Action::ConnexionEchec, "bob", "10.0.0.9"));
    }

    #[test]
    fn nom_piege_ne_trompe_pas_l_adresse() {
        // Un attaquant peut choisir « x from 192.168.1.1 » comme nom de compte.
        let e = linux("sshd", "Failed password for invalid user x from 192.168.1.1 from 203.0.113.9 port 4022 ssh2");
        assert_eq!(e.ip, "203.0.113.9");
    }

    #[test]
    fn sudo_et_su() {
        let e = linux("sudo", "     bob : TTY=pts/0 ; PWD=/home/bob ; USER=root ; COMMAND=/usr/bin/apt update");
        assert_eq!((e.action, e.compte.as_ref(), e.commande.as_ref()), (Action::ElevationOk, "bob", "/usr/bin/apt update"));
        let e = linux("sudo", "bob : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/bash");
        assert_eq!((e.action, e.nombre), (Action::ElevationEchec, 3));
        let e = linux("sudo", "eve : user NOT in sudoers ; TTY=pts/1 ; PWD=/ ; USER=root ; COMMAND=/bin/cat /etc/shadow");
        assert_eq!((e.action, e.compte.as_ref()), (Action::ElevationRefusee, "eve"));
        assert_eq!(linux("sudo", "pam_unix(sudo:session): session opened for user root(uid=0) by bob(uid=1000)").action, Action::Autre);
        let e = linux("su", "FAILED SU (to root) bob on pts/0");
        assert_eq!((e.action, e.compte.as_ref(), e.cible.as_ref()), (Action::ElevationEchec, "bob", "root"));
        assert_eq!(linux("su", "(to root) bob on pts/0").action, Action::ElevationOk);
    }

    #[test]
    fn comptes_linux_et_techniques() {
        let e = linux("useradd", "new user: name=bob, UID=1001, GID=1001, home=/home/bob, shell=/bin/bash, from=/dev/pts/0");
        assert_eq!((e.action, e.cible.as_ref(), e.motif.as_ref()), (Action::CompteCree, "bob", ""));
        let e = linux("useradd", "new user: name=postfix, UID=112, GID=118, home=/var/spool/postfix, shell=/usr/sbin/nologin, from=none");
        assert_eq!(e.motif, "compte technique");
        let e = linux("useradd", "new user: name=toor, UID=0, GID=0, home=/root, shell=/bin/bash, from=/dev/pts/0");
        assert_eq!(e.action, Action::CompteRootCree);
        let e = linux("usermod", "add 'bob' to group 'sudo'");
        assert_eq!((e.action, e.cible.as_ref(), e.groupe.as_ref()), (Action::GroupeAjout, "bob", "sudo"));
        assert_eq!(linux("usermod", "add 'bob' to shadow group 'sudo'").action, Action::Autre);
        let e = linux("gpasswd", "user bob added by root to group docker");
        assert_eq!((e.action, e.groupe.as_ref(), e.compte.as_ref()), (Action::GroupeAjout, "docker", "root"));
        assert_eq!(linux("passwd", "pam_unix(passwd:chauthtok): password changed for bob").cible, "bob");
    }

    #[test]
    fn pam_generique() {
        let e = linux("gdm-password]", "pam_unix(gdm-password:auth): authentication failure; logname= uid=0 euid=0 tty=/dev/tty1 ruser= rhost=  user=lea");
        assert_eq!((e.action, e.compte.as_ref(), e.mode), (Action::ConnexionEchec, "lea", Mode::Clavier));
        let e = linux("login", "pam_unix(login:session): session opened for user lea(uid=1000) by LOGIN(uid=0)");
        assert_eq!((e.action, e.compte.as_ref()), (Action::ConnexionOk, "lea"));
        assert_eq!(linux("CRON", "pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)").action, Action::Autre);
    }

    // Champs recopiés d'événements réels (Windows Server 2025, build 26100).
    #[test]
    fn windows_connexions() {
        let e = win("Security", 4625, &[("TargetUserName", "nx_essai"), ("Status", "0xc0000234"), ("SubStatus", "0x0"), ("LogonType", "3"), ("IpAddress", "127.0.0.1")]);
        assert_eq!((e.action, e.motif.as_ref(), e.ip.as_ref()), (Action::ConnexionEchec, "compte verrouillé", ""));
        let e = win("Security", 4625, &[("TargetUserName", "inconnu"), ("Status", "0xc000006d"), ("SubStatus", "0xc0000064"), ("LogonType", "10"), ("IpAddress", "10.0.0.4")]);
        assert_eq!((e.existe, e.mode, e.ip.as_ref()), (Some(false), Mode::Distance, "10.0.0.4"));
        let e = win("Security", 4624, &[("TargetUserName", "SYSTEM"), ("LogonType", "5")]);
        assert_eq!(e.action, Action::Autre);
    }

    #[test]
    fn windows_groupes_services_taches() {
        let e = win("Security", 4732, &[("MemberName", "-"), ("MemberSid", "S-1-5-21-1-2-3-1003"), ("MemberNom", "PC\\nx_essai"), ("TargetUserName", "Administrateurs"), ("TargetSid", "S-1-5-32-544"), ("SubjectUserName", "admin")]);
        assert_eq!((e.action, e.cible.as_ref(), e.groupe.as_ref()), (Action::GroupeAjout, "nx_essai", "Administrateurs"));
        assert!(groupe_sensible_sid("S-1-5-32-544"));
        assert!(groupe_sensible_sid("S-1-5-21-1-2-3-512"));
        assert!(!groupe_sensible_sid("S-1-5-21-1326781838-1725453237-3268527573-513"));
        let e = win("Security", 4697, &[("ServiceName", "nxessai"), ("ServiceFileName", "cmd.exe /c echo 1"), ("SubjectUserName", "admin")]);
        assert_eq!((e.action, e.fichier.as_ref()), (Action::ServiceCree, "cmd.exe /c echo 1"));
        let e = win("Firewall", 2082, &[("Profiles", "2"), ("SettingType", "1"), ("SettingValue", "00000000")]);
        assert_eq!(e.action, Action::ParefeuDesactive);
        let e = win("Firewall", 2082, &[("Profiles", "2"), ("SettingType", "1"), ("SettingValue", "01000000")]);
        assert_eq!(e.action, Action::ParefeuActive);
        let e = win("Security", 1102, &[("SubjectUserName", "admin")]);
        assert_eq!((e.action, e.compte.as_ref()), (Action::JournalEfface, "admin"));
        let e = win("Defender", 1116, &[("Threat Name", "Virus:DOS/EICAR_Test_File"), ("Path", "file:_C:\\Users\\a\\eicar.com; webfile:_x"), ("Detection User", "PC\\lea")]);
        assert_eq!((e.fichier.as_ref(), e.compte.as_ref()), ("C:\\Users\\a\\eicar.com", "lea"));
        let e = win("Partition", 1006, &[("BusType", "10"), ("Capacity", "1000")]);
        assert_eq!(e.action, Action::Autre);
        let e = win("Partition", 1006, &[("BusType", "7"), ("Capacity", "1000"), ("Manufacturer", "SanDisk"), ("Model", "Cruzer")]);
        assert_eq!((e.action, e.appareil.as_ref()), (Action::UsbBranche, "SanDisk Cruzer"));
    }
}
