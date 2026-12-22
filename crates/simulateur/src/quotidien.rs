//! Une journée ordinaire, volontairement imparfaite : fautes de frappe, mot de
//! passe oublié, mises à jour, outils du constructeur, sauvegardes nocturnes,
//! passage du prestataire, robots d'Internet qui frappent au port SSH. Rien ici
//! n'est une attaque : idéalement, Nexlog ne dérange personne.

use crate::*;

/// Adresse du prestataire, vue d'Internet et depuis son accès à distance.
pub const PRESTATAIRE_WEB: &str = "203.0.113.10";
pub const PRESTATAIRE_VPN: &str = "10.8.0.6";
const SYSTEM: &str = "SRV-FICHIERS$";

/// Événements d'une journée, dans l'ordre. `minuit` : heure locale ; `semaine` :
/// 0 = lundi ; `n` : nombre de jours depuis l'installation.
pub fn journee(a: &mut Alea, minuit: i64, semaine: u32, n: u32) -> Vec<Fait> {
    let mut v: Vec<Fait> = vec![];
    let ouvre = semaine < 5;
    for m in COMPTA..PARC.len() {
        // Le dirigeant travaille aussi un samedi sur deux.
        let present = if ouvre { a.chance(940) } else { m == DIRECTION && semaine == 5 && a.chance(500) };
        if present {
            poste_de_travail(a, minuit, m, semaine, n, &mut v);
        }
    }
    serveur_de_fichiers(a, minuit, semaine, n, &mut v);
    serveur_web(a, minuit, semaine, &mut v);
    if semaine == 3 {
        passage_du_prestataire(a, minuit, n, &mut v);
    }
    v.sort_by_key(|(_, e)| e.ts);
    v
}

fn poste_de_travail(a: &mut Alea, j: i64, m: usize, semaine: u32, n: u32, v: &mut Vec<Fait>) {
    let p = &PARC[m];
    let debut = j + if semaine < 5 { 7 * HEURE + a.entre(40, 130) * MINUTE } else { 9 * HEURE + a.entre(0, 90) * MINUTE };
    let fin = j + if semaine < 5 { 17 * HEURE + a.entre(20, 130) * MINUTE } else { 12 * HEURE };
    let mut t = debut;
    v.push((m, win(t, "System", 6005, &[])));
    t += a.entre(20, 90) * 1000;
    // Doigts engourdis, touche Majuscule bloquée.
    if a.chance(130) {
        for _ in 0..a.entre(1, 4) {
            v.push((m, echec(t, p.personne, "127.0.0.1", "2", true)));
            t += a.entre(4, 15) * 1000;
        }
    }
    v.push((m, session(t, p.personne, "127.0.0.1", "2")));
    // Script d'ouverture de session de l'entreprise.
    v.push((m, lancement(t + 9_000, p.personne, "C:\\Windows\\System32\\gpscript.exe", CMD, "cmd.exe /c \\\\SRV-FICHIERS\\netlogon\\ouverture.bat")));
    v.push((m, lancement(t + 10_000, p.personne, CMD, "C:\\Windows\\System32\\net.exe", "net use S: \\\\SRV-FICHIERS\\Commun /persistent:yes")));
    // Dossiers partagés, toute la journée.
    let mut x = t + 15_000;
    while x < fin {
        v.push((FICHIERS, session(x, p.personne, p.ip, "3")));
        x += a.entre(11, 95) * MINUTE;
    }
    // Pauses : l'écran se verrouille.
    for h in [10, 12, 13, 15] {
        if a.chance(700) {
            let x = j + h * HEURE + a.entre(0, 50) * MINUTE;
            if a.chance(60) {
                v.push((m, echec(x - 6_000, p.personne, "127.0.0.1", "7", true)));
            }
            v.push((m, session(x, p.personne, "127.0.0.1", "7")));
        }
    }
    // Outil du constructeur : du PowerShell qui contourne la politique d'exécution,
    // exactement comme le ferait un pirate, mais tous les jours et depuis des années.
    if m != ATELIER {
        v.push((m, lancement(debut + a.entre(30, 50) * MINUTE, &format!("{}$", p.nom), TACHES, POWERSHELL,
            "powershell.exe -NoProfile -ExecutionPolicy Bypass -File \"C:\\Program Files\\Dell\\SupportAssistAgent\\bin\\VerifierPilotes.ps1\"")));
    }
    // Imprimante, panneau de configuration…
    if a.chance(250) {
        v.push((m, lancement(j + a.entre(9 * 60, 16 * 60) * MINUTE, p.personne, EXPLORATEUR, "C:\\Windows\\System32\\rundll32.exe", "rundll32.exe printui.dll,PrintUIEntry /o /n \"HP LaserJet Accueil\"")));
    }
    if m == VENTES && a.chance(150) {
        // Karim se débrouille en informatique et vérifie sa connexion lui-même.
        let x = j + a.entre(9 * 60, 16 * 60) * MINUTE;
        v.push((m, lancement(x, p.personne, CMD, "C:\\Windows\\System32\\ipconfig.exe", "ipconfig /all")));
        v.push((m, lancement(x + 20_000, p.personne, CMD, "C:\\Windows\\System32\\nslookup.exe", "nslookup atelier-martin.example")));
    }
    // La clé USB des plans, chaque lundi, et parfois une autre.
    if m == ATELIER && semaine == 0 {
        v.push((m, win(j + 9 * HEURE + a.entre(0, 60) * MINUTE, "Partition", 1006, &[("BusType", "7"), ("Capacity", "31042043904"), ("Manufacturer", "Kingston"), ("Model", "DataTraveler 3.0"), ("SerialNumber", "E0D55EA574F2F4A0")])));
    }
    // Nouveau logiciel, installé en journée par quelqu'un qui est devant l'écran.
    if a.chance(25) {
        let x = j + a.entre(9 * 60, 16 * 60) * MINUTE;
        let l = *a.parmi(&[("Zoom Workplace", "Zoom", "\"C:\\Program Files\\Zoom\\bin\\Zoom.exe\" --background"), ("Adobe Acrobat", "AdobeARM", "\"C:\\Program Files (x86)\\Common Files\\Adobe\\ARM\\1.0\\AdobeARM.exe\""), ("SketchUp 2026", "SketchUp", "\"C:\\Program Files\\SketchUp\\SketchUp 2026\\updater.exe\"")]);
        v.push((m, win(x, "Application", 1033, &[("param1", l.0), ("param2", "26.1"), ("param3", "1036")])));
        v.push((m, integrite(x + 25_000, &[("type", "demarrage_auto"), ("fichier", "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"), ("nom", l.1), ("commande", l.2)])));
        if a.chance(500) {
            v.push((m, win(x + 12_000, "Security", 4698, &[("SubjectUserName", &format!("{}$", p.nom)), ("TaskName", &format!("\\{}Update", l.1)), ("Commande", l.2)])));
        }
    }
    // Mise à jour d'un logiciel qui se réinscrit au démarrage, sous le compte de la personne.
    if n % 14 == (m as u32) {
        v.push((m, integrite(debut + 3 * HEURE, &[("type", "demarrage_auto"), ("fichier", &format!("HKU\\MARTIN\\{}\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", p.personne)), ("nom", "Teams"),
            ("commande", &format!("\"C:\\Users\\{}\\AppData\\Local\\Microsoft\\WindowsApps\\ms-teams.exe\" msteams:system-initiated", p.personne))])));
    }
    // Barre d'outils indésirable, déjà mise en quarantaine par l'antivirus.
    if a.chance(5) {
        let x = j + a.entre(10 * 60, 16 * 60) * MINUTE;
        let c: [(&'static str, &str); 4] = [("Threat Name", "PUA:Win32/InstallCore"), ("Severity Name", "Low"), ("Category Name", "Potentially Unwanted Software"), ("Path", &format!("file:_C:\\Users\\{}\\Downloads\\convertisseur-pdf.exe", p.personne))];
        v.push((m, win(x, "Defender", 1116, &c)));
        v.push((m, win(x + 8_000, "Defender", 1117, &c)));
    }
    // Mises à jour de Windows : le mercredi qui suit le deuxième mardi du mois.
    if semaine == 2 && n % 28 == 9 {
        let x = j + 12 * HEURE + a.entre(0, 90) * MINUTE;
        v.push((m, win(x, "System", 19, &[("updateTitle", "2026-12 Mise à jour cumulative pour Windows 11 Version 24H2 (KB5072033)")])));
        v.push((m, win(x + 60_000, "System", 7045, &[("ServiceName", "Intel(R) Graphics Command Center Service"), ("ImagePath", "C:\\Windows\\System32\\DriverStore\\FileRepository\\igcc_dch.inf_amd64\\OneApp.IGCC.WinService.exe"), ("ServiceType", "user mode service"), ("StartType", "auto start"), ("AccountName", "LocalSystem")])));
    }
    v.push((m, win(fin, "System", 1074, &[("param1", "C:\\Windows\\System32\\RuntimeBroker.exe"), ("param3", "Autre (non planifié)"), ("param5", "mettre hors tension"), ("param7", &format!("MARTIN\\{}", p.personne))])));
    v.push((m, win(fin + 9_000, "System", 6006, &[])));
}

fn serveur_de_fichiers(a: &mut Alea, j: i64, semaine: u32, n: u32, v: &mut Vec<Fait>) {
    let m = FICHIERS;
    // Sauvegarde de la nuit : PowerShell, clichés instantanés… et tout est normal.
    let t = j + HEURE + 30 * MINUTE + a.entre(0, 40) * 1000;
    v.push((m, lancement(t, SYSTEM, TACHES, POWERSHELL, "powershell.exe -ExecutionPolicy Bypass -File C:\\Sauvegarde\\sauvegarde.ps1")));
    v.push((m, lancement(t + 4_000, SYSTEM, POWERSHELL, "C:\\Windows\\System32\\vssadmin.exe", "vssadmin create shadow /for=D:")));
    v.push((m, lancement(t + 40 * MINUTE, SYSTEM, POWERSHELL, "C:\\Windows\\System32\\vssadmin.exe", "vssadmin list shadows")));
    // Mot de passe oublié au retour de congés : huit essais, compte bloqué, puis débloqué.
    if n % 26 == 17 && semaine < 5 {
        let x = j + 8 * HEURE + a.entre(5, 50) * MINUTE;
        let q = *a.parmi(&[COMPTA, ACCUEIL, VENTES]);
        let (qui, ip) = (PARC[q].personne, PARC[q].ip);
        for i in 0..7 {
            v.push((q, echec(x + i * 14_000, qui, "127.0.0.1", "2", true)));
        }
        v.push((m, win(x + 100_000, "Security", 4740, &[("TargetUserName", qui), ("TargetDomainName", PARC[q].nom), ("SubjectUserName", SYSTEM)])));
        v.push((m, session(x + 9 * MINUTE, "adm-info", PRESTATAIRE_VPN, "10")));
        v.push((m, win(x + 11 * MINUTE, "Security", 4767, &[("TargetUserName", qui), ("SubjectUserName", "adm-info")])));
        v.push((m, win(x + 11 * MINUTE + 9_000, "Security", 4724, &[("TargetUserName", qui), ("SubjectUserName", "adm-info")])));
        v.push((q, session(x + 14 * MINUTE, qui, ip, "2")));
    }
    // Redémarrage après les mises à jour, la nuit du mercredi au jeudi.
    if semaine == 3 && n % 28 == 10 {
        let x = j + 3 * HEURE + a.entre(0, 30) * MINUTE;
        v.push((m, win(x - 4 * MINUTE, "System", 19, &[("updateTitle", "2026-12 Mise à jour cumulative pour Microsoft server operating system, version 21H2 (KB5071547)")])));
        v.push((m, win(x, "System", 1074, &[("param1", "C:\\Windows\\servicing\\TrustedInstaller.exe"), ("param5", "redémarrer"), ("param7", "AUTORITE NT\\Système")])));
        v.push((m, win(x + 15_000, "System", 6006, &[])));
        v.push((m, win(x + 2 * MINUTE, "System", 6005, &[])));
        v.push((m, win(x + 4 * MINUTE, "Defender", 5000, &[])));
    }
}

/// Noms essayés par les robots qui parcourent Internet.
const ROBOTS: [&str; 14] = ["admin", "test", "ubuntu", "oracle", "postgres", "user", "git", "ftpuser", "pi", "hadoop", "guest", "support", "minecraft", "deploy1"];

fn serveur_web(a: &mut Alea, j: i64, semaine: u32, v: &mut Vec<Fait>) {
    let m = WEB;
    for h in 0..24 {
        // Quelques curieux par heure, et de temps en temps un robot insistant.
        let insistant = a.chance(90);
        let ip = format!("{}.{}.{}.{}", a.parmi(&[45, 80, 91, 103, 141, 159, 178, 185, 193, 218]), a.entre(1, 250), a.entre(1, 250), a.entre(1, 250));
        let mut t = j + h * HEURE + a.entre(0, 40) * MINUTE;
        for _ in 0..if insistant { a.entre(25, 70) } else { a.entre(0, 6) } {
            let port = a.entre(30_000, 60_000);
            v.push((m, match a.entre(0, 5) {
                0 => linux(t, "sshd", format!("Failed password for root from {ip} port {port} ssh2")),
                1 => linux(t, "sshd", format!("Connection closed by authenticating user root {ip} port {port} [preauth]")),
                _ => linux(t, "sshd", format!("Failed password for invalid user {} from {ip} port {port} ssh2", a.parmi(&ROBOTS))),
            }));
            t += a.entre(2, 30) * 1000;
        }
    }
    // La sauvegarde du site, chaque nuit.
    v.push((m, linux(j + 2 * HEURE + a.entre(0, 60) * 1000, "sshd", format!("Accepted publickey for sauvegarde from 192.168.1.10 port {} ssh2: ED25519 SHA256:qL2n8bqkqXl0hQf3Xy1Vd6mZb7cGmQ0n6oQhYJr4WzE", a.entre(40_000, 60_000)))));
    // Mises à jour automatiques : des services s'arrêtent et repartent.
    let t = j + 6 * HEURE + a.entre(0, 55) * MINUTE;
    v.push((m, linux(t, "systemd", "Starting apt-daily-upgrade.service - Daily apt upgrade and clean activities...".into())));
    if a.chance(220) {
        v.push((m, linux(t + 20_000, "unattended-upgrade", "Packages that will be upgraded: libssl3t64 openssl nginx".into())));
        v.push((m, linux(t + 45_000, "systemd", "Stopped nginx.service - A high performance web server and a reverse proxy server.".into())));
        v.push((m, linux(t + 48_000, "systemd", "Started nginx.service - A high performance web server and a reverse proxy server.".into())));
        v.push((m, integrite(t + 60_000, &[("type", "fichier"), ("fichier", "/etc/cron.daily/apt-compat"), ("categorie", "tâches automatiques"), ("changement", "contenu"), ("maj", "oui")])));
        v.push((m, linux(t + 70_000, "useradd", "new user: name=_flatpak, UID=989, GID=988, home=/nonexistent, shell=/usr/sbin/nologin, from=none".into())));
    }
    v.push((m, linux(t + 90_000, "systemd", "Finished apt-daily-upgrade.service - Daily apt upgrade and clean activities.".into())));
    let _ = semaine;
}

/// Le jeudi, le prestataire se connecte, vérifie, met à jour. Vu de loin, ses
/// commandes ressemblent à celles d'un pirate qui découvre les lieux.
fn passage_du_prestataire(a: &mut Alea, j: i64, n: u32, v: &mut Vec<Fait>) {
    let t = j + 10 * HEURE + a.entre(0, 60) * MINUTE;
    v.push((FICHIERS, session(t, "adm-info", PRESTATAIRE_VPN, "10")));
    for (i, (image, c)) in [("ipconfig.exe", "ipconfig /all"), ("whoami.exe", "whoami /groups"), ("tasklist.exe", "tasklist"), ("net.exe", "net user"), ("net.exe", "net localgroup Administrateurs"), ("systeminfo.exe", "systeminfo")].iter().enumerate() {
        v.push((FICHIERS, lancement(t + 60_000 + i as i64 * 25_000, "adm-info", CMD, &format!("C:\\Windows\\System32\\{image}"), c)));
    }
    v.push((FICHIERS, lancement(t + 8 * MINUTE, "adm-info", EXPLORATEUR, POWERSHELL, "powershell.exe -ExecutionPolicy RemoteSigned -File C:\\Outils\\controle-mensuel.ps1")));
    // Une nouvelle recrue tous les deux mois environ.
    if n % 56 == 17 {
        let x = t + 15 * MINUTE;
        v.push((FICHIERS, win(x, "Security", 4720, &[("TargetUserName", "j.durand"), ("SubjectUserName", "adm-info")])));
        v.push((FICHIERS, win(x + 2_000, "Security", 4722, &[("TargetUserName", "j.durand"), ("SubjectUserName", "adm-info")])));
        v.push((FICHIERS, win(x + 20_000, "Security", 4732, &[("TargetUserName", "Utilisateurs"), ("TargetSid", "S-1-5-32-545"), ("MemberSid", "S-1-5-21-1004-1111"), ("MemberNom", "MARTIN\\j.durand"), ("SubjectUserName", "adm-info")])));
    }
    let x = t + 40 * MINUTE;
    v.push((WEB, linux(x, "sshd", format!("Accepted publickey for deploy from {PRESTATAIRE_WEB} port {} ssh2: ED25519 SHA256:b6Uo3Qe8Jw0gk7Zz1r9mHq4nTn2yXv5cVd8sLpK0aRt", a.entre(40_000, 60_000)))));
    for (i, c) in ["/usr/bin/apt update", "/usr/bin/apt upgrade", "/usr/bin/systemctl status nginx", "/usr/bin/journalctl -p err -b"].iter().enumerate() {
        v.push((WEB, linux(x + 30_000 + i as i64 * 40_000, "sudo", format!("deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND={c}"))));
    }
}
