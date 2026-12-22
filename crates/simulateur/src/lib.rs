//! « Atelier Martin », une menuiserie de sept machines, inventée pour essayer
//! Nexlog : ses journées ordinaires, avec leurs maladresses, et treize attaques.
//!
//! Tout est déterministe : la même graine donne les mêmes événements, ce qui
//! permet de comparer deux versions des règles.

pub mod attaques;
pub mod quotidien;

pub use attaques::{Attaque, ATTAQUES};
pub use quotidien::journee;

use nexlog_commun::{EtatAgent, EtatSource, EvenementBrut, Source};

pub const MINUTE: i64 = 60_000;
pub const HEURE: i64 = 60 * MINUTE;
pub const JOUR: i64 = 24 * HEURE;

/// Un événement et la machine (rang dans `PARC`) où il se produit.
pub type Fait = (usize, EvenementBrut<'static>);

pub struct Machine {
    pub nom: &'static str,
    pub surnom: &'static str,
    pub role: &'static str,
    pub os: &'static str,
    pub systeme: &'static str,
    pub ip: &'static str,
    /// Personne qui s'en sert tous les jours.
    pub personne: &'static str,
    pub importante: bool,
}

const WIN11: &str = "Windows 11 Pro 24H2 (build 26100)";
const fn poste(nom: &'static str, surnom: &'static str, ip: &'static str, personne: &'static str, importante: bool) -> Machine {
    Machine { nom, surnom, role: "poste", os: "windows", systeme: WIN11, ip, personne, importante }
}

pub const FICHIERS: usize = 0;
pub const WEB: usize = 1;
pub const COMPTA: usize = 2;
pub const DIRECTION: usize = 3;
pub const ACCUEIL: usize = 4;
pub const ATELIER: usize = 5;
pub const VENTES: usize = 6;

pub const PARC: [Machine; 7] = [
    Machine { nom: "SRV-FICHIERS", surnom: "Serveur de fichiers", role: "serveur", os: "windows", systeme: "Windows Server 2022 Standard 21H2 (build 20348)", ip: "192.168.1.10", personne: "", importante: true },
    Machine { nom: "srv-web", surnom: "Site Internet", role: "serveur", os: "linux", systeme: "Debian GNU/Linux 13 (trixie)", ip: "192.168.1.11", personne: "", importante: false },
    poste("PC-COMPTA", "Comptabilité", "192.168.1.21", "sandrine", true),
    poste("PC-DIRECTION", "Portable de la direction", "192.168.1.22", "p.martin", false),
    poste("PC-ACCUEIL", "Accueil", "192.168.1.23", "lea", false),
    poste("PC-ATELIER", "Atelier", "192.168.1.24", "atelier", false),
    poste("PC-VENTES", "Bureau des ventes", "192.168.1.25", "karim", false),
];

/// Ce que l'agent de chaque machine dirait de lui-même.
pub fn etat(m: &Machine, demarre: i64, maintenant: i64) -> EtatAgent {
    let ok = |n: &str| EtatSource { nom: n.into(), ok: true, detail: String::new() };
    let sources = if m.os == "windows" {
        let mut v: Vec<EtatSource> = ["Profils des utilisateurs", "Security", "System", "Application", "Defender", "PowerShell", "Firewall", "Partition", "TaskScheduler"].iter().map(|n| ok(n)).collect();
        v.push(EtatSource { nom: "Sysmon".into(), ok: false, detail: "absent de cette machine (facultatif)".into() });
        v
    } else {
        vec![ok("Journal système")]
    };
    EtatAgent {
        nom: m.nom.into(),
        version: env!("CARGO_PKG_VERSION").into(),
        os: m.os.into(),
        systeme: m.systeme.into(),
        arch: "x86_64".into(),
        role: m.role.into(),
        demarre,
        memoire_ko: 6_900 + m.nom.len() as u64 * 90,
        cpu_ms: ((maintenant - demarre).max(0) as u64) / 1400,
        sources,
        admins: if m.os == "windows" { vec!["Administrateur".into(), "adm-info".into()] } else { vec!["deploy".into(), "root".into()] },
        arret: None,
    }
}

/// Hasard reproductible (xorshift64*).
pub struct Alea(u64);

impl Alea {
    pub fn nouveau(graine: u64) -> Alea {
        Alea(graine.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }
    pub fn suivant(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 16
    }
    /// Entre `a` inclus et `b` exclu.
    pub fn entre(&mut self, a: i64, b: i64) -> i64 {
        a + (self.suivant() % (b - a).max(1) as u64) as i64
    }
    /// Vrai `pour_mille` fois sur mille.
    pub fn chance(&mut self, pour_mille: u64) -> bool {
        self.suivant() % 1000 < pour_mille
    }
    pub fn parmi<'a, T>(&mut self, l: &'a [T]) -> &'a T {
        &l[self.suivant() as usize % l.len()]
    }
}

// ───────────── Événements, dans la forme exacte qu'envoie l'agent ─────────────

pub fn win(ts: i64, canal: &'static str, code: u32, champs: &[(&'static str, &str)]) -> EvenementBrut<'static> {
    let mut b = EvenementBrut::nouveau(Source::Windows, ts).origine(canal).code(code);
    for (c, v) in champs {
        b.donnees.mettre(*c, v.to_string());
    }
    b
}
/// Ouverture de session : `mode` est le type Windows (2 clavier, 3 réseau, 7 déverrouillage, 10 à distance).
pub fn session(ts: i64, compte: &str, ip: &str, mode: &str) -> EvenementBrut<'static> {
    win(ts, "Security", 4624, &[("TargetUserName", compte), ("TargetDomainName", "MARTIN"), ("LogonType", mode), ("IpAddress", ip), ("ProcessName", "C:\\Windows\\System32\\svchost.exe")])
}
pub fn echec(ts: i64, compte: &str, ip: &str, mode: &str, existe: bool) -> EvenementBrut<'static> {
    win(ts, "Security", 4625, &[("TargetUserName", compte), ("TargetDomainName", "MARTIN"), ("Status", "0xc000006d"), ("SubStatus", if existe { "0xc000006a" } else { "0xc0000064" }), ("LogonType", mode), ("IpAddress", ip)])
}
pub fn lancement(ts: i64, compte: &str, parent: &str, image: &str, commande: &str) -> EvenementBrut<'static> {
    win(ts, "Security", 4688, &[("SubjectUserName", compte), ("SubjectDomainName", "MARTIN"), ("NewProcessName", image), ("CommandLine", commande), ("ParentProcessName", parent)])
}
pub fn linux(ts: i64, programme: &'static str, message: String) -> EvenementBrut<'static> {
    EvenementBrut::nouveau(Source::Journal, ts).origine(programme).message(message)
}
pub fn integrite(ts: i64, champs: &[(&'static str, &str)]) -> EvenementBrut<'static> {
    let mut b = EvenementBrut::nouveau(Source::Integrite, ts).origine("integrite");
    for (c, v) in champs {
        b.donnees.mettre(*c, v.to_string());
    }
    b
}

pub const POWERSHELL: &str = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
pub const CMD: &str = "C:\\Windows\\System32\\cmd.exe";
pub const EXPLORATEUR: &str = "C:\\Windows\\explorer.exe";
pub const SERVICES: &str = "C:\\Windows\\System32\\services.exe";
pub const TACHES: &str = "C:\\Windows\\System32\\svchost.exe";
