//! L'événement normalisé : la même forme quel que soit le système d'origine.
//! Les règles et l'interface ne connaissent que lui.

use nexlog_commun::{Champs, EvenementBrut};
use std::borrow::Cow;

/// Familles d'événements, pour les filtres et les icônes de l'interface.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Famille {
    Connexions,
    Comptes,
    Droits,
    Programmes,
    Protection,
    Materiel,
    Systeme,
}

impl Famille {
    pub fn nom(self) -> &'static str {
        match self {
            Famille::Connexions => "connexions",
            Famille::Comptes => "comptes",
            Famille::Droits => "droits",
            Famille::Programmes => "programmes",
            Famille::Protection => "protection",
            Famille::Materiel => "materiel",
            Famille::Systeme => "systeme",
        }
    }
}

macro_rules! actions {
    ($($nom:ident = $n:literal, $texte:literal, $famille:ident;)*) => {
        /// Ce qui s'est passé. Le numéro est stocké en base : ne jamais le réutiliser.
        #[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
        #[repr(u8)]
        pub enum Action { $($nom = $n),* }
        impl Action {
            pub const TOUTES: &'static [Action] = &[$(Action::$nom),*];
            /// Nom utilisé dans les fichiers de règles.
            pub fn nom(self) -> &'static str { match self { $(Action::$nom => $texte),* } }
            pub fn famille(self) -> Famille { match self { $(Action::$nom => Famille::$famille),* } }
            pub fn depuis_nom(s: &str) -> Option<Action> { match s { $($texte => Some(Action::$nom),)* _ => None } }
            pub fn depuis_numero(n: i64) -> Action { match n { $($n => Action::$nom,)* _ => Action::Autre } }
        }
    };
}

actions! {
    Autre = 0, "autre", Systeme;
    ConnexionOk = 1, "connexion_ok", Connexions;
    ConnexionEchec = 2, "connexion_echec", Connexions;
    ConnexionAbandon = 3, "connexion_abandon", Connexions;
    Deconnexion = 4, "deconnexion", Connexions;
    CompteVerrouille = 5, "compte_verrouille", Connexions;
    CompteDeverrouille = 6, "compte_deverrouille", Connexions;
    CompteCree = 10, "compte_cree", Comptes;
    CompteSupprime = 11, "compte_supprime", Comptes;
    CompteActive = 12, "compte_active", Comptes;
    CompteDesactive = 13, "compte_desactive", Comptes;
    MdpChange = 14, "mdp_change", Comptes;
    MdpReinitialise = 15, "mdp_reinitialise", Comptes;
    GroupeAjout = 16, "groupe_ajout", Droits;
    GroupeRetrait = 17, "groupe_retrait", Droits;
    ElevationOk = 20, "elevation_ok", Droits;
    ElevationEchec = 21, "elevation_echec", Droits;
    ElevationRefusee = 22, "elevation_refusee", Droits;
    ServiceCree = 30, "service_cree", Programmes;
    ServiceArrete = 31, "service_arrete", Protection;
    ServiceDemarre = 32, "service_demarre", Protection;
    ServiceDesactive = 33, "service_desactive", Protection;
    TacheCreee = 34, "tache_creee", Programmes;
    ProgrammeLance = 35, "programme_lance", Programmes;
    ScriptSuspect = 36, "script_suspect", Programmes;
    DemarrageAuto = 37, "demarrage_auto", Programmes;
    LogicielInstalle = 38, "logiciel_installe", Programmes;
    JournalEfface = 40, "journal_efface", Protection;
    AuditModifie = 41, "audit_modifie", Protection;
    AntivirusMenace = 42, "antivirus_menace", Protection;
    AntivirusNettoye = 43, "antivirus_nettoye", Protection;
    AntivirusEchec = 44, "antivirus_echec", Protection;
    AntivirusDesactive = 45, "antivirus_desactive", Protection;
    AntivirusActive = 46, "antivirus_active", Protection;
    ParefeuDesactive = 47, "parefeu_desactive", Protection;
    ParefeuActive = 48, "parefeu_active", Protection;
    FichierModifie = 50, "fichier_modifie", Systeme;
    CleSshAjoutee = 51, "cle_ssh_ajoutee", Droits;
    CompteRootCree = 52, "compte_root_cree", Droits;
    UsbBranche = 60, "usb_branche", Materiel;
    HeureModifiee = 61, "heure_modifiee", Systeme;
    SystemeDemarre = 62, "systeme_demarre", Systeme;
    SystemeArrete = 63, "systeme_arrete", Systeme;
    MajSysteme = 64, "maj_systeme", Systeme;
    AgentDemarre = 70, "agent_demarre", Systeme;
    AgentArrete = 71, "agent_arrete", Protection;
    AgentMuet = 72, "agent_muet", Protection;
    ConsoleEchec = 80, "console_echec", Connexions;
    ConsoleOk = 81, "console_ok", Connexions;
    TestInstallation = 90, "test_installation", Systeme;
}

/// Façon dont une session s'ouvre.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Mode {
    #[default]
    Inconnu,
    /// Au clavier de la machine.
    Clavier,
    /// Déverrouillage d'une session déjà ouverte.
    Deverrouillage,
    /// Bureau à distance ou SSH : une personne agit à distance.
    Distance,
    /// Accès réseau (partage de fichiers, imprimante…).
    Reseau,
    /// Tâche ou service, sans personne derrière.
    Automatique,
}

impl Mode {
    pub fn nom(self) -> &'static str {
        match self {
            Mode::Inconnu => "",
            Mode::Clavier => "clavier",
            Mode::Deverrouillage => "deverrouillage",
            Mode::Distance => "distance",
            Mode::Reseau => "reseau",
            Mode::Automatique => "automatique",
        }
    }
}

pub type Texte<'a> = Cow<'a, str>;

#[derive(Clone, Debug)]
pub struct Evenement<'a> {
    pub ts: i64,
    pub agent: i64,
    /// Nom de la machine (vient du registre des agents, pas de l'événement).
    pub machine: Texte<'a>,
    pub action: Action,
    /// Qui agit (ou qui essaie de se connecter).
    pub compte: Texte<'a>,
    /// Sur quel compte l'action porte.
    pub cible: Texte<'a>,
    pub ip: Texte<'a>,
    pub mode: Mode,
    pub processus: Texte<'a>,
    pub commande: Texte<'a>,
    pub parent: Texte<'a>,
    pub fichier: Texte<'a>,
    pub service: Texte<'a>,
    pub groupe: Texte<'a>,
    /// Raison d'un échec, en clair.
    pub motif: Texte<'a>,
    pub appareil: Texte<'a>,
    pub menace: Texte<'a>,
    /// Le compte visé existe-t-il ? (`None` : on ne sait pas)
    pub existe: Option<bool>,
    /// Un seul événement peut en résumer plusieurs (« message repeated 3 times »).
    pub nombre: u32,
    pub code: u32,
    pub origine: Texte<'a>,
    pub message: Texte<'a>,
    pub donnees: Champs<'a>,
    /// Contexte ajouté par le moteur avant d'appliquer les règles.
    pub hors_horaires: bool,
    pub serveur: bool,
}

impl<'a> Evenement<'a> {
    pub fn depuis(b: EvenementBrut<'a>, agent: i64, machine: &'a str) -> Self {
        let v = || Cow::Borrowed("");
        Evenement {
            ts: b.ts,
            agent,
            machine: Cow::Borrowed(machine),
            action: Action::Autre,
            compte: v(),
            cible: v(),
            ip: v(),
            mode: Mode::Inconnu,
            processus: v(),
            commande: v(),
            parent: v(),
            fichier: v(),
            service: v(),
            groupe: v(),
            motif: v(),
            appareil: v(),
            menace: v(),
            existe: None,
            nombre: 1,
            code: b.code,
            origine: b.origine,
            message: b.message,
            donnees: b.donnees,
            hors_horaires: false,
            serveur: false,
        }
    }

    /// Prend possession d'un champ brut sans le recopier.
    pub fn prendre(&self, nom: &str) -> Texte<'a> {
        self.donnees
            .0
            .iter()
            .find(|(c, v)| c.eq_ignore_ascii_case(nom) && !v.is_empty() && *v != "-")
            .map(|(_, v)| v.clone())
            .unwrap_or(Cow::Borrowed(""))
    }

    pub fn ip_publique(&self) -> bool {
        est_ip_publique(&self.ip)
    }
}

/// Une adresse est « publique » si elle vient d'Internet : ni réseau privé,
/// ni adresse locale, ni plage réservée.
pub fn est_ip_publique(ip: &str) -> bool {
    use std::net::IpAddr;
    match ip.parse::<IpAddr>() {
        Ok(IpAddr::V4(a)) => {
            let o = a.octets();
            !(a.is_private()
                || a.is_loopback()
                || a.is_link_local()
                || a.is_unspecified()
                || a.is_broadcast()
                || a.is_multicast()
                || (o[0] == 100 && (64..128).contains(&o[1]))) // CGNAT, VPN maillés
        }
        Ok(IpAddr::V6(a)) => {
            if let Some(v4) = a.to_ipv4_mapped() {
                return est_ip_publique(&v4.to_string());
            }
            let s = a.segments();
            !(a.is_loopback()
                || a.is_unspecified()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || a.is_multicast())
        }
        Err(_) => false,
    }
}

/// Préfixe qui identifie « le même endroit » : une box change d'adresse mais
/// reste en général dans la même plage.
pub fn plage(ip: &str) -> String {
    use std::net::IpAddr;
    match ip.parse::<IpAddr>() {
        Ok(IpAddr::V4(a)) if est_ip_publique(ip) => {
            let o = a.octets();
            format!("{}.{}.*.*", o[0], o[1])
        }
        Ok(IpAddr::V6(a)) if est_ip_publique(ip) => {
            let s = a.segments();
            format!("{:x}:{:x}:{:x}::", s[0], s[1], s[2])
        }
        Ok(_) => ip.to_string(),
        Err(_) => String::new(),
    }
}

/// Comptes internes au système : personne ne se cache derrière.
pub fn est_compte_systeme(c: &str) -> bool {
    if c.is_empty() || c.ends_with('$') {
        return true;
    }
    let sans_domaine = c.rsplit('\\').next().unwrap_or(c);
    const SYSTEME: &[&str] = &[
        "SYSTEM", "Système", "LOCAL SERVICE", "SERVICE LOCAL", "NETWORK SERVICE", "SERVICE RÉSEAU",
        "ANONYMOUS LOGON", "S-1-5-18", "S-1-5-19", "S-1-5-20", "S-1-5-7", "LOCAL_SERVICE",
        "TrustedInstaller", "WDAGUtilityAccount", "defaultuser0",
    ];
    SYSTEME.iter().any(|s| s.eq_ignore_ascii_case(sans_domaine))
        || sans_domaine.starts_with("DWM-")
        || sans_domaine.starts_with("UMFD-")
}

/// « DOMAINE\\paul » ou « paul@domaine » → « paul ».
pub fn nom_court(c: &str) -> &str {
    let c = c.rsplit('\\').next().unwrap_or(c);
    match c.find('@') {
        Some(i) if i > 0 => &c[..i],
        _ => c,
    }
}

/// Dernier élément d'un chemin Windows ou Linux.
pub fn nom_fichier(p: &str) -> &str {
    p.rsplit(['\\', '/']).next().unwrap_or(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adresses() {
        assert!(est_ip_publique("203.0.113.7"));
        assert!(est_ip_publique("::ffff:8.8.8.8"));
        assert!(est_ip_publique("2a01:e0a:1:2::3"));
        for a in ["192.168.1.4", "10.0.0.1", "172.20.3.1", "127.0.0.1", "169.254.1.1", "100.80.1.2", "::1", "fe80::1", "fd00::1", "", "PC-3"] {
            assert!(!est_ip_publique(a), "{a}");
        }
        assert_eq!(plage("90.12.3.4"), "90.12.*.*");
        assert_eq!(plage("192.168.1.9"), "192.168.1.9");
    }

    #[test]
    fn noms_d_actions_reversibles() {
        for a in Action::TOUTES {
            assert_eq!(Action::depuis_nom(a.nom()), Some(*a));
            assert_eq!(Action::depuis_numero(*a as i64), *a);
        }
    }

    #[test]
    fn comptes() {
        assert!(est_compte_systeme("PC-COMPTA$"));
        assert!(est_compte_systeme("NT AUTHORITY\\SYSTEM"));
        assert!(!est_compte_systeme("compta"));
        assert_eq!(nom_court("ATELIER\\paul"), "paul");
        assert_eq!(nom_court("paul@atelier.local"), "paul");
        assert_eq!(nom_fichier("C:\\Windows\\System32\\cmd.exe"), "cmd.exe");
    }
}
