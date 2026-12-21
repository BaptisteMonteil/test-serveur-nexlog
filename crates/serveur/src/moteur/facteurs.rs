//! Les facteurs de contexte : ce qui rend un même signal plus grave ou plus
//! banal. Chacun vaut des points et une phrase, affichée dans « Pourquoi ce
//! niveau ? ». C'est ici que se joue l'essentiel de la chasse aux faux positifs.

macro_rules! facteurs {
    ($($nom:ident = $cle:literal, $points:literal, $texte:literal;)*) => {
        #[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
        pub enum Facteur { $($nom),* }
        impl Facteur {
            pub const TOUS: &'static [Facteur] = &[$(Facteur::$nom),*];
            pub fn cle(self) -> &'static str { match self { $(Facteur::$nom => $cle),* } }
            /// Points appliqués quand la règle ne précise rien.
            pub fn points(self) -> i32 { match self { $(Facteur::$nom => $points),* } }
            pub fn texte(self) -> &'static str { match self { $(Facteur::$nom => $texte),* } }
            pub fn depuis_cle(s: &str) -> Option<Facteur> { match s { $($cle => Some(Facteur::$nom),)* _ => None } }
        }
    };
}

facteurs! {
    // Ce qui aggrave
    IpExterne = "ip_externe", 15, "L'adresse vient d'Internet, pas de votre réseau.";
    HorsHoraires = "hors_horaires", 10, "Cela s'est passé en dehors de vos horaires de travail.";
    CompteAdmin = "compte_admin", 10, "Le compte concerné a des droits d'administrateur.";
    MachineImportante = "machine_importante", 10, "Cette machine est marquée comme importante.";
    Serveur = "serveur", 10, "La machine concernée est un serveur.";
    Volume = "volume", 10, "Le nombre de tentatives est très élevé.";
    JamaisVu = "jamais_vu", 10, "C'est la première fois que Nexlog observe cela.";
    // Ce qui rassure
    Habituel = "habituel", -30, "Ce comportement est habituel ici.";
    ConnexionLocale = "connexion_locale", -20, "La personne se trouvait devant la machine.";
    MiseAJour = "mise_a_jour", -30, "Une mise à jour était en cours sur cette machine.";
    LogicielInstalle = "logiciel_installe", -20, "Un logiciel venait d'être installé sur cette machine.";
    CompteTechnique = "compte_technique", -40, "C'est un compte technique, créé par un logiciel et sans accès.";
    ComptesInexistants = "comptes_inexistants", -15, "Aucun des comptes essayés n'existe.";
    AdminHabituel = "admin_habituel", -15, "Cette personne administre régulièrement vos machines.";
    ReseauInterne = "reseau_interne", -10, "L'adresse appartient à votre réseau.";
    AdminPresent = "admin_present", -12, "Une personne habituée à administrer cette machine y travaillait.";
    ArretMachine = "arret_machine", -60, "La machine était en train de s'éteindre.";
    MenaceMineure = "menace_mineure", -20, "Il s'agit d'un logiciel indésirable, pas d'un virus dangereux.";
    // Automatiques : appliqués à toutes les règles
    Apprentissage = "apprentissage", -20, "Nexlog apprend encore les habitudes de cette machine.";
    InstallationNexlog = "installation_nexlog", -50, "L'agent Nexlog venait d'être installé sur cette machine.";
}

/// Grandes étapes d'une attaque. La corrélation compte combien d'étapes
/// différentes touchent la même machine.
macro_rules! tactiques {
    ($($nom:ident = $n:literal, $cle:literal, $sigma:literal, $texte:literal;)*) => {
        #[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, PartialOrd, Ord)]
        #[repr(u8)]
        pub enum Tactique { $($nom = $n),* }
        impl Tactique {
            pub const TOUTES: &'static [Tactique] = &[$(Tactique::$nom),*];
            pub fn cle(self) -> &'static str { match self { $(Tactique::$nom => $cle),* } }
            pub fn texte(self) -> &'static str { match self { $(Tactique::$nom => $texte),* } }
            pub fn depuis_cle(s: &str) -> Option<Tactique> { match s { $($cle => Some(Tactique::$nom),)* _ => None } }
            /// Étiquette Sigma (« attack.persistence ») vers étape.
            pub fn depuis_sigma(s: &str) -> Option<Tactique> { match s { $($sigma => Some(Tactique::$nom),)* _ => None } }
            pub fn bit(self) -> u16 { 1 << (self as u8) }
        }
    };
}

tactiques! {
    Reconnaissance = 0, "reconnaissance", "discovery", "Repérage";
    MotsDePasse = 1, "mots_de_passe", "credential_access", "Vol de mots de passe";
    Acces = 2, "acces", "initial_access", "Entrée";
    Execution = 3, "execution", "execution", "Lancement d'un programme";
    Persistance = 4, "persistance", "persistence", "Installation durable";
    Privileges = 5, "privileges", "privilege_escalation", "Prise de droits";
    Dissimulation = 6, "dissimulation", "defense_evasion", "Dissimulation";
    Propagation = 7, "propagation", "lateral_movement", "Propagation";
    Impact = 8, "impact", "impact", "Dégâts";
}
