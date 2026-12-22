//! La traduction : de l'événement technique à une phrase que tout le monde
//! comprend. Aucun texte n'est généré au hasard : ce sont des modèles écrits par
//! l'équipe, complétés avec les données réelles.

use crate::horloge;
use crate::moteur::evenement::{est_compte_systeme, est_ip_publique, Action, Evenement, Mode};
use crate::moteur::regles::{Fiche, Regle};
use serde_json::Value;

// ───────────────────────────── Modèles de texte ─────────────────────────────

/// Valeur d'un repère. `None` : information absente.
fn valeur(nom: &str, v: &Value) -> Option<String> {
    let t = |c: &str| v.get(c).and_then(|x| x.as_str()).filter(|s| !s.is_empty()).map(String::from);
    let n = |c: &str| v.get(c).and_then(|x| x.as_i64());
    let ts = n("ts").unwrap_or(0);
    match nom {
        "origine" => {
            let nb = n("nb_ips").unwrap_or(0);
            if nb > 1 {
                let ips = t("ips").unwrap_or_default();
                let publiques = ips.split(", ").filter(|i| est_ip_publique(i)).count() as i64;
                let combien = if nb >= 8 { "de nombreuses".to_string() } else { nb.to_string() };
                return Some(if publiques == nb.min(8) {
                    format!("{combien} adresses Internet différentes")
                } else {
                    format!("{combien} adresses différentes")
                });
            }
            t("ip").map(|ip| {
                if est_ip_publique(&ip) {
                    format!("Internet (adresse {ip})")
                } else {
                    format!("un appareil de votre réseau ({ip})")
                }
            })
        }
        "heure" => Some(horloge::heure(ts)),
        "date" => Some(horloge::date_heure(ts)),
        "duree" => Some(horloge::duree(ts - n("premier").unwrap_or(ts))),
        "nombre" | "distincts" | "nb_ips" => n(nom).map(|x| x.to_string()),
        "machine" => Some(t("machine").unwrap_or_else(|| "une machine".into())),
        "programme" => t("processus").or_else(|| t("fichier").map(|f| crate::moteur::evenement::nom_fichier(&f).to_string())),
        "fichier_court" => t("fichier").map(|f| crate::moteur::evenement::nom_fichier(&f).to_string()),
        "acces" => match v.get("mode").and_then(|m| m.as_str()).unwrap_or("") {
            "clavier" | "deverrouillage" => Some("devant la machine".into()),
            "distance" => Some("à distance".into()),
            "reseau" => Some("par le réseau".into()),
            _ => None,
        },
        "journal" => Some(match v.get("fichier").and_then(|f| f.as_str()).unwrap_or("") {
            "Security" => "de sécurité".into(),
            "System" => "système".into(),
            "" => "de la machine".into(),
            autre => format!("« {autre} »"),
        }),
        _ => t(nom),
    }
}

/// Commence par une voyelle. Un « h » ne compte pas : rien ne dit s'il est muet.
fn voyelle(nom: &str) -> bool {
    nom.chars().next().is_some_and(|c| "aeiouàâäéèêëîïôöùûüœæ".contains(c.to_lowercase().next().unwrap_or(c)))
}

/// « de » devant un nom : « de PC-COMPTA », « d'ACCUEIL », « du système ».
pub fn de(nom: &str) -> String {
    match nom.strip_prefix("le ") {
        Some(suite) => format!("du {suite}"),
        None if voyelle(nom) => format!("d'{nom}"),
        None => format!("de {nom}"),
    }
}

/// Remplit un modèle. `{compte}` est remplacé par sa valeur ; un passage entre
/// `[[` et `]]` disparaît si l'une de ses informations manque.
pub fn remplir(modele: &str, v: &Value) -> String {
    fn simple(m: &str, v: &Value) -> (String, bool) {
        let mut r = String::with_capacity(m.len() + 32);
        let mut complet = true;
        let mut reste = m;
        while let Some(i) = reste.find('{') {
            r.push_str(&reste[..i]);
            let Some(j) = reste[i..].find('}') else {
                r.push_str(&reste[i..]);
                return (r, complet);
            };
            match valeur(&reste[i + 1..i + j], v) {
                Some(x) => {
                    // « l'antivirus de {machine} » : « l'antivirus d'ACCUEIL ».
                    if voyelle(&x) && (r.ends_with(" de ") || r.ends_with(" que ")) {
                        r.truncate(r.len() - 2);
                        r.push('\'');
                    }
                    r.push_str(&x)
                }
                None => {
                    complet = false;
                    r.push_str("inconnu");
                }
            }
            reste = &reste[i + j + 1..];
        }
        r.push_str(reste);
        (r, complet)
    }
    let mut r = String::with_capacity(modele.len() + 64);
    let mut reste = modele;
    while let Some(i) = reste.find("[[") {
        let Some(j) = reste[i..].find("]]") else { break };
        r.push_str(&simple(&reste[..i], v).0);
        let (t, complet) = simple(&reste[i + 2..i + j], v);
        if complet {
            r.push_str(&t);
        }
        reste = &reste[i + j + 2..];
    }
    r.push_str(&simple(reste, v).0);
    r
}

pub fn titre(modele: &str, v: &Value) -> String {
    remplir(modele, v)
}

/// La fiche d'une règle, complétée avec les données d'une alerte.
pub fn fiche(r: &Regle, v: &Value) -> Fiche {
    Fiche {
        titre: remplir(&r.fiche.titre, v),
        question: remplir(&r.fiche.question, v),
        passe: remplir(&r.fiche.passe, v),
        pourquoi: remplir(&r.fiche.pourquoi, v),
        gestes: r.fiche.gestes.iter().map(|g| remplir(g, v)).collect(),
        expert: remplir(&r.fiche.expert, v),
    }
}

// ───────────────────────────── Événements ─────────────────────────────

/// Raccourcit une commande pour l'affichage.
fn extrait(s: &str, n: usize) -> String {
    let s = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if s.chars().count() > n {
        s.chars().take(n).collect::<String>() + "…"
    } else {
        s
    }
}

/// Un événement en une phrase simple. Calculée à l'affichage, jamais stockée :
/// améliorer une phrase l'améliore aussi pour les événements passés.
pub fn evenement(e: &Evenement) -> String {
    let qui = |c: &str| {
        if c.is_empty() {
            "un compte inconnu".to_string()
        } else if est_compte_systeme(c) {
            "le système".to_string()
        } else {
            format!("« {c} »")
        }
    };
    let compte = qui(&e.compte);
    let cible = qui(&e.cible);
    let maj = |s: String| {
        let mut c = s.chars();
        c.next().map(|p| p.to_uppercase().collect::<String>() + c.as_str()).unwrap_or_default()
    };
    let depuis = if e.ip.is_empty() {
        String::new()
    } else if e.ip_publique() {
        format!(" depuis Internet ({})", e.ip)
    } else {
        format!(" depuis {}", e.ip)
    };
    let par = |c: &str| if c.is_empty() { String::new() } else { format!(" par {}", qui(c)) };
    let raison = if e.motif.is_empty() { String::new() } else { format!(" : {}", e.motif) };
    match e.action {
        Action::ConnexionOk => match e.mode {
            Mode::Clavier => format!("{} a ouvert une session sur place", maj(compte)),
            Mode::Deverrouillage => format!("{} a déverrouillé sa session{depuis}", maj(compte)),
            Mode::Reseau => format!("{} a accédé à la machine par le réseau{depuis}", maj(compte)),
            Mode::Distance => format!("{} s'est connecté à distance{depuis}", maj(compte)),
            _ => format!("{} s'est connecté{depuis}", maj(compte)),
        },
        Action::ConnexionEchec if e.nombre > 1 => format!("{} connexions refusées pour {compte}{depuis}{raison}", e.nombre),
        Action::ConnexionEchec => format!("Connexion refusée pour {compte}{depuis}{raison}"),
        Action::ConnexionAbandon => format!("Une connexion {}{depuis} n'a pas abouti", de(&compte)),
        Action::Deconnexion => format!("{} s'est déconnecté", maj(compte)),
        Action::CompteVerrouille => {
            let d = if e.appareil.is_empty() { String::new() } else { format!(", depuis l'ordinateur {}", e.appareil) };
            format!("Le compte {cible} a été verrouillé après trop d'erreurs de mot de passe{d}")
        }
        Action::CompteDeverrouille => format!("Le compte {cible} a été déverrouillé{}", par(&e.compte)),
        Action::CompteCree if e.motif == "compte technique" => format!("Un logiciel a créé le compte technique {cible}"),
        Action::CompteCree => format!("Le compte {cible} a été créé{}", par(&e.compte)),
        Action::CompteSupprime => format!("Le compte {cible} a été supprimé{}", par(&e.compte)),
        Action::CompteActive => format!("Le compte {cible} a été activé{}", par(&e.compte)),
        Action::CompteDesactive => format!("Le compte {cible} a été désactivé{}", par(&e.compte)),
        Action::MdpChange => format!("Le mot de passe {} a été changé", de(&cible)),
        Action::MdpReinitialise => format!("Le mot de passe {} a été réinitialisé{}", de(&cible), par(&e.compte)),
        Action::GroupeAjout => format!("{} a été ajouté au groupe « {} »{}", maj(cible), e.groupe, par(&e.compte)),
        Action::GroupeRetrait => format!("{} a été retiré du groupe « {} »{}", maj(cible), e.groupe, par(&e.compte)),
        Action::ElevationOk => {
            let c = if e.commande.is_empty() || e.commande == "su" { String::new() } else { format!(" pour lancer : {}", extrait(&e.commande, 90)) };
            format!("{} a utilisé les droits d'administrateur{c}", maj(compte))
        }
        Action::ElevationEchec => format!("{} n'a pas réussi à obtenir les droits d'administrateur : mot de passe incorrect", maj(compte)),
        Action::ElevationRefusee => format!("{} a demandé les droits d'administrateur sans y être autorisé", maj(compte)),
        Action::ServiceCree => format!("Un service a été installé : « {} »{}", e.service, par(&e.compte)),
        Action::ServiceArrete => format!("Le service « {} » s'est arrêté", e.service),
        Action::ServiceDemarre => format!("Le service « {} » a démarré", e.service),
        Action::ServiceDesactive => format!("Le service « {} » ne démarrera plus automatiquement", e.service),
        Action::TacheCreee => {
            let c = if e.commande.is_empty() { String::new() } else { format!(", qui lance : {}", extrait(&e.commande, 90)) };
            format!("Une tâche automatique a été créée : « {} »{}{c}", e.service, par(&e.compte))
        }
        Action::ProgrammeLance => {
            let c = if e.commande.is_empty() { e.processus.to_string() } else { extrait(&e.commande, 110) };
            format!("{} a lancé : {c}", maj(compte))
        }
        Action::ScriptSuspect => format!("Windows a jugé un script PowerShell suspect : {}", extrait(&e.commande, 100)),
        Action::DemarrageAuto => format!("« {} » se lancera à chaque démarrage : {}", e.service, extrait(&e.commande, 90)),
        Action::LogicielInstalle => format!("Un logiciel a été installé : {}", extrait(&e.fichier, 90)),
        Action::JournalEfface => {
            let j = match e.fichier.as_ref() {
                "Security" => "de sécurité".to_string(),
                "System" => "système".to_string(),
                x => format!("« {x} »"),
            };
            format!("Le journal {j} a été effacé{}", par(&e.compte))
        }
        Action::AuditModifie => format!("Les réglages de surveillance de Windows ont été modifiés{}{raison}", par(&e.compte)),
        Action::AntivirusMenace => format!("L'antivirus a trouvé une menace : {}{}", e.menace, si(&e.fichier, " dans ")),
        Action::AntivirusNettoye => format!("L'antivirus a neutralisé une menace : {}", e.menace),
        Action::AntivirusEchec => format!("L'antivirus n'a pas réussi à neutraliser une menace : {}", e.menace),
        Action::AntivirusDesactive => "La protection antivirus a été désactivée".into(),
        Action::AntivirusActive => "La protection antivirus a été réactivée".into(),
        Action::ParefeuDesactive => format!("Le pare-feu a été désactivé ({})", e.service),
        Action::ParefeuActive => format!("Le pare-feu a été réactivé ({})", e.service),
        Action::FichierModifie => {
            let quoi = match e.motif.as_ref() {
                "cree" => "a été créé",
                "supprime" => "a été supprimé",
                "droits" => "a changé de propriétaire ou de droits",
                _ => "a été modifié",
            };
            format!("Le fichier sensible {} {quoi}", e.fichier)
        }
        Action::CleSshAjoutee => {
            let c = if e.appareil.is_empty() { String::new() } else { format!(" ({})", e.appareil) };
            format!("Une clé d'accès à distance a été ajoutée au compte {cible}{c}")
        }
        Action::CompteRootCree => format!("Le compte {cible} a reçu les pleins pouvoirs sur la machine"),
        Action::UsbBranche => format!("Un support USB a été branché : {}", if e.appareil.is_empty() { "modèle inconnu" } else { &e.appareil }),
        Action::HeureModifiee => format!("L'horloge de la machine a été changée{}", par(&e.compte)),
        Action::SystemeDemarre => "La machine a démarré".into(),
        Action::SystemeArrete => format!("La machine a été éteinte ou redémarrée{}", par(&e.compte)),
        Action::MajSysteme => {
            if e.fichier.is_empty() {
                "Une mise à jour du système est en cours".into()
            } else {
                format!("Mise à jour : {}", extrait(&e.fichier, 90))
            }
        }
        Action::AgentDemarre => "La surveillance Nexlog a démarré sur cette machine".into(),
        Action::AgentArrete => "La surveillance Nexlog a été arrêtée sur cette machine".into(),
        Action::AgentMuet => format!("Cette machine ne répond plus{raison}"),
        Action::ConsoleEchec => format!("Connexion refusée à la console Nexlog pour {compte}{depuis}"),
        Action::ConsoleOk => format!("{} s'est connecté à la console Nexlog{depuis}", maj(compte)),
        Action::TestInstallation => "Test de l'installation demandé depuis la console".into(),
        Action::Autre => {
            if e.message.is_empty() {
                format!("Événement {} ({})", e.code, e.origine)
            } else {
                format!("{} : {}", e.origine, extrait(&e.message, 140))
            }
        }
    }
}

fn si(v: &str, avant: &str) -> String {
    if v.is_empty() {
        String::new()
    } else {
        format!("{avant}{v}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn passages_optionnels() {
        let v = json!({"machine": "PC-COMPTA", "compte": "paul", "nombre": 12});
        assert_eq!(remplir("{nombre} essais sur {machine}[[ depuis {origine}]].", &v), "12 essais sur PC-COMPTA.");
        let v = json!({"machine": "PC-COMPTA", "ip": "203.0.113.4", "nb_ips": 1});
        assert_eq!(remplir("Sur {machine}[[ depuis {origine}]].", &v), "Sur PC-COMPTA depuis Internet (adresse 203.0.113.4).");
        let v = json!({"ips": "192.168.1.4, 192.168.1.5", "nb_ips": 2});
        assert_eq!(remplir("{origine}", &v), "2 adresses différentes");
        assert_eq!(remplir("Accolade { seule", &v), "Accolade { seule");
        assert_eq!(remplir("Crochets [[ ouverts", &v), "Crochets [[ ouverts");
    }

    #[test]
    fn de_devant_une_voyelle() {
        let accueil = json!({"machine": "ACCUEIL"});
        assert_eq!(remplir("L'antivirus de {machine} est coupé. Tant que {machine} reste allumé…", &accueil), "L'antivirus d'ACCUEIL est coupé. Tant qu'ACCUEIL reste allumé…");
        assert_eq!(remplir("L'antivirus de {machine}", &json!({"machine": "PC-COMPTA"})), "L'antivirus de PC-COMPTA");
        assert_eq!(remplir("L'antivirus de {machine}", &json!({})), "L'antivirus d'une machine");
        assert_eq!([de("Émile"), de("le système"), de("HP-2"), de("votre entreprise")], ["d'Émile", "du système", "de HP-2", "de votre entreprise"]);
    }
}
