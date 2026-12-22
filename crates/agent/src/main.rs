//! Agent Nexlog : lit les journaux de sécurité de la machine, écarte le bruit et
//! envoie le reste au serveur par une liaison chiffrée. Il n'exécute jamais
//! d'ordre venu du serveur et ne modifie rien sur la machine.

mod config;
mod envoi;
mod etat;
#[cfg_attr(unix, allow(dead_code))]
mod filtre;
mod integrite;
mod liaison;
#[cfg(unix)]
mod linux;
mod machine;
mod trace;
#[cfg(windows)]
mod windows;
#[cfg_attr(unix, allow(dead_code))]
mod xml;

use config::Config;
use etat::{Element, Positions};
use liaison::Liaison;
use nexlog_commun::{maintenant_ms, DemandeEnrolement, ReponseEnrolement};
use std::process::ExitCode;
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::time::Duration;

const AIDE: &str = "Nexlog – agent

Utilisation : nexlog-agent COMMANDE

  enroler --serveur HOTE:PORT --empreinte SHA256 --jeton JETON
                 enregistre cette machine auprès du serveur Nexlog
  demarrer       lance la surveillance
  verifier       teste la liaison avec le serveur et l'accès aux journaux
  apercu         affiche ce qui serait envoyé, sans rien envoyer
  version        affiche la version
";

/// Événements en attente d'envoi. Au-delà, les lectures patientent.
pub const FILE: usize = 1500;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let option = |n: &str| args.iter().position(|a| a == n).and_then(|i| args.get(i + 1)).cloned();
    let r = match args.first().map(|s| s.as_str()).unwrap_or("aide") {
        "enroler" => match (option("--serveur"), option("--empreinte"), option("--jeton")) {
            (Some(s), Some(e), Some(j)) => enroler(&s, &e, &j),
            _ => Err(format!("il manque une information\n\n{AIDE}")),
        },
        "demarrer" => demarrer(),
        "verifier" => verifier(),
        "apercu" => apercu(),
        #[cfg(windows)]
        "service" => windows::service::lancer(),
        #[cfg(windows)]
        "droits" => windows::droits::accorder(args.get(1).map(|a| a == "accorder").unwrap_or(false)),
        "version" | "--version" | "-V" => {
            println!("nexlog-agent {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        "aide" | "--help" | "-h" => {
            print!("{AIDE}");
            Ok(())
        }
        autre => Err(format!("commande inconnue : {autre}\n\n{AIDE}")),
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Erreur : {e}");
            ExitCode::FAILURE
        }
    }
}

fn enroler(serveur: &str, empreinte: &str, jeton: &str) -> Result<(), String> {
    let serveur = if serveur.rsplit(':').next().map(|p| p.parse::<u16>().is_ok()).unwrap_or(false) && serveur.contains(':') { serveur.to_string() } else { format!("{serveur}:8443") };
    if empreinte.len() != 64 || !empreinte.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("l'empreinte doit contenir 64 chiffres hexadécimaux : recopiez la commande affichée dans la page Machines".into());
    }
    let (cle, csr) = liaison::nouvelle_demande()?;
    let d = DemandeEnrolement { jeton: jeton.trim().into(), csr, etat: machine::decrire(maintenant_ms()), machine: machine::identifiant() };
    let mut l = Liaison::pour_enrolement(&serveur, empreinte)?;
    let r = l.poster("/agent/v1/enrolement", "application/json", &serde_json::to_vec(&d).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    let r: ReponseEnrolement = serde_json::from_slice(&r).map_err(|e| format!("réponse illisible : {e}"))?;
    let e = |e: std::io::Error| format!("écriture dans {} : {e}", config::dossier().display());
    config::ecrire("identite.pem", format!("{cle}{}", r.certificat).as_bytes(), true).map_err(e)?;
    config::ecrire("autorite.pem", r.autorite.as_bytes(), false).map_err(e)?;
    // Garder les réglages d'une installation précédente, changer seulement l'adresse.
    let mut c = config::charger().unwrap_or_else(|_| Config::nouvelle(serveur.clone()));
    c.serveur = serveur;
    config::ecrire("agent.toml", toml::to_string(&c).map_err(|e| e.to_string())?.as_bytes(), false).map_err(e)?;
    println!("Machine enregistrée : {} (n° {})", d.etat.nom, r.agent);
    Ok(())
}

/// Lance la lecture des sources, chacune dans son fil.
fn lire_sources(c: &Config, positions: &Positions, tx: &SyncSender<Element>) -> Result<(), String> {
    let fil = |nom: &str, f: Box<dyn FnOnce() + Send>| std::thread::Builder::new().name(nom.into()).stack_size(256 * 1024).spawn(f).map(|_| ()).map_err(|e| e.to_string());
    if c.integrite {
        let (p, t, i) = (positions.clone(), tx.clone(), Duration::from_secs(c.intervalle_integrite.max(5)));
        fil("integrite", Box::new(move || integrite::tourner(&p, i, t)))?;
    }
    #[cfg(unix)]
    {
        let (p, t, programmes) = (positions.clone(), tx.clone(), c.programmes.clone());
        fil(
            "journal",
            Box::new(move || {
                let mut essais = 0;
                loop {
                    match linux::journal::tourner(&p.journal, &programmes, &t) {
                        Ok(()) => return,
                        Err(e) => {
                            // Pas de journald (conteneur, vieille distribution) : lire les
                            // fichiers habituels à la place.
                            let habituels: Vec<_> = linux::fichiers::HABITUELS.iter().map(std::path::PathBuf::from).filter(|p| linux::fichiers::existe(p)).collect();
                            if essais == 0 && !habituels.is_empty() && p.journal.is_empty() {
                                souci!("journal système indisponible ({e}) : lecture de {habituels:?}");
                                let _ = t.send(Element::Source(nexlog_commun::EtatSource { nom: "Journal système".into(), ok: false, detail: format!("{e} ; fichiers lus à la place") }));
                                linux::fichiers::tourner(habituels.into_iter().map(|p| (p, false)).collect(), &p, &t);
                                return;
                            }
                            essais += 1;
                            souci!("journal système : {e}");
                            if t.send(Element::Source(nexlog_commun::EtatSource { nom: "Journal système".into(), ok: false, detail: e })).is_err() {
                                return;
                            }
                            std::thread::sleep(Duration::from_secs(60));
                        }
                    }
                }
            }),
        )?;
        if !c.fichiers.is_empty() {
            let (p, t, f) = (positions.clone(), tx.clone(), c.fichiers.iter().map(|f| (f.clone(), true)).collect());
            fil("fichiers", Box::new(move || linux::fichiers::tourner(f, &p, &t)))?;
        }
    }
    #[cfg(windows)]
    {
        let (p, t) = (positions.clone(), tx.clone());
        fil("journaux", Box::new(move || windows::evenements::tourner(&p, &t)))?;
    }
    Ok(())
}

fn demarrer() -> Result<(), String> {
    let (ta, ra) = sync_channel::<bool>(1);
    let (tx, rx) = sync_channel::<Element>(FILE);
    #[cfg(unix)]
    attendre_signal(ta, tx.clone());
    #[cfg(windows)]
    windows::service::attendre_ctrl_c(ta, tx.clone());
    surveiller(tx, rx, ra)
}

/// Cœur commun au service et au lancement à la main.
pub fn surveiller(tx: SyncSender<Element>, rx: Receiver<Element>, arret: Receiver<bool>) -> Result<(), String> {
    let c = config::charger()?;
    let positions = Positions::charger();
    let l = Liaison::ouvrir(&c.serveur)?;
    #[cfg(windows)]
    {
        let ok = windows::droits::reduire();
        let detail = if ok { String::new() } else { "non lisibles : une stratégie de sécurité a retiré ce droit au service".into() };
        let _ = tx.send(Element::Source(nexlog_commun::EtatSource { nom: "Profils des utilisateurs".into(), ok, detail }));
    }
    lire_sources(&c, &positions, &tx)?;
    info!("nexlog-agent {} : surveillance de {}, serveur {}", env!("CARGO_PKG_VERSION"), machine::decrire(0).nom, c.serveur);
    envoi::tourner(l, positions, c.integrite, rx, arret)
}

/// Attend SIGTERM ou SIGINT sans consommer de temps processeur.
#[cfg(unix)]
fn attendre_signal(ta: SyncSender<bool>, tx: SyncSender<Element>) {
    // SAFETY : le masque est posé avant la création des autres fils, qui en héritent.
    let masque = unsafe {
        let mut m: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut m);
        libc::sigaddset(&mut m, libc::SIGTERM);
        libc::sigaddset(&mut m, libc::SIGINT);
        libc::pthread_sigmask(libc::SIG_BLOCK, &m, std::ptr::null_mut());
        m
    };
    let _ = std::thread::Builder::new().name("signaux".into()).stack_size(128 * 1024).spawn(move || {
        let mut s = 0;
        // SAFETY : attend l'un des signaux du masque.
        while unsafe { libc::sigwait(&masque, &mut s) } != 0 {}
        let _ = ta.send(extinction_en_cours());
        let _ = tx.try_send(Element::Reveil);
    });
}

/// La machine s'éteint-elle, ou arrête-t-on seulement l'agent ?
#[cfg(unix)]
fn extinction_en_cours() -> bool {
    std::process::Command::new("systemctl")
        .arg("is-system-running")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "stopping")
        .unwrap_or(false)
}

fn verifier() -> Result<(), String> {
    let mut bon = true;
    let mut dire = |ok: bool, t: String| {
        println!("[{}] {t}", if ok { "OK" } else { "!!" });
        bon &= ok;
    };
    let m = machine::decrire(0);
    dire(true, format!("{}, {}, {}", m.nom, m.systeme, if m.role == "serveur" { "serveur" } else { "poste de travail" }));
    match config::charger() {
        Err(e) => dire(false, e),
        Ok(c) => {
            dire(true, format!("configuration lue, serveur {}", c.serveur));
            let r = Liaison::ouvrir(&c.serveur).and_then(|mut l| {
                let lot = nexlog_commun::Lot { v: nexlog_commun::PROTOCOLE, envoye: maintenant_ms(), etat: None, ev: vec![] };
                l.poster("/agent/v1/lot", "application/gzip", &nexlog_commun::compresser(&serde_json::to_vec(&lot).unwrap_or_default())).map_err(|e| e.to_string())
            });
            match r {
                Ok(_) => dire(true, "liaison chiffrée établie, certificat accepté".into()),
                Err(e) => dire(false, format!("liaison : {e}")),
            }
        }
    }
    let (tx, rx) = sync_channel(FILE);
    lire_sources(&Config { integrite: false, ..Config::nouvelle(String::new()) }, &Positions::default(), &tx)?;
    let fin = std::time::Instant::now() + Duration::from_secs(4);
    while let Ok(e) = rx.recv_timeout(fin.saturating_duration_since(std::time::Instant::now())) {
        if let Element::Source(s) = e {
            // Sysmon et le planificateur sont facultatifs : leur absence est normale.
            let facultatif = !s.ok && s.detail.starts_with("absent");
            dire(s.ok || facultatif, format!("{}{}", s.nom, if s.detail.is_empty() { String::new() } else { format!(" : {}", s.detail) }));
        }
    }
    if bon {
        println!("Tout est en ordre.");
        Ok(())
    } else {
        Err("au moins un point est à corriger".into())
    }
}

fn apercu() -> Result<(), String> {
    let (tx, rx) = sync_channel(FILE);
    let c = config::charger().unwrap_or_else(|_| Config::nouvelle(String::new()));
    lire_sources(&Config { intervalle_integrite: 5, ..c }, &Positions::default(), &tx)?;
    println!("Aperçu en direct (Ctrl+C pour quitter)");
    for e in rx {
        match e {
            Element::Evenement(e, _) => println!("{}", serde_json::to_string(&e).unwrap_or_default()),
            Element::Source(s) => println!("# {} : {} {}", s.nom, if s.ok { "ok" } else { "indisponible" }, s.detail),
            _ => {}
        }
    }
    Ok(())
}
