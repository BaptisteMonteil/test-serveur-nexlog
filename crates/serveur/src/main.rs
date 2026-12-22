//! Serveur Nexlog : un seul programme, qui reçoit les journaux des agents,
//! détecte ce qui est anormal, l'explique en français et prévient la bonne personne.

mod agents_api;
mod base;
mod config;
mod courrier;
mod demo;
mod entretien;
mod etat;
mod fil;
mod horloge;
mod moteur;
mod pki;
mod reseau;
mod systeme;
mod traduction;
mod web;

use base::Usage;
use config::Config;
use etat::{Etat, Message};
use nexlog_commun::maintenant_ms;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::mpsc::sync_channel;
use std::sync::Arc;
use std::time::Duration;

const AIDE: &str = "Nexlog – serveur

Utilisation : nexlog-serveur [--config FICHIER] COMMANDE

  demarrer                    lance le serveur (commande par défaut)
  code                        affiche le code demandé à la première connexion
  jeton [HEURES] [MACHINES]   crée un jeton d'installation (24 h, 1 machine par défaut)
  mot-de-passe IDENTIFIANT    remplace le mot de passe d'un utilisateur
  regles [DOSSIER]            vérifie les règles livrées et celles du dossier
  archives                    vérifie l'intégrité des archives
  demo [DOSSIER]              montre Nexlog avec une entreprise fictive (port 9443)
  empreinte                   affiche l'empreinte de l'autorité de certification
  version                     affiche la version
";

fn main() -> ExitCode {
    systeme::fichiers_prives();
    systeme::regler_memoire();
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut chemin = PathBuf::from("/etc/nexlog/serveur.toml");
    if let Some(i) = args.iter().position(|a| a == "--config") {
        if i + 1 >= args.len() {
            eprintln!("--config attend un fichier");
            return ExitCode::FAILURE;
        }
        chemin = PathBuf::from(args.remove(i + 1));
        args.remove(i);
    }
    if args.first().map(|a| a == "demo").unwrap_or(false) {
        let option = |n: &str| args.iter().position(|a| a == n).and_then(|i| args.get(i + 1)).cloned();
        let dossier = args.get(1).filter(|a| !a.starts_with("--"));
        let r = demo::configurer(dossier, option("--port").and_then(|p| p.parse().ok()).unwrap_or(9443)).and_then(|c| demarrer(c, Some(option("--mot-de-passe"))));
        return match r {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("{e}");
                ExitCode::FAILURE
            }
        };
    }
    let config = match Config::charger(&chemin) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Configuration illisible : {e}");
            return ExitCode::FAILURE;
        }
    };
    systeme::prendre_identite(&config.donnees);
    let r = match args.first().map(|s| s.as_str()).unwrap_or("demarrer") {
        "demarrer" => demarrer(config, None),
        "code" => afficher_code(&config),
        "jeton" => creer_jeton(&config, args.get(1), args.get(2)),
        "mot-de-passe" => mot_de_passe(&config, args.get(1)),
        "regles" => verifier_regles(&config, args.get(1)),
        "archives" => verifier_archives(&config),
        "empreinte" => pki::Pki::ouvrir(&config.donnees.join("certificats")).map(|p| println!("{}", p.empreinte)),
        "version" | "--version" | "-V" => {
            println!("nexlog-serveur {}", env!("CARGO_PKG_VERSION"));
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
            eprintln!("<3>{e}");
            ExitCode::FAILURE
        }
    }
}

fn ouvrir_base(config: &Config, usage: Usage) -> Result<rusqlite::Connection, String> {
    std::fs::create_dir_all(&config.donnees).map_err(|e| format!("{} : {e}", config.donnees.display()))?;
    let mut c = base::ouvrir(&config.base(), usage).map_err(|e| format!("base de données : {e}"))?;
    base::migrer(&mut c).map_err(|e| format!("mise à jour de la base : {e}"))?;
    Ok(c)
}

/// Code à saisir dans le navigateur lors de la première connexion.
fn preparer_code(config: &Config, c: &rusqlite::Connection) -> Result<Option<String>, String> {
    let n: i64 = c.query_row("SELECT COUNT(*) FROM utilisateurs", [], |l| l.get(0)).map_err(|e| e.to_string())?;
    let f = config.donnees.join("code-installation");
    if n > 0 {
        let _ = std::fs::remove_file(f);
        return Ok(None);
    }
    if let Ok(t) = std::fs::read_to_string(&f) {
        if !t.trim().is_empty() {
            return Ok(Some(t.trim().to_string()));
        }
    }
    let j = web::machines::nouveau_jeton().map_err(|e| e.1)?;
    let code = j[..13].to_uppercase();
    pki::ecrire_prive(&f, code.as_bytes()).map_err(|e| format!("{} : {e}", f.display()))?;
    Ok(Some(code))
}

fn adresse_console(config: &Config) -> String {
    let h = systeme::adresses_locales().first().map(|a| a.to_string()).unwrap_or_else(|| "localhost".into());
    match config.port_web() {
        443 => format!("https://{h}"),
        p => format!("https://{h}:{p}"),
    }
}

fn afficher_code(config: &Config) -> Result<(), String> {
    let c = ouvrir_base(config, Usage::Lecture)?;
    match preparer_code(config, &c)? {
        Some(code) => println!("Ouvrez {} puis saisissez ce code : {code}", adresse_console(config)),
        None => println!("Nexlog est déjà installé : connectez-vous sur {}", adresse_console(config)),
    }
    Ok(())
}

fn creer_jeton(config: &Config, heures: Option<&String>, machines: Option<&String>) -> Result<(), String> {
    let n = |s: Option<&String>, d: i64| s.map(|s| s.parse::<i64>().map_err(|_| format!("nombre attendu : {s}"))).unwrap_or(Ok(d));
    let (h, m) = (n(heures, 24)?, n(machines, 1)?);
    let c = ouvrir_base(config, Usage::Lecture)?;
    let j = web::machines::nouveau_jeton().map_err(|e| e.1)?;
    web::machines::enregistrer_jeton(&c, &j, h, m, "ligne de commande").map_err(|e| e.to_string())?;
    base::journaliser(&c, "ligne de commande", "", "Jeton d'installation créé", &format!("{m} machine(s), {h} h"));
    println!("{j}");
    Ok(())
}

fn mot_de_passe(config: &Config, identifiant: Option<&String>) -> Result<(), String> {
    let id = identifiant.ok_or("indiquez l'identifiant : nexlog-serveur mot-de-passe IDENTIFIANT")?;
    let c = ouvrir_base(config, Usage::Lecture)?;
    eprint!("Nouveau mot de passe pour {id} (12 caractères au moins) : ");
    let mut m = String::new();
    std::io::stdin().read_line(&mut m).map_err(|e| e.to_string())?;
    let m = m.trim_end_matches(['\n', '\r']);
    web::session::mdp_acceptable(m, id).map_err(|e| e.1)?;
    let h = web::session::hacher(m).map_err(|e| e.1)?;
    let n = c.execute("UPDATE utilisateurs SET mdp=?2, totp='', totp_pas=0 WHERE identifiant=?1", [id, &h]).map_err(|e| e.to_string())?;
    if n == 0 {
        return Err(format!("aucun utilisateur « {id} »"));
    }
    let _ = c.execute("DELETE FROM sessions WHERE utilisateur=(SELECT id FROM utilisateurs WHERE identifiant=?1)", [id]);
    base::journaliser(&c, "ligne de commande", "", "Mot de passe remplacé", id);
    println!("Mot de passe remplacé. La double authentification est désactivée : réactivez-la après connexion.");
    Ok(())
}

fn verifier_regles(config: &Config, dossier: Option<&String>) -> Result<(), String> {
    let d = dossier.map(PathBuf::from).unwrap_or_else(|| config.regles.clone());
    let p = moteur::regles::charger(Some(&d));
    println!("{} règles valides, dont {} du dossier {}", p.regles.iter().filter(|r| r.id != moteur::REGLE_ESSAI).count(), p.regles.iter().filter(|r| !r.livree).count(), d.display());
    for (f, e) in &p.erreurs {
        println!("  {f} : {e}");
    }
    if p.erreurs.is_empty() {
        Ok(())
    } else {
        Err(format!("{} règle(s) ignorée(s)", p.erreurs.len()))
    }
}

fn verifier_archives(config: &Config) -> Result<(), String> {
    let c = ouvrir_base(config, Usage::Lecture)?;
    let (n, p) = entretien::verifier(&c, &config.donnees.join("archives")).map_err(|e| e.to_string())?;
    if p.is_empty() {
        println!("{n} archive(s) vérifiée(s) : aucune modification.");
        return Ok(());
    }
    for x in &p {
        println!("  {x}");
    }
    Err(format!("{} problème(s) dans les archives", p.len()))
}

/// `demonstration` : préparer d'abord l'entreprise fictive (et son mot de passe).
fn demarrer(config: Config, demonstration: Option<Option<String>>) -> Result<(), String> {
    let mut c = ouvrir_base(&config, Usage::Moteur)?;
    let suite = match demonstration {
        None => None,
        Some(mdp) => {
            let mdp = match mdp {
                Some(m) => m,
                None => web::machines::nouveau_jeton().map_err(|e| e.1)?[..13].to_string(),
            };
            let s = demo::preparer(&config, c, &mdp)?;
            println!("\nOuvrez {}\n  identifiant    demo\n  mot de passe   {mdp}\n", adresse_console(&config));
            c = ouvrir_base(&config, Usage::Moteur)?;
            Some(s)
        }
    };
    let console = fil::machine_console(&c).map_err(|e| e.to_string())?;
    if let Some(code) = preparer_code(&config, &c)? {
        println!("Première utilisation : ouvrez {} et saisissez le code {code}", adresse_console(&config));
    }

    let paquet = moteur::regles::charger(Some(&config.regles));
    for (f, e) in &paquet.erreurs {
        eprintln!("<4>règle ignorée, {f} : {e}");
    }
    let nb_regles = paquet.regles.iter().filter(|r| r.id != moteur::REGLE_ESSAI).count();
    let mut m = moteur::Moteur::nouveau(c, paquet).map_err(|e| format!("moteur : {e}"))?;
    m.rejouer(maintenant_ms()).map_err(|e| format!("moteur : {e}"))?;

    let certificats = config.donnees.join("certificats");
    let pki = pki::Pki::ouvrir(&certificats)?;
    let cert_agents = reseau::Certificat::nouveau(pki.certificat_serveur(&certificats, &config)?)?;
    let cert_web = match (&config.web.certificat, &config.web.cle) {
        (Some(a), Some(b)) => reseau::Certificat::nouveau(pki::certificat_externe(a, b)?)?,
        (None, None) => cert_agents.clone(),
        _ => return Err("indiquez à la fois [web] certificat et [web] cle".into()),
    };

    let (tm, rm) = sync_channel::<Message>(64);
    let (tc, rc) = sync_channel::<()>(1);
    let etat = Arc::new(Etat::nouveau(config.clone(), pki, tm, tc.clone()).map_err(|e| format!("base de données : {e}"))?);
    let tls_agents = reseau::tls_agents(&etat, cert_agents.clone())?;
    let tls_web = reseau::tls_web(cert_web)?;

    let fil = |nom: &str, f: Box<dyn FnOnce() + Send>| {
        std::thread::Builder::new().name(nom.into()).stack_size(1024 * 1024).spawn(f).map_err(|e| format!("fil {nom} : {e}"))
    };
    let moteur = fil("moteur", Box::new(move || fil::tourner(m, console, rm, tc)))?;
    let e = etat.clone();
    fil("courrier", Box::new(move || courrier::tourner(e, rc)))?;
    let (_te, re) = sync_channel::<()>(1);
    let e = etat.clone();
    fil("entretien", Box::new(move || entretien::tourner(e, Some(cert_agents), re)))?;

    // Un seul fil suffit au réseau : tout le travail lourd est fait ailleurs.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(4)
        .thread_keep_alive(Duration::from_secs(20))
        .build()
        .map_err(|e| e.to_string())?;
    let r = rt.block_on(async {
        let a = reseau::ecouter(&config.agents.ecoute).await?;
        let w = reseau::ecouter(&config.web.ecoute).await?;
        if !config.web.redirection.is_empty() {
            match reseau::ecouter(&config.web.redirection).await {
                Ok(l) => {
                    tokio::spawn(reseau::rediriger(l, config.port_web()));
                }
                Err(e) => eprintln!("<5>redirection http désactivée : {e}"),
            }
        }
        // Une agence entière peut sortir par une seule adresse.
        let pour_agents = reseau::Limites { connexions: 1024, par_adresse: 512, inactivite: Duration::from_secs(180), requete: Duration::from_secs(90) };
        let pour_web = reseau::Limites { connexions: 256, par_adresse: 64, inactivite: Duration::from_secs(90), requete: Duration::from_secs(30) };
        tokio::spawn(reseau::servir(a, tls_agents, agents_api::routes(etat.clone()), pour_agents));
        tokio::spawn(reseau::servir(w, tls_web, web::routes(etat.clone()), pour_web));
        println!(
            "Nexlog {} : interface sur {}, agents sur le port {}, {nb_regles} règles",
            env!("CARGO_PKG_VERSION"),
            adresse_console(&config),
            config.port_agents()
        );
        systeme::pret();
        if let Some(s) = suite {
            let e = etat.clone();
            std::thread::spawn(move || demo::animer(e, s));
        }
        systeme::attendre_arret().await;
        println!("Arrêt demandé, enregistrement en cours");
        let (t, r) = tokio::sync::oneshot::channel();
        let e = etat.clone();
        // La file peut être pleine : attendre son tour plutôt que perdre un lot.
        let _ = tokio::task::spawn_blocking(move || e.moteur.send(Message::Arret(t))).await;
        let _ = tokio::time::timeout(Duration::from_secs(20), r).await;
        Ok::<(), String>(())
    });
    rt.shutdown_timeout(Duration::from_secs(2));
    if r.is_ok() {
        let _ = moteur.join();
    }
    r
}
