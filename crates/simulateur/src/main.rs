//! Envoie au serveur, par le vrai protocole, la vie d'une petite entreprise.
//! Sert à essayer une installation, à la montrer, et à mesurer ce qu'elle tient.

use nexlog_commun::{compresser, maintenant_ms, DemandeEnrolement, EtatAgent, Lot, ReponseEnrolement, PROTOCOLE};
use nexlog_simulateur::{attaques, etat, Alea, Fait, ATTAQUES, PARC};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

mod config {
    //! Chaque machine simulée a son dossier : la liaison de l'agent est reprise
    //! telle quelle, sans rien contourner.
    use std::cell::RefCell;
    use std::path::PathBuf;
    thread_local!(static DOSSIER: RefCell<PathBuf> = RefCell::new(PathBuf::new()));
    pub fn choisir(p: PathBuf) {
        DOSSIER.with(|d| *d.borrow_mut() = p);
    }
    pub fn dossier() -> PathBuf {
        DOSSIER.with(|d| d.borrow().clone())
    }
    pub fn ecrire(nom: &str, contenu: &[u8], _secret: bool) -> std::io::Result<()> {
        std::fs::create_dir_all(dossier())?;
        std::fs::write(dossier().join(nom), contenu)
    }
}
#[path = "../../agent/src/liaison.rs"]
#[allow(dead_code)]
mod liaison;
use liaison::Liaison;

const AIDE: &str = "Nexlog – simulateur (pour les essais : crée de fausses machines)

Utilisation : nexlog-simulateur COMMANDE [OPTIONS]

  preparer --serveur HOTE:PORT --empreinte SHA256 --jeton JETON [--machines N]
                     enregistre N fausses machines (7 par défaut : l'entreprise type)
  veiller [--minutes N]
                     garde ces machines « allumées », avec une activité ordinaire
  attaque NOM|toutes joue une attaque et rend la main
  attaques           liste les attaques
  charge [--evenements N] [--lot N]
                     envoie N événements aussi vite que possible et mesure

Options : --dossier DOSSIER (certificats des fausses machines, ./simulation par défaut)
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let option = |n: &str| args.iter().position(|a| a == n).and_then(|i| args.get(i + 1)).cloned();
    let nombre = |n: &str, d: u64| option(n).and_then(|v| v.parse().ok()).unwrap_or(d);
    let base = std::path::PathBuf::from(option("--dossier").unwrap_or_else(|| "simulation".into()));
    let r = match args.first().map(|s| s.as_str()).unwrap_or("aide") {
        "preparer" => match (option("--serveur"), option("--empreinte"), option("--jeton")) {
            (Some(s), Some(e), Some(j)) => preparer(&base, &s, &e, &j, nombre("--machines", PARC.len() as u64) as usize),
            _ => Err(format!("il manque une information\n\n{AIDE}")),
        },
        "veiller" => veiller(&base, nombre("--minutes", 0)),
        "attaque" => match args.get(1).map(|s| s.as_str()) {
            Some("toutes") => ATTAQUES.iter().try_for_each(|a| attaquer(&base, a).map(|_| std::thread::sleep(Duration::from_secs(2)))),
            Some(n) => attaques::trouver(n).ok_or(format!("attaque inconnue : {n}")).and_then(|a| attaquer(&base, a)),
            None => Err("quelle attaque ? Voir : nexlog-simulateur attaques".into()),
        },
        "attaques" => {
            for a in &ATTAQUES {
                println!("{:18} {}\n{:18} {}\n", a.cle, a.titre, "", a.recit);
            }
            Ok(())
        }
        "charge" => charge(&base, nombre("--evenements", 200_000), nombre("--lot", 500) as usize),
        _ => {
            print!("{AIDE}");
            Ok(())
        }
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Erreur : {e}");
            ExitCode::FAILURE
        }
    }
}

/// Description de la machine n° `i` ; au-delà des sept, des postes numérotés.
fn decrire(i: usize, maintenant: i64) -> EtatAgent {
    let mut e = etat(&PARC[if i < PARC.len() { i } else { 4 + i % 3 }], maintenant - 3_600_000, maintenant);
    if i >= PARC.len() {
        e.nom = format!("PC-SIMU-{i:03}");
    }
    e
}

fn preparer(base: &std::path::Path, serveur: &str, empreinte: &str, jeton: &str, n: usize) -> Result<(), String> {
    std::fs::create_dir_all(base).map_err(|e| e.to_string())?;
    for i in 0..n {
        config::choisir(base.join(i.to_string()));
        let (cle, csr) = liaison::nouvelle_demande()?;
        let etat = decrire(i, maintenant_ms());
        let machine = nexlog_commun::hexa(&nexlog_commun::sha256(format!("simulation {}", etat.nom).as_bytes())[..16]);
        let nom = etat.nom.clone();
        let d = DemandeEnrolement { jeton: jeton.into(), csr, etat, machine };
        let r = Liaison::pour_enrolement(serveur, empreinte)?.poster("/agent/v1/enrolement", "application/json", &serde_json::to_vec(&d).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        let r: ReponseEnrolement = serde_json::from_slice(&r).map_err(|e| e.to_string())?;
        config::ecrire("identite.pem", format!("{cle}{}", r.certificat).as_bytes(), true).map_err(|e| e.to_string())?;
        config::ecrire("autorite.pem", r.autorite.as_bytes(), false).map_err(|e| e.to_string())?;
        println!("{nom} (n° {})", r.agent);
    }
    std::fs::write(base.join("serveur"), serveur).map_err(|e| e.to_string())
}

fn ouvrir(base: &std::path::Path, i: usize) -> Result<Liaison, String> {
    config::choisir(base.join(i.to_string()));
    let s = std::fs::read_to_string(base.join("serveur")).map_err(|_| "aucune machine simulée ici : commencez par « preparer »".to_string())?;
    Liaison::ouvrir(s.trim())
}

fn nombre_de_machines(base: &std::path::Path) -> usize {
    (0..).take_while(|i| base.join(i.to_string()).join("identite.pem").exists()).count()
}

fn envoyer(l: &mut Liaison, i: usize, ev: Vec<nexlog_commun::EvenementBrut<'static>>, avec_etat: bool) -> Result<u32, String> {
    let t = maintenant_ms();
    let lot = Lot { v: PROTOCOLE, envoye: t, etat: avec_etat.then(|| decrire(i, t)), ev };
    let r = l.poster("/agent/v1/lot", "application/gzip", &compresser(&serde_json::to_vec(&lot).map_err(|e| e.to_string())?)).map_err(|e| e.to_string())?;
    serde_json::from_slice::<nexlog_commun::ReponseLot>(&r).map(|r| r.acceptes).map_err(|e| e.to_string())
}

fn attaquer(base: &std::path::Path, a: &attaques::Attaque) -> Result<(), String> {
    println!("{}\n  {}", a.titre, a.recit);
    let t = maintenant_ms();
    let faits = (a.jouer)(&mut Alea::nouveau(t as u64), 0);
    // Tout vient de se passer : le dernier événement date de maintenant.
    let fin = faits.iter().map(|f| f.1.ts).max().unwrap_or(0);
    let mut par_machine: std::collections::BTreeMap<usize, Vec<Fait>> = Default::default();
    for (k, (m, mut e)) in faits.into_iter().enumerate() {
        e.ts += t - fin;
        par_machine.entry(m).or_default().push((m, e.position("simulation", t as u64 * 100 + k as u64)));
    }
    for (m, f) in par_machine {
        let n = envoyer(&mut ouvrir(base, m)?, m, f.into_iter().map(|x| x.1).collect(), true)?;
        println!("  {} : {n} événements", PARC[m].nom);
    }
    Ok(())
}

fn veiller(base: &std::path::Path, minutes: u64) -> Result<(), String> {
    let n = nombre_de_machines(base);
    println!("{n} machines simulées, Ctrl+C pour arrêter");
    let mut a = Alea::nouveau(maintenant_ms() as u64);
    let fin = (minutes > 0).then(|| Instant::now() + Duration::from_secs(minutes * 60));
    let mut l: Vec<Liaison> = (0..n).map(|i| ouvrir(base, i)).collect::<Result<_, _>>()?;
    let mut k = maintenant_ms() as u64 * 100;
    while fin.is_none_or(|f| Instant::now() < f) {
        for (i, l) in l.iter_mut().enumerate() {
            let t = maintenant_ms();
            let mut ev = vec![];
            if a.chance(200) {
                k += 1;
                let m = &PARC[if i < PARC.len() { i } else { 4 + i % 3 }];
                let e = if m.os == "windows" { nexlog_simulateur::session(t, if m.personne.is_empty() { "sandrine" } else { m.personne }, if m.personne.is_empty() { "192.168.1.21" } else { "127.0.0.1" }, if m.personne.is_empty() { "3" } else { "7" }) } else { nexlog_simulateur::linux(t, "sshd", format!("Failed password for invalid user test from 193.32.{}.{} port 40022 ssh2", a.entre(1, 250), a.entre(1, 250))) };
                ev.push(e.position("simulation", k));
            }
            if let Err(e) = envoyer(l, i, ev, true) {
                eprintln!("machine {i} : {e}");
            }
        }
        std::thread::sleep(Duration::from_secs(20));
    }
    Ok(())
}

/// Débit : chaque machine envoie ses lots à la suite, du plus ancien au plus récent,
/// comme après une coupure de quatre semaines.
fn charge(base: &std::path::Path, total: u64, par_lot: usize) -> Result<(), String> {
    let n = nombre_de_machines(base);
    if n == 0 {
        return Err("aucune machine simulée ici : commencez par « preparer »".into());
    }
    let minuit = maintenant_ms() - 86_400_000;
    let (faits, octets) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
    let debut = Instant::now();
    let fils: Vec<_> = (0..n)
        .map(|i| {
            let (base, faits, octets, part) = (base.to_path_buf(), faits.clone(), octets.clone(), total / n as u64);
            std::thread::spawn(move || -> Result<(), String> {
                let mut l = ouvrir(&base, i)?;
                let mut a = Alea::nouveau(i as u64 + 1);
                let (mut k, mut envoyes) = (maintenant_ms() as u64 * 1000, 0u64);
                while envoyes < part {
                    // Des journées ordinaires, attribuées à cette machine.
                    let jour = minuit - (27 - 27 * envoyes as i64 / part as i64) * 86_400_000;
                    let mut ev: Vec<_> = vec![];
                    while ev.len() < par_lot {
                        ev.extend(nexlog_simulateur::journee(&mut a, jour, 1, 100).into_iter().map(|f| f.1));
                    }
                    ev.truncate(par_lot);
                    for e in ev.iter_mut() {
                        k += 1;
                        e.epoque = "charge".into();
                        e.position = k;
                    }
                    let lot = Lot { v: PROTOCOLE, envoye: maintenant_ms(), etat: None, ev };
                    let c = compresser(&serde_json::to_vec(&lot).map_err(|e| e.to_string())?);
                    octets.fetch_add(c.len() as u64, Ordering::Relaxed);
                    l.poster("/agent/v1/lot", "application/gzip", &c).map_err(|e| e.to_string())?;
                    envoyes += par_lot as u64;
                    faits.fetch_add(par_lot as u64, Ordering::Relaxed);
                }
                Ok(())
            })
        })
        .collect();
    for f in fils {
        f.join().map_err(|_| "un fil s'est arrêté".to_string())??;
    }
    let (s, n, o) = (debut.elapsed().as_secs_f64(), faits.load(Ordering::Relaxed), octets.load(Ordering::Relaxed));
    println!("{n} événements en {s:.1} s : {:.0} par seconde, {:.0} octets par événement sur le réseau", n as f64 / s, o as f64 / n as f64);
    Ok(())
}
