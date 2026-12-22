//! Contrôle d'intégrité : quelques dizaines de fichiers qui décident qui peut
//! entrer et ce que la machine lance toute seule. Le noyau Linux nous réveille
//! quand l'un d'eux change ; ailleurs, un coup d'œil à leur date toutes les
//! 30 secondes suffit. Le contenu n'est relu que s'il a changé.

use crate::etat::{Element, Marque, Positions};
use nexlog_commun::{hexa, maintenant_ms, sha256, EvenementBrut, Source};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::mpsc::SyncSender;
use std::time::Duration;

/// Que surveiller : (motif, catégorie). `*` remplace un nom dans le dossier.
#[cfg(unix)]
const FICHIERS: &[(&str, &str)] = &[
    ("/etc/ssh/sshd_config", "accès à distance"),
    ("/etc/ssh/sshd_config.d/*", "accès à distance"),
    ("/etc/sudoers", "droits d'administrateur"),
    ("/etc/sudoers.d/*", "droits d'administrateur"),
    ("/etc/crontab", "tâches automatiques"),
    ("/etc/cron.d/*", "tâches automatiques"),
    ("/etc/cron.hourly/*", "tâches automatiques"),
    ("/etc/cron.daily/*", "tâches automatiques"),
    ("/etc/cron.weekly/*", "tâches automatiques"),
    ("/etc/cron.monthly/*", "tâches automatiques"),
    ("/var/spool/cron/crontabs/*", "tâches automatiques"),
    ("/var/spool/cron/*", "tâches automatiques"),
    ("/etc/systemd/system/*.service", "services"),
    ("/etc/systemd/system/*.timer", "services"),
    ("/etc/rc.local", "services"),
    ("/etc/pam.d/*", "authentification"),
    ("/etc/profile", "ouverture de session"),
    ("/etc/profile.d/*", "ouverture de session"),
    ("/etc/bash.bashrc", "ouverture de session"),
    ("/etc/environment", "ouverture de session"),
    ("/etc/ld.so.preload", "programmes du système"),
    ("/root/.ssh/authorized_keys", "clés"),
    ("/home/*/.ssh/authorized_keys", "clés"),
    ("/etc/passwd", "comptes"),
];

#[cfg(windows)]
const FICHIERS: &[(&str, &str)] = &[];

const LU_MAX: u64 = 1024 * 1024;

pub fn developper(motif: &str) -> Vec<PathBuf> {
    let Some(i) = motif.find('*') else { return vec![PathBuf::from(motif)] };
    let dossier = &motif[..motif[..i].rfind('/').map(|j| j + 1).unwrap_or(0)];
    let reste = &motif[i + 1..];
    let (suffixe, suite) = match reste.find('/') {
        Some(j) => (&reste[..j], Some(&reste[j + 1..])),
        None => (reste, None),
    };
    let Ok(l) = std::fs::read_dir(dossier) else { return vec![] };
    let mut v = vec![];
    for f in l.flatten().take(500) {
        let nom = f.file_name();
        let nom = nom.to_string_lossy();
        // Copies laissées par les gestionnaires de paquets : personne ne les lit.
        const COPIES: [&str; 10] = ["~", ".dpkg-new", ".dpkg-tmp", ".dpkg-old", ".dpkg-dist", ".ucf-dist", ".ucf-old", ".rpmnew", ".rpmsave", ".pacnew"];
        if !nom.ends_with(suffixe) || nom.starts_with('.') || COPIES.iter().any(|c| nom.ends_with(c)) {
            continue;
        }
        match suite {
            Some(s) => v.push(f.path().join(s)),
            None if f.path().is_file() => v.push(f.path()),
            None => {}
        }
    }
    v.sort();
    v
}

/// « taille:modifié:inode:mode:propriétaire »
#[cfg(unix)]
fn signature(p: &Path) -> Option<(String, String)> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(p).ok()?;
    Some((format!("{}:{}.{}:{}", m.size(), m.mtime(), m.mtime_nsec(), m.ino()), format!("{:o}:{}:{}", m.mode() & 0o7777, m.uid(), m.gid())))
}
#[cfg(not(unix))]
fn signature(p: &Path) -> Option<(String, String)> {
    let m = std::fs::metadata(p).ok()?;
    let t = m.modified().ok()?.duration_since(std::time::UNIX_EPOCH).ok()?.as_millis();
    Some((format!("{}:{t}", m.len()), String::new()))
}

fn contenu(p: &Path) -> Option<Vec<u8>> {
    if std::fs::metadata(p).ok()?.len() > LU_MAX {
        return None;
    }
    std::fs::read(p).ok()
}

fn hache_court(o: &[u8]) -> String {
    hexa(&sha256(o)[..12])
}

#[cfg(unix)]
fn recent(p: impl AsRef<Path>) -> bool {
    std::fs::metadata(p).ok().and_then(|m| m.modified().ok()?.elapsed().ok()).is_some_and(|e| e < Duration::from_secs(600))
}

/// Ce changement vient-il d'une mise à jour de paquets ? Il ne suffit pas qu'une
/// installation ait eu lieu : un pirate en lancerait une pour passer inaperçu. Le
/// fichier doit appartenir à un paquet qui vient d'être posé.
#[cfg(unix)]
fn vient_d_un_paquet(fichier: &str) -> bool {
    const DPKG: &str = "/var/lib/dpkg/info";
    const PACMAN: &str = "/var/lib/pacman/local";
    // Écrits par les scripts des paquets, donc absents de leurs listes.
    const ENGENDRES: [&str; 5] = ["/etc/pam.d/common-", "/etc/ssh/sshd_config", "/etc/profile", "/etc/environment", "/etc/bash.bashrc"];
    if ["/var/lib/rpm/rpmdb.sqlite", "/var/lib/rpm/Packages", "/usr/lib/sysimage/rpm/rpmdb.sqlite"].iter().any(recent) {
        return true;
    }
    if !recent("/var/lib/dpkg/status") && !recent(DPKG) && !recent(PACMAN) {
        return false;
    }
    // « systemctl enable » d'un service livré par un paquet : un simple lien.
    let lien_systeme = std::fs::read_link(fichier).is_ok_and(|l| l.starts_with("/usr/lib/systemd") || l.starts_with("/lib/systemd"));
    if lien_systeme || ENGENDRES.iter().any(|e| if e.ends_with('-') { fichier.starts_with(e) } else { fichier == *e }) {
        return true;
    }
    let liste = |p: PathBuf| recent(&p) && std::fs::read_to_string(&p).is_ok_and(|t| t.lines().any(|l| l == fichier || l == &fichier[1..]));
    let dossier = |d: &str| std::fs::read_dir(d).into_iter().flatten().flatten().map(|f| f.path());
    dossier(DPKG).any(|p| p.extension().is_some_and(|e| e == "list") && liste(p)) || dossier(PACMAN).any(|p| liste(p.join("files")))
}
#[cfg(not(unix))]
fn vient_d_un_paquet(_: &str) -> bool {
    false
}

/// Clés d'accès d'un fichier authorized_keys : empreinte → commentaire.
fn cles(t: &[u8]) -> BTreeMap<String, String> {
    String::from_utf8_lossy(t)
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| {
            let mots: Vec<&str> = l.split_whitespace().collect();
            let k = mots.iter().position(|m| m.starts_with("ssh-") || m.starts_with("ecdsa-") || m.starts_with("sk-")).unwrap_or(0);
            let cle = mots.get(k + 1).copied().unwrap_or(l);
            (hache_court(cle.as_bytes()), mots.get(k + 2..).map(|c| c.join(" ")).unwrap_or_default())
        })
        .collect()
}

/// Comptes dotés des pleins pouvoirs (identifiant 0).
fn comptes_root(t: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(t).lines().filter_map(|l| { let c: Vec<&str> = l.split(':').collect(); (c.get(2) == Some(&"0")).then(|| c[0].to_string()) }).collect()
}

pub struct Integrite {
    references: BTreeMap<String, String>,
}

impl Integrite {
    pub fn nouveau(p: &Positions) -> Integrite {
        Integrite { references: p.references.clone() }
    }

    /// Compare l'état actuel aux références. Le premier passage sur un motif ne fait
    /// que les établir : ce qui existait avant Nexlog, ou avant qu'une nouvelle
    /// version s'y intéresse, n'est pas un changement.
    pub fn passage(&mut self, motifs: &[(&str, &str)]) -> Vec<Element> {
        let mut sortie = vec![];
        let mut presents = vec![];
        for (motif, categorie) in motifs {
            let repere = format!("~{motif}");
            let premier = !self.references.contains_key(&repere);
            for p in developper(motif) {
                let cle = p.to_string_lossy().to_string();
                let Some((sig, droits)) = signature(&p) else { continue };
                presents.push(cle.clone());
                let ancienne = self.references.get(&cle).cloned();
                // Référence : « signature|droits|empreinte|détail »
                let parts: Vec<&str> = ancienne.as_deref().map(|a| a.splitn(4, '|').collect()).unwrap_or_default();
                if parts.first() == Some(&sig.as_str()) && parts.get(1) == Some(&droits.as_str()) {
                    continue;
                }
                let Some(octets) = contenu(&p) else { continue };
                let h = hache_court(&octets);
                let detail = match *categorie {
                    "clés" => cles(&octets).into_keys().collect::<Vec<_>>().join(","),
                    "comptes" => comptes_root(&octets).join(","),
                    _ => String::new(),
                };
                let neuve = format!("{sig}|{droits}|{h}|{detail}");
                self.references.insert(cle.clone(), neuve.clone());
                let marque = Marque::Reference(cle.clone(), Some(neuve));
                if premier {
                    sortie.push(Element::Avance(marque));
                    continue;
                }
                let avant = parts.get(3).copied().unwrap_or("");
                let mut evts = vec![];
                match *categorie {
                    "clés" => {
                        let connues: Vec<&str> = avant.split(',').collect();
                        let compte = if cle.starts_with("/root/") { "root".to_string() } else { cle.split('/').nth(2).unwrap_or("").to_string() };
                        for (_, commentaire) in cles(&octets).into_iter().filter(|(k, _)| !connues.contains(&k.as_str())) {
                            evts.push(evenement("cle_ssh", &cle).champ("cible", compte.clone()).champ("commentaire", commentaire));
                        }
                    }
                    "comptes" => {
                        let connus: Vec<&str> = avant.split(',').collect();
                        for c in comptes_root(&octets).into_iter().filter(|c| c != "root" && !connus.contains(&c.as_str())) {
                            evts.push(evenement("compte_root", &cle).champ("cible", c));
                        }
                    }
                    _ => {
                        let changement = match (ancienne.is_some(), parts.get(2) == Some(&h.as_str()), parts.get(1) == Some(&droits.as_str())) {
                            (false, ..) => "cree",
                            (true, false, _) => "contenu",
                            (true, true, false) => "droits",
                            // Réécrit à l'identique : rien n'a changé.
                            (true, true, true) => "",
                        };
                        if !changement.is_empty() {
                            evts.push(evenement("fichier", &cle).champ("categorie", categorie.to_string()).champ("changement", changement));
                        }
                    }
                }
                deposer(&mut sortie, evts, marque);
            }
            if premier {
                self.references.insert(repere.clone(), "1".into());
                sortie.push(Element::Avance(Marque::Reference(repere, Some("1".into()))));
            }
        }
        // Fichiers disparus.
        let absents: Vec<String> = self.references.keys().filter(|k| k.starts_with('/') && !presents.contains(k)).cloned().collect();
        for cle in absents {
            self.references.remove(&cle);
            let categorie = motifs.iter().find(|(m, _)| developper_prefixe(m, &cle)).map(|(_, c)| *c).unwrap_or("");
            let evts = match categorie {
                "" | "clés" | "comptes" => vec![],
                c => vec![evenement("fichier", &cle).champ("categorie", c.to_string()).champ("changement", "supprime")],
            };
            deposer(&mut sortie, evts, Marque::Reference(cle, None));
        }
        sortie
    }

    /// Programmes lancés au démarrage de Windows. La référence est établie endroit
    /// par endroit : le profil d'une personne n'est visible que lorsqu'elle est
    /// connectée, et ce qu'il contient déjà n'est pas une nouveauté.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn demarrages(&mut self, lieux: Vec<Lieu>) -> Vec<Element> {
        let mut sortie = vec![];
        for l in lieux {
            let repere = format!("~lieu:{}", l.cle);
            let premier = !self.references.contains_key(&repere);
            for d in l.entrees {
                let cle = format!("run:{}:{}", d.emplacement, d.nom);
                let v = hache_court(d.commande.as_bytes());
                if self.references.get(&cle) == Some(&v) {
                    continue;
                }
                self.references.insert(cle.clone(), v.clone());
                let m = Marque::Reference(cle, Some(v));
                if premier {
                    sortie.push(Element::Avance(m));
                } else {
                    deposer(&mut sortie, vec![evenement("demarrage_auto", &d.emplacement).champ("nom", d.nom).champ("commande", d.commande)], m);
                }
            }
            if premier {
                self.references.insert(repere.clone(), "1".into());
                sortie.push(Element::Avance(Marque::Reference(repere, Some("1".into()))));
            }
        }
        sortie
    }
}

/// Un endroit où des programmes s'inscrivent pour démarrer avec Windows.
#[cfg_attr(not(windows), allow(dead_code))]
pub struct Lieu {
    pub cle: String,
    pub entrees: Vec<Demarrage>,
}
#[cfg_attr(not(windows), allow(dead_code))]
pub struct Demarrage {
    pub nom: String,
    pub commande: String,
    pub emplacement: String,
}

fn developper_prefixe(motif: &str, chemin: &str) -> bool {
    match motif.split_once('*') {
        None => motif == chemin,
        Some((a, b)) => chemin.starts_with(a) && chemin.ends_with(b),
    }
}

fn evenement(genre: &'static str, fichier: &str) -> EvenementBrut<'static> {
    let mut e = EvenementBrut::nouveau(Source::Integrite, maintenant_ms()).origine("integrite").champ("type", genre).champ("fichier", fichier.to_string());
    // Aucun paquet n'ajoute une clé d'accès ni un second compte root.
    if genre == "fichier" && vient_d_un_paquet(fichier) {
        e.donnees.mettre("maj", "oui");
    }
    e
}

/// La référence n'est mise à jour qu'avec le dernier événement qu'elle explique.
fn deposer(sortie: &mut Vec<Element>, mut evts: Vec<EvenementBrut<'static>>, marque: Marque) {
    match evts.pop() {
        None => sortie.push(Element::Avance(marque)),
        Some(dernier) => {
            sortie.extend(evts.into_iter().map(|e| Element::Evenement(e, Marque::Aucune)));
            sortie.push(Element::Evenement(dernier, marque));
        }
    }
}

/// Une ronde complète, événements numérotés. Le numéro est fondé sur l'heure et
/// croissant : pas de doublon après une coupure.
fn ronde(i: &mut Integrite, dernier: &mut u64) -> Vec<Element> {
    #[allow(unused_mut)]
    let mut l = i.passage(FICHIERS);
    #[cfg(windows)]
    l.extend(i.demarrages(crate::windows::demarrage::lister()));
    for e in &mut l {
        if let Element::Evenement(ev, _) = e {
            *dernier = (maintenant_ms() as u64 * 1000).max(*dernier + 1);
            ev.epoque = "integrite".into();
            ev.position = *dernier;
        }
    }
    l
}

/// Dernier coup d'œil quand on arrête l'agent : c'est souvent le geste qui suit
/// une porte dérobée. `positions` contient ce qui est déjà en route.
pub fn dernier_regard(positions: &Positions) -> Vec<Element> {
    ronde(&mut Integrite::nouveau(positions), &mut 0)
}

pub fn tourner(positions: &Positions, intervalle: Duration, tx: SyncSender<Element>) {
    let mut i = Integrite::nouveau(positions);
    let mut dernier = 0u64;
    #[cfg(target_os = "linux")]
    let guet = crate::linux::guet::Guet::nouveau();
    loop {
        // Se poster avant de regarder : rien ne passe entre les deux.
        #[cfg(target_os = "linux")]
        let poste = guet.as_ref().filter(|g| g.suivre(FICHIERS));
        for e in ronde(&mut i, &mut dernier) {
            if tx.send(e).is_err() {
                return;
            }
        }
        #[cfg(target_os = "linux")]
        if let Some(g) = poste {
            // Prévenu par le noyau : la ronde de contrôle peut être rare.
            g.attendre(intervalle * 4);
            continue;
        }
        std::thread::sleep(intervalle);
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn evts(l: &[Element]) -> Vec<(String, String)> {
        l.iter()
            .filter_map(|e| match e {
                Element::Evenement(e, _) => Some((
                    e.donnees.get("type").unwrap_or("").to_string(),
                    e.donnees.get("changement").or(e.donnees.get("cible")).unwrap_or("").to_string(),
                )),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn detection_des_changements() {
        let d = std::env::temp_dir().join(format!("nexlog-int-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("cron.d")).unwrap();
        std::fs::create_dir_all(d.join("home/lea/.ssh")).unwrap();
        let f = |n: &str| d.join(n);
        std::fs::write(f("cron.d/a"), "1").unwrap();
        std::fs::write(f("home/lea/.ssh/authorized_keys"), "ssh-ed25519 AAAA1 pc-lea\n").unwrap();
        std::fs::write(f("passwd"), "root:x:0:0::/root:/bin/bash\nlea:x:1000:1000::/home/lea:/bin/bash\n").unwrap();
        let (a, b, c) = (format!("{}/cron.d/*", d.display()), format!("{}/home/*/.ssh/authorized_keys", d.display()), format!("{}/passwd", d.display()));
        let motifs = [(a.as_str(), "tâches automatiques"), (b.as_str(), "clés"), (c.as_str(), "comptes")];
        let mut i = Integrite::nouveau(&Positions::default());
        assert!(evts(&i.passage(&motifs)).is_empty(), "le premier passage établit la référence");
        assert!(i.passage(&motifs).is_empty(), "rien n'a changé");

        std::fs::write(f("cron.d/b"), "2").unwrap();
        std::fs::write(f("cron.d/a"), "11").unwrap();
        std::fs::write(f("home/lea/.ssh/authorized_keys"), "ssh-ed25519 AAAA1 pc-lea\nssh-ed25519 AAAA2 pirate\n").unwrap();
        std::fs::write(f("passwd"), "root:x:0:0::/root:/bin/bash\ntoor:x:0:0::/root:/bin/bash\n").unwrap();
        let l = i.passage(&motifs);
        let v = evts(&l);
        assert_eq!(v.len(), 4, "{v:?}");
        assert!(v.contains(&("fichier".into(), "cree".into())) && v.contains(&("fichier".into(), "contenu".into())));
        assert!(v.iter().any(|x| x.0 == "cle_ssh") && v.contains(&("compte_root".into(), "toor".into())));
        let cle = l.iter().find_map(|e| match e { Element::Evenement(e, _) if e.donnees.get("type") == Some("cle_ssh") => e.donnees.get("commentaire").map(String::from), _ => None });
        assert_eq!(cle.as_deref(), Some("pirate"));

        // Retirer une clé n'est pas un danger ; supprimer une tâche est signalé.
        std::fs::write(f("home/lea/.ssh/authorized_keys"), "ssh-ed25519 AAAA2 pirate\n").unwrap();
        std::fs::remove_file(f("cron.d/b")).unwrap();
        assert_eq!(evts(&i.passage(&motifs)), vec![("fichier".to_string(), "supprime".to_string())]);

        // Droits seuls.
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(f("cron.d/a"), std::fs::Permissions::from_mode(0o777)).unwrap();
        assert_eq!(evts(&i.passage(&motifs)), vec![("fichier".to_string(), "droits".to_string())]);

        // Une version suivante surveille un endroit de plus : pas de fausse nouveauté.
        std::fs::write(f("profile"), "PATH=/bin").unwrap();
        let prof = format!("{}/profile", d.display());
        let plus = [motifs[0], motifs[1], motifs[2], (prof.as_str(), "ouverture de session")];
        assert!(evts(&i.passage(&plus)).is_empty());
        std::fs::write(f("profile"), "PATH=/tmp:/bin").unwrap();
        assert_eq!(evts(&i.passage(&plus)), vec![("fichier".to_string(), "contenu".to_string())]);
        std::fs::remove_file(f("profile")).unwrap();
        assert_eq!(i.passage(&plus).len(), 1);

        // Redémarrage : les références enregistrées évitent toute répétition.
        let mut p = Positions::default();
        p.references = i.references.clone();
        assert!(Integrite::nouveau(&p).passage(&motifs).is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn programmes_au_demarrage() {
        let mut i = Integrite::nouveau(&Positions::default());
        let l = |cle: &str, v: &[(&str, &str)]| Lieu { cle: cle.into(), entrees: v.iter().map(|(a, b)| Demarrage { nom: a.to_string(), commande: b.to_string(), emplacement: cle.into() }).collect() };
        assert!(evts(&i.demarrages(vec![l("HKLM", &[("OneDrive", "a.exe")])])).is_empty());
        assert_eq!(evts(&i.demarrages(vec![l("HKLM", &[("OneDrive", "a.exe"), ("xx", "powershell -w hidden")])])).len(), 1);
        assert!(i.demarrages(vec![l("HKLM", &[("OneDrive", "a.exe"), ("xx", "powershell -w hidden")])]).is_empty());
        // Une personne se connecte pour la première fois : son profil sert de référence.
        assert!(evts(&i.demarrages(vec![l("lea", &[("Teams", "t.exe")]), l("vide", &[])])).is_empty());
        assert_eq!(evts(&i.demarrages(vec![l("lea", &[("Teams", "t.exe")]), l("vide", &[("yy", "wscript x.js")])])).len(), 1);
    }
}
