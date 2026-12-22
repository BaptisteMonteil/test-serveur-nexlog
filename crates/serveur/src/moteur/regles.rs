//! Lecture et application des règles de détection.
//!
//! Une règle est un fichier YAML au format Sigma (`detection`, `condition`,
//! modificateurs `|contains`…) complété par un bloc `nexlog` : gravité de base,
//! facteurs de contexte et fiche en français. Une règle Sigma publique sans bloc
//! `nexlog` fonctionne aussi, avec une fiche générique.

use super::evenement::{est_compte_systeme, Action, Evenement};
use super::facteurs::{Facteur, Tactique};
use super::normaliser::groupe_sensible_sid;
use nexlog_commun::Hache;
use serde_json::{Map, Value};
use std::borrow::Cow;
use std::collections::{HashMap, VecDeque};

// ───────────────────────────── Modèle ─────────────────────────────

#[derive(Clone, Debug, PartialEq)]
pub enum Champ {
    Action,
    Machine,
    Compte,
    Cible,
    Ip,
    Reseau,
    Mode,
    Processus,
    Commande,
    Parent,
    Fichier,
    Service,
    Groupe,
    GroupeSensible,
    CompteSysteme,
    Horaire,
    Role,
    Motif,
    Appareil,
    Menace,
    Code,
    Origine,
    Message,
    /// Champ d'origine, par son nom (« TargetUserName », « ServiceName »…).
    Brut(String),
}

impl Champ {
    fn depuis(nom: &str) -> Champ {
        match nom {
            "action" => Champ::Action,
            "machine" | "Computer" | "ComputerName" => Champ::Machine,
            "compte" | "User" => Champ::Compte,
            "cible" => Champ::Cible,
            "ip" => Champ::Ip,
            "reseau" => Champ::Reseau,
            "mode" => Champ::Mode,
            "processus" => Champ::Processus,
            "commande" | "CommandLine" | "ProcessCommandLine" => Champ::Commande,
            "parent" => Champ::Parent,
            "fichier" | "Image" | "NewProcessName" => Champ::Fichier,
            "service" => Champ::Service,
            "groupe" => Champ::Groupe,
            "groupe_sensible" => Champ::GroupeSensible,
            "compte_systeme" => Champ::CompteSysteme,
            "horaire" => Champ::Horaire,
            "role" => Champ::Role,
            "motif" => Champ::Motif,
            "appareil" => Champ::Appareil,
            "menace" => Champ::Menace,
            "code" | "EventID" => Champ::Code,
            "origine" | "Channel" => Champ::Origine,
            "message" => Champ::Message,
            autre => Champ::Brut(autre.to_string()),
        }
    }

    pub fn valeur<'e>(&self, e: &'e Evenement) -> Cow<'e, str> {
        let b = |s: &'e str| Cow::Borrowed(s);
        let oui = |v: bool| Cow::Borrowed(if v { "oui" } else { "non" });
        match self {
            Champ::Action => b(e.action.nom()),
            Champ::Machine => b(&e.machine),
            Champ::Compte => b(&e.compte),
            Champ::Cible => b(&e.cible),
            Champ::Ip => b(&e.ip),
            Champ::Reseau => b(if e.ip.is_empty() {
                "aucun"
            } else if e.ip_publique() {
                "internet"
            } else {
                "local"
            }),
            Champ::Mode => b(e.mode.nom()),
            Champ::Processus => b(&e.processus),
            Champ::Commande => b(&e.commande),
            Champ::Parent => b(&e.parent),
            Champ::Fichier => b(&e.fichier),
            Champ::Service => b(&e.service),
            Champ::Groupe => b(&e.groupe),
            Champ::GroupeSensible => oui(groupe_sensible(e)),
            Champ::CompteSysteme => oui(est_compte_systeme(&e.compte)),
            Champ::Horaire => b(if e.hors_horaires { "ferme" } else { "ouvert" }),
            Champ::Role => b(if e.serveur { "serveur" } else { "poste" }),
            Champ::Motif => b(&e.motif),
            Champ::Appareil => b(&e.appareil),
            Champ::Menace => b(&e.menace),
            Champ::Code => Cow::Owned(e.code.to_string()),
            Champ::Origine => b(&e.origine),
            Champ::Message => b(&e.message),
            // Sysmon et le journal Sécurité nomment différemment les mêmes choses.
            Champ::Brut(n) if n == "ParentImage" => {
                b(e.donnees.get("ParentImage").or_else(|| e.donnees.get("ParentProcessName")).unwrap_or(""))
            }
            Champ::Brut(n) => b(e.donnees.get(n).unwrap_or("")),
        }
    }
}

/// Le groupe donne-t-il la maîtrise de la machine ou du domaine ?
pub fn groupe_sensible(e: &Evenement) -> bool {
    if let Some(sid) = e.donnees.get("TargetSid") {
        return groupe_sensible_sid(sid);
    }
    matches!(e.groupe.as_ref(), "sudo" | "wheel" | "admin" | "root" | "docker" | "lxd" | "shadow" | "disk")
}

#[derive(Clone, Debug)]
enum Motif {
    Egal(String),
    Debut(String),
    Fin(String),
    Contient(String),
    /// Texte avec `*` et `?`.
    Joker(Vec<char>),
    Regex(regex_lite::Regex),
    Cidr(std::net::IpAddr, u8),
    Compare(std::cmp::Ordering, bool, f64),
    Existe(bool),
}

fn contient(h: &[u8], n: &[u8]) -> bool {
    if n.is_empty() {
        return true;
    }
    if h.len() < n.len() {
        return false;
    }
    let (bas, haut) = (n[0].to_ascii_lowercase(), n[0].to_ascii_uppercase());
    h.windows(n.len()).any(|f| (f[0] == bas || f[0] == haut) && f.eq_ignore_ascii_case(n))
}

fn joker(motif: &[char], texte: &str) -> bool {
    // Correspondance « * » et « ? » sans récursion.
    let t: Vec<char> = texte.chars().flat_map(|c| c.to_lowercase()).collect();
    let (mut i, mut j, mut etoile, mut reprise) = (0, 0, None, 0);
    while i < t.len() {
        if j < motif.len() && motif[j] == '\u{1}' {
            etoile = Some(j);
            reprise = i;
            j += 1;
        } else if j < motif.len() && (motif[j] == '\u{2}' || motif[j] == t[i]) {
            i += 1;
            j += 1;
        } else if let Some(k) = etoile {
            j = k + 1;
            reprise += 1;
            i = reprise;
        } else {
            return false;
        }
    }
    motif[j..].iter().all(|c| *c == '\u{1}')
}

fn dans_reseau(ip: &str, base: &std::net::IpAddr, bits: u8) -> bool {
    use std::net::IpAddr::*;
    match (ip.parse::<std::net::IpAddr>(), base) {
        (Ok(V4(a)), V4(b)) => {
            let m = if bits == 0 { 0 } else { u32::MAX << (32 - bits.min(32)) };
            (u32::from(a) & m) == (u32::from(*b) & m)
        }
        (Ok(V6(a)), V6(b)) => {
            let m = if bits == 0 { 0 } else { u128::MAX << (128 - bits.min(128)) };
            (u128::from(a) & m) == (u128::from(*b) & m)
        }
        _ => false,
    }
}

/// Une adresse seule (« 10.0.0.4 ») ou une plage (« 10.0.0.0/24 »).
pub fn lire_cidr(s: &str) -> Option<(std::net::IpAddr, u8)> {
    let (a, b) = match s.split_once('/') {
        Some((a, b)) => (a, Some(b)),
        None => (s, None),
    };
    let ip: std::net::IpAddr = a.trim().parse().ok()?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let bits = match b {
        Some(b) => b.trim().parse::<u8>().ok().filter(|b| *b <= max)?,
        None => max,
    };
    Some((ip, bits))
}

pub fn ip_correspond(ip: &str, plage: &str) -> bool {
    match lire_cidr(plage) {
        Some((a, b)) => dans_reseau(ip, &a, b),
        None => ip.eq_ignore_ascii_case(plage),
    }
}

impl Motif {
    fn accepte(&self, v: &str) -> bool {
        match self {
            Motif::Egal(m) => v.eq_ignore_ascii_case(m),
            Motif::Debut(m) => v.len() >= m.len() && v.as_bytes()[..m.len()].eq_ignore_ascii_case(m.as_bytes()),
            Motif::Fin(m) => v.len() >= m.len() && v.as_bytes()[v.len() - m.len()..].eq_ignore_ascii_case(m.as_bytes()),
            Motif::Contient(m) => contient(v.as_bytes(), m.as_bytes()),
            Motif::Joker(m) => joker(m, v),
            Motif::Regex(r) => r.is_match(v),
            Motif::Cidr(a, b) => dans_reseau(v, a, *b),
            Motif::Compare(o, egal, n) => match v.trim().parse::<f64>() {
                Ok(x) => x.partial_cmp(n).map(|c| c == *o || (*egal && c.is_eq())).unwrap_or(false),
                Err(_) => false,
            },
            Motif::Existe(b) => v.is_empty() != *b,
        }
    }

    fn compiler(texte: &str, op: &str) -> Result<Motif, String> {
        use std::cmp::Ordering::*;
        let nombre = |t: &str| t.parse::<f64>().map_err(|_| format!("nombre attendu : « {t} »"));
        Ok(match op {
            "re" => Motif::Regex(regex_lite::Regex::new(texte).map_err(|e| format!("expression régulière invalide : {e}"))?),
            "cidr" => {
                let (a, b) = lire_cidr(texte).ok_or_else(|| format!("plage d'adresses invalide : « {texte} »"))?;
                Motif::Cidr(a, b)
            }
            "gt" => Motif::Compare(Greater, false, nombre(texte)?),
            "gte" => Motif::Compare(Greater, true, nombre(texte)?),
            "lt" => Motif::Compare(Less, false, nombre(texte)?),
            "lte" => Motif::Compare(Less, true, nombre(texte)?),
            _ => {
                // Jokers Sigma : `*` et `?`, sauf précédés d'une barre inverse.
                let mut c: Vec<char> = Vec::with_capacity(texte.len());
                let mut a_joker = false;
                let mut it = texte.chars().peekable();
                while let Some(x) = it.next() {
                    match x {
                        '\\' if matches!(it.peek(), Some('*') | Some('?')) => c.push(it.next().unwrap()),
                        '*' => {
                            a_joker = true;
                            c.push('\u{1}')
                        }
                        '?' => {
                            a_joker = true;
                            c.push('\u{2}')
                        }
                        _ => c.push(x),
                    }
                }
                if a_joker {
                    let mut m: Vec<char> = c.into_iter().flat_map(|x| x.to_lowercase()).collect();
                    if matches!(op, "contains" | "endswith") {
                        m.insert(0, '\u{1}');
                    }
                    if matches!(op, "contains" | "startswith") {
                        m.push('\u{1}');
                    }
                    Motif::Joker(m)
                } else {
                    let s: String = c.into_iter().collect();
                    match op {
                        "contains" => Motif::Contient(s),
                        "startswith" => Motif::Debut(s),
                        "endswith" => Motif::Fin(s),
                        _ => Motif::Egal(s),
                    }
                }
            }
        })
    }
}

#[derive(Clone, Debug)]
struct Test {
    champ: Champ,
    motifs: Vec<Motif>,
    /// `|all` : toutes les valeurs doivent correspondre, au lieu d'une seule.
    tous: bool,
}

impl Test {
    fn accepte(&self, e: &Evenement) -> bool {
        let v = self.champ.valeur(e);
        if self.tous {
            self.motifs.iter().all(|m| m.accepte(&v))
        } else {
            self.motifs.iter().any(|m| m.accepte(&v))
        }
    }
}

/// Liste de possibilités (OU), chacune étant une liste de tests (ET).
#[derive(Clone, Debug)]
struct Selection {
    nom: String,
    choix: Vec<Vec<Test>>,
}

impl Selection {
    fn accepte(&self, e: &Evenement) -> bool {
        self.choix.iter().any(|t| t.iter().all(|t| t.accepte(e)))
    }
}

#[derive(Clone, Debug)]
enum Expr {
    Et(Vec<Expr>),
    Ou(Vec<Expr>),
    Non(Box<Expr>),
    Sel(usize),
}

impl Expr {
    fn vrai(&self, s: &[Selection], e: &Evenement) -> bool {
        match self {
            Expr::Et(v) => v.iter().all(|x| x.vrai(s, e)),
            Expr::Ou(v) => v.iter().any(|x| x.vrai(s, e)),
            Expr::Non(x) => !x.vrai(s, e),
            Expr::Sel(i) => s[*i].accepte(e),
        }
    }
}

#[derive(Clone, Debug)]
pub enum Comptage {
    /// Un seul événement suffit.
    Unique,
    /// Au moins `min` événements dans la fenêtre.
    Seuil { min: u32 },
    /// Au moins `min` valeurs différentes d'un champ dans la fenêtre.
    Distincts { champ: Champ, min: u32 },
    /// Étapes dans l'ordre : (sélection, nombre d'événements requis).
    Sequence { etapes: Vec<(usize, u32)> },
}

/// Ce que Nexlog retient comme « habituel ». Voir `habitudes.rs`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Habitude {
    Connexion,
    Horaire,
    Elevation,
    Service,
    Tache,
    Appareil,
    Demarrage,
    Administration,
}

impl Habitude {
    pub fn cle(self) -> &'static str {
        match self {
            Habitude::Connexion => "connexion",
            Habitude::Horaire => "horaire",
            Habitude::Elevation => "elevation",
            Habitude::Service => "service",
            Habitude::Tache => "tache",
            Habitude::Appareil => "appareil",
            Habitude::Demarrage => "demarrage",
            Habitude::Administration => "administration",
        }
    }
    pub fn depuis_cle(s: &str) -> Option<Habitude> {
        use Habitude::*;
        [Connexion, Horaire, Elevation, Service, Tache, Appareil, Demarrage, Administration]
            .into_iter()
            .find(|h| h.cle() == s)
    }
}

/// Un signal est abandonné si l'action inverse arrive vite : antivirus relancé,
/// service redémarré après une mise à jour, bon mot de passe après une faute.
#[derive(Clone, Debug)]
pub struct Annulation {
    pub actions: Vec<Action>,
    pub delai: i64,
    pub meme: Vec<Champ>,
    pub texte: String,
}

#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct Fiche {
    pub titre: String,
    /// Question posée à l'entreprise pour une alerte orange.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub question: String,
    pub passe: String,
    pub pourquoi: String,
    pub gestes: Vec<String>,
    pub expert: String,
}

#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct Technique {
    pub resume: String,
    pub verifications: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct Regle {
    pub id: String,
    pub titre: String,
    pub description: String,
    pub mitre: Vec<String>,
    pub iso: Vec<String>,
    pub faux_positifs: Vec<String>,
    pub score: i32,
    pub tactique: Tactique,
    pub facteurs: Vec<(Facteur, i32)>,
    pub habitude: Option<Habitude>,
    /// Ne rien signaler si le comportement est déjà connu.
    pub nouveau_seulement: bool,
    pub annulation: Option<Annulation>,
    pub regrouper: Vec<Champ>,
    pub silence: i64,
    /// Portée et durée d'un « Oui, c'est nous ». Sans précision : même machine, même
    /// compte, même adresse, 30 jours.
    pub oui: Option<(Vec<Champ>, i64)>,
    /// Trop grave pour être masquée par une intervention ou une exception large.
    pub toujours: bool,
    pub fiche: Fiche,
    pub technique: Technique,
    pub comptage: Comptage,
    pub fenetre: i64,
    grouper: Vec<Champ>,
    /// Actions concernées ; vide = toutes (règle Sigma générique).
    pub actions: Vec<Action>,
    selections: Vec<Selection>,
    condition: Expr,
    /// Livrée avec Nexlog, ou ajoutée par l'équipe.
    pub livree: bool,
}

// ───────────────────────────── Lecture ─────────────────────────────

/// « 90s », « 10m », « 2h », « 7d » (ou « 7j ») en millisecondes.
pub fn lire_duree(s: &str) -> Option<i64> {
    let s = s.trim();
    let i = s.find(|c: char| !c.is_ascii_digit())?;
    let n: i64 = s[..i].parse().ok()?;
    Some(
        n * match s[i..].trim() {
            "s" => 1_000,
            "m" | "min" => 60_000,
            "h" => 3_600_000,
            "d" | "j" => 86_400_000,
            _ => return None,
        },
    )
}

fn texte(v: &Value) -> String {
    match v {
        Value::String(s) => s.trim().to_string(),
        Value::Null => String::new(),
        autre => autre.to_string(),
    }
}
fn liste(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::Array(a)) => a.iter().map(texte).collect(),
        Some(Value::Null) | None => vec![],
        Some(x) => vec![texte(x)],
    }
}

fn lire_test(cle: &str, v: &Value) -> Result<Test, String> {
    let mut parts = cle.split('|');
    let champ = Champ::depuis(parts.next().unwrap_or(""));
    let mods: Vec<&str> = parts.collect();
    let tous = mods.contains(&"all");
    if mods.contains(&"exists") {
        return Ok(Test { champ, motifs: vec![Motif::Existe(v.as_bool().unwrap_or(true))], tous: false });
    }
    let op = mods.iter().find(|m| !matches!(**m, "all" | "windash" | "cased")).copied().unwrap_or("");
    if !matches!(op, "" | "contains" | "startswith" | "endswith" | "re" | "cidr" | "gt" | "gte" | "lt" | "lte") {
        return Err(format!("modificateur « |{op} » non pris en charge"));
    }
    let valeurs: Vec<&Value> = match v {
        Value::Array(a) => a.iter().collect(),
        x => vec![x],
    };
    let mut motifs = Vec::with_capacity(valeurs.len());
    for v in valeurs {
        if v.is_null() {
            motifs.push(Motif::Existe(false));
            continue;
        }
        let t = match v {
            Value::String(s) => s.clone(), // ne pas rogner : une espace peut compter
            Value::Bool(b) => (if *b { "oui" } else { "non" }).to_string(),
            x => x.to_string(),
        };
        if champ == Champ::Action && op.is_empty() && Action::depuis_nom(&t).is_none() {
            return Err(format!("action inconnue : « {t} »"));
        }
        if mods.contains(&"windash") {
            motifs.push(Motif::compiler(&t.replace(" -", " /"), op)?);
        }
        motifs.push(Motif::compiler(&t, op)?);
    }
    if motifs.is_empty() {
        return Err(format!("« {cle} » n'a aucune valeur"));
    }
    Ok(Test { champ, motifs, tous })
}

fn lire_tests(m: &Map<String, Value>) -> Result<Vec<Test>, String> {
    m.iter().map(|(c, v)| lire_test(c, v)).collect()
}

fn lire_selection(nom: &str, v: &Value) -> Result<Selection, String> {
    let choix = match v {
        Value::Object(m) => vec![lire_tests(m)?],
        Value::Array(a) => {
            let mut choix = vec![];
            for x in a {
                match x {
                    Value::Object(m) => choix.push(lire_tests(m)?),
                    // Liste de mots-clés : cherchés dans le message.
                    autre => choix.push(vec![Test {
                        champ: Champ::Message,
                        motifs: vec![Motif::compiler(&texte(autre), "contains")?],
                        tous: false,
                    }]),
                }
            }
            choix
        }
        _ => return Err(format!("la sélection « {nom} » doit être un ensemble de champs")),
    };
    Ok(Selection { nom: nom.to_string(), choix })
}

/// Analyse « sel1 and not (filtre or 1 of autres*) ».
struct Analyseur<'s> {
    mots: Vec<String>,
    i: usize,
    sel: &'s [Selection],
}

impl<'s> Analyseur<'s> {
    fn lire(texte: &str, sel: &'s [Selection]) -> Result<Expr, String> {
        let espace = texte.replace('(', " ( ").replace(')', " ) ");
        let mut a = Analyseur { mots: espace.split_whitespace().map(String::from).collect(), i: 0, sel };
        let e = a.ou()?;
        if a.i < a.mots.len() {
            return Err(format!("condition mal formée près de « {} »", a.mots[a.i]));
        }
        Ok(e)
    }
    fn mot(&self) -> Option<String> {
        self.mots.get(self.i).map(|m| m.to_lowercase())
    }
    fn ou(&mut self) -> Result<Expr, String> {
        let mut v = vec![self.et()?];
        while self.mot().as_deref() == Some("or") {
            self.i += 1;
            v.push(self.et()?);
        }
        Ok(if v.len() == 1 { v.remove(0) } else { Expr::Ou(v) })
    }
    fn et(&mut self) -> Result<Expr, String> {
        let mut v = vec![self.unaire()?];
        while self.mot().as_deref() == Some("and") {
            self.i += 1;
            v.push(self.unaire()?);
        }
        Ok(if v.len() == 1 { v.remove(0) } else { Expr::Et(v) })
    }
    fn unaire(&mut self) -> Result<Expr, String> {
        let brut = self.mots.get(self.i).cloned().ok_or("condition incomplète")?;
        let bas = brut.to_lowercase();
        self.i += 1;
        match bas.as_str() {
            "not" => Ok(Expr::Non(Box::new(self.unaire()?))),
            "(" => {
                let e = self.ou()?;
                if self.mot().as_deref() != Some(")") {
                    return Err("parenthèse non fermée".into());
                }
                self.i += 1;
                Ok(e)
            }
            "1" | "any" | "all" if self.mot().as_deref() == Some("of") => {
                self.i += 1;
                let m = self.mots.get(self.i).cloned().ok_or("condition incomplète")?;
                self.i += 1;
                let prefixe = if m == "them" { "" } else { m.trim_end_matches('*') };
                let v: Vec<Expr> = self
                    .sel
                    .iter()
                    .enumerate()
                    .filter(|(_, s)| if m.ends_with('*') || m == "them" { s.nom.starts_with(prefixe) } else { s.nom == m })
                    .map(|(i, _)| Expr::Sel(i))
                    .collect();
                if v.is_empty() {
                    return Err(format!("aucune sélection ne correspond à « {m} »"));
                }
                Ok(if bas == "all" { Expr::Et(v) } else { Expr::Ou(v) })
            }
            _ => self
                .sel
                .iter()
                .position(|s| s.nom == brut)
                .map(Expr::Sel)
                .ok_or(format!("sélection inconnue : « {brut} »")),
        }
    }
}

/// Restreint une règle Sigma publique à la bonne source.
fn source_sigma(l: &Map<String, Value>) -> Result<(Vec<Test>, Vec<Action>), String> {
    let v = |c: &str| l.get(c).map(texte).unwrap_or_default();
    let (produit, service, categorie) = (v("product"), v("service"), v("category"));
    let origine = |noms: &[&str]| -> Result<Vec<Test>, String> {
        Ok(vec![Test {
            champ: Champ::Origine,
            motifs: noms.iter().map(|n| Motif::compiler(n, "")).collect::<Result<_, _>>()?,
            tous: false,
        }])
    };
    if produit == "nexlog" || (produit.is_empty() && service.is_empty() && categorie.is_empty()) {
        return Ok((vec![], vec![]));
    }
    match categorie.as_str() {
        "process_creation" => return Ok((vec![], vec![Action::ProgrammeLance])),
        "ps_script" => return Ok((vec![], vec![Action::ScriptSuspect])),
        "" => {}
        autre => return Err(format!("catégorie Sigma « {autre} » non collectée par l'agent")),
    }
    let canal: &[&str] = match (produit.as_str(), service.as_str()) {
        ("windows", "security") => &["Security"],
        ("windows", "system") => &["System"],
        ("windows", "application") => &["Application"],
        ("windows", "windefend") => &["Defender"],
        ("windows", "powershell") => &["PowerShell"],
        ("windows", "firewall-as") => &["Firewall"],
        ("windows", "taskscheduler") => &["TaskScheduler"],
        ("windows", "sysmon") => &["Sysmon"],
        ("linux", "sshd") => &["sshd", "sshd-session", "sshd-auth"],
        ("linux", "sudo") => &["sudo", "sudo-rs"],
        ("linux", "auth") => &["sshd", "sshd-session", "sudo", "su", "login", "useradd", "usermod", "passwd"],
        ("windows", "") | ("linux", "") => return Ok((vec![], vec![])),
        (p, s) => return Err(format!("source Sigma « {p}/{s} » non collectée par l'agent")),
    };
    Ok((origine(canal)?, vec![]))
}

pub fn lire_regle(yaml: &str, livree: bool) -> Result<Regle, String> {
    let r: Value = serde_saphyr::from_str(yaml).map_err(|e| format!("YAML invalide : {}", e.to_string().lines().next().unwrap_or("")))?;
    let r = r.as_object().ok_or("le fichier doit contenir une règle")?;
    let t = |c: &str| r.get(c).map(texte).unwrap_or_default();
    let id = t("id");
    if id.is_empty() {
        return Err("champ « id » manquant".into());
    }
    let titre = t("title");
    if titre.is_empty() {
        return Err("champ « title » manquant".into());
    }

    // detection
    let det = r.get("detection").and_then(|d| d.as_object()).ok_or("bloc « detection » manquant")?;
    let mut selections = vec![];
    for (nom, v) in det.iter().filter(|(n, _)| *n != "condition" && *n != "timeframe") {
        selections.push(lire_selection(nom, v)?);
    }
    let cond = match det.get("condition") {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Array(a)) => a.iter().map(|x| format!("({})", texte(x))).collect::<Vec<_>>().join(" or "),
        _ => return Err("« condition » manquante".into()),
    };
    if cond.contains('|') {
        return Err("agrégation dans « condition » (ancienne syntaxe Sigma) non prise en charge, utilisez « correlation »".into());
    }
    let mut condition = Analyseur::lire(&cond, &selections)?;
    let (tests_source, mut actions) = match r.get("logsource").and_then(|l| l.as_object()) {
        Some(l) => source_sigma(l)?,
        None => (vec![], vec![]),
    };
    if !tests_source.is_empty() {
        selections.push(Selection { nom: "~source".into(), choix: vec![tests_source] });
        condition = Expr::Et(vec![Expr::Sel(selections.len() - 1), condition]);
    }

    // correlation
    let mut comptage = Comptage::Unique;
    let mut fenetre = 0;
    let mut grouper: Vec<Champ> = vec![];
    if let Some(c) = r.get("correlation").and_then(|c| c.as_object()) {
        fenetre = lire_duree(&c.get("timespan").map(texte).unwrap_or_default()).ok_or("« correlation.timespan » invalide (ex. 10m)")?;
        grouper = liste(c.get("group-by")).iter().map(|s| Champ::depuis(s)).collect();
        let min = |v: Option<&Value>| -> Option<u32> {
            let m = v?.as_object()?;
            m.get("gte").and_then(|n| n.as_u64()).or(m.get("gt").and_then(|n| n.as_u64()).map(|n| n + 1)).map(|n| n as u32)
        };
        comptage = match c.get("type").map(texte).unwrap_or_default().as_str() {
            "event_count" => Comptage::Seuil { min: min(c.get("condition")).ok_or("« correlation.condition » doit indiquer gte")? },
            "value_count" => {
                let m = c.get("condition").and_then(|v| v.as_object());
                let champ = m.and_then(|m| m.get("field")).map(texte).ok_or("« correlation.condition.field » manquant")?;
                Comptage::Distincts { champ: Champ::depuis(&champ), min: min(c.get("condition")).ok_or("« correlation.condition » doit indiquer gte")? }
            }
            "temporal_ordered" => {
                let mut etapes = vec![];
                for e in c.get("steps").and_then(|e| e.as_array()).ok_or("« correlation.steps » manquant")? {
                    let nom = e.get("selection").map(texte).unwrap_or_default();
                    let i = selections.iter().position(|s| s.nom == nom).ok_or(format!("étape inconnue : « {nom} »"))?;
                    etapes.push((i, e.get("gte").and_then(|n| n.as_u64()).unwrap_or(1) as u32));
                }
                if etapes.len() < 2 {
                    return Err("une séquence demande au moins deux étapes".into());
                }
                Comptage::Sequence { etapes }
            }
            autre => return Err(format!("type de corrélation inconnu : « {autre} »")),
        };
    }

    // Quelles actions peuvent déclencher cette règle ? Évite d'évaluer chaque
    // règle sur chaque événement.
    if actions.is_empty() {
        let mut v = vec![];
        let mut toutes = false;
        for s in selections.iter().filter(|s| s.nom != "~source" && !est_filtre(&cond, &s.nom)) {
            for tests in &s.choix {
                match tests.iter().find(|t| t.champ == Champ::Action && t.motifs.iter().all(|m| matches!(m, Motif::Egal(_)))) {
                    Some(t) => v.extend(t.motifs.iter().filter_map(|m| match m {
                        Motif::Egal(s) => Action::depuis_nom(s),
                        _ => None,
                    })),
                    None => toutes = true,
                }
            }
        }
        // « a and b » où seul « a » nomme l'action : « a » suffit à restreindre.
        if toutes && !v.is_empty() && !cond.to_lowercase().contains(" or ") && !cond.contains(" of ") {
            toutes = false;
        }
        if !toutes {
            v.sort_by_key(|a| *a as u8);
            v.dedup();
            actions = v;
        }
    }

    let niveau = t("level");
    let score_sigma = match niveau.as_str() {
        "informational" => 10,
        "low" => 30,
        "medium" => 50,
        "high" => 75,
        "critical" => 90,
        _ => 50,
    };
    let tags = liste(r.get("tags"));
    let mitre: Vec<String> = tags
        .iter()
        .filter_map(|t| t.strip_prefix("attack.t"))
        .map(|t| format!("T{}", t.to_uppercase()))
        .collect();
    let mut regle = Regle {
        tactique: tags
            .iter()
            .filter_map(|t| t.strip_prefix("attack."))
            .find_map(|t| Tactique::depuis_sigma(&t.replace('-', "_")))
            .unwrap_or(Tactique::Execution),
        description: t("description"),
        mitre,
        iso: vec![],
        faux_positifs: liste(r.get("falsepositives")),
        score: score_sigma,
        facteurs: vec![],
        habitude: None,
        nouveau_seulement: false,
        annulation: None,
        regrouper: if grouper.is_empty() { vec![Champ::Machine, Champ::Compte] } else { grouper.clone() },
        silence: 3_600_000,
        oui: None,
        toujours: false,
        fiche: Fiche {
            titre: format!("Activité à vérifier sur {{machine}} : {titre}"),
            question: String::new(),
            passe: format!("Nexlog a repéré sur {{machine}} une activité qui correspond à la règle « {titre} »."),
            pourquoi: "Cette règle a été ajoutée par votre prestataire. Elle signale un comportement que l'on retrouve dans des attaques connues.".into(),
            gestes: vec![
                "Ne modifiez rien sur la machine.".into(),
                "Demandez à la personne qui l'utilise ce qu'elle faisait à ce moment-là.".into(),
                "Transmettez cette alerte à votre prestataire informatique.".into(),
            ],
            expert: "Dès maintenant si personne ne peut expliquer cette activité.".into(),
        },
        technique: Technique { resume: t("description"), verifications: liste(r.get("references")) },
        comptage,
        fenetre,
        grouper,
        actions,
        selections,
        condition,
        livree,
        id,
        titre,
    };
    if let Some(n) = r.get("nexlog") {
        lire_bloc_nexlog(&mut regle, n.as_object().ok_or("bloc « nexlog » mal formé")?)?;
    }
    Ok(regle)
}

/// Une sélection citée uniquement après « not » est un filtre, pas un déclencheur.
fn est_filtre(cond: &str, nom: &str) -> bool {
    let mots: Vec<String> = cond.replace(['(', ')'], " ").split_whitespace().map(|m| m.to_string()).collect();
    let pos: Vec<usize> = mots.iter().enumerate().filter(|(_, m)| *m == nom).map(|(i, _)| i).collect();
    !pos.is_empty() && pos.iter().all(|i| *i > 0 && mots[*i - 1].eq_ignore_ascii_case("not"))
}

fn lire_bloc_nexlog(r: &mut Regle, n: &Map<String, Value>) -> Result<(), String> {
    for (cle, v) in n {
        match cle.as_str() {
            "score" => r.score = v.as_i64().filter(|s| (0..=100).contains(s)).ok_or("« score » doit être entre 0 et 100")? as i32,
            "tactique" => r.tactique = Tactique::depuis_cle(&texte(v)).ok_or(format!("tactique inconnue : « {} »", texte(v)))?,
            "facteurs" => {
                r.facteurs = match v {
                    Value::Array(a) => a
                        .iter()
                        .map(|f| Facteur::depuis_cle(&texte(f)).map(|f| (f, f.points())).ok_or(format!("facteur inconnu : « {} »", texte(f))))
                        .collect::<Result<_, _>>()?,
                    Value::Object(m) => {
                        let mut fs = vec![];
                        for (f, p) in m {
                            let f = Facteur::depuis_cle(f).ok_or(format!("facteur inconnu : « {f} »"))?;
                            fs.push((f, p.as_i64().map(|p| p as i32).unwrap_or(f.points())));
                        }
                        fs
                    }
                    _ => return Err("« facteurs » doit être une liste".into()),
                }
            }
            "habitude" => r.habitude = Some(Habitude::depuis_cle(&texte(v)).ok_or(format!("habitude inconnue : « {} »", texte(v)))?),
            "nouveau_seulement" => r.nouveau_seulement = v.as_bool().unwrap_or(false),
            "toujours" => r.toujours = v.as_bool().unwrap_or(false),
            "regrouper" => r.regrouper = liste(Some(v)).iter().map(|s| Champ::depuis(s)).collect(),
            "silence" => r.silence = lire_duree(&texte(v)).ok_or("« silence » invalide (ex. 1h)")?,
            "oui" => {
                let o = v.as_object().ok_or("« oui » mal formé")?;
                let portee: Vec<Champ> = liste(o.get("portee")).iter().map(|s| Champ::depuis(s)).collect();
                if portee.is_empty() {
                    return Err("« oui.portee » est vide : la réponse masquerait la règle partout".into());
                }
                r.oui = Some((portee, lire_duree(&o.get("duree").map(texte).unwrap_or("30d".into())).ok_or("« oui.duree » invalide")?));
            }
            "iso27001" => r.iso = liste(Some(v)),
            "annulation" => {
                let a = v.as_object().ok_or("« annulation » mal formée")?;
                r.annulation = Some(Annulation {
                    actions: liste(a.get("action"))
                        .iter()
                        .map(|s| Action::depuis_nom(s).ok_or(format!("action inconnue : « {s} »")))
                        .collect::<Result<_, _>>()?,
                    delai: lire_duree(&a.get("delai").map(texte).unwrap_or_default()).ok_or("« annulation.delai » invalide")?,
                    meme: liste(a.get("meme")).iter().map(|s| Champ::depuis(s)).collect(),
                    texte: a.get("texte").map(texte).unwrap_or_default(),
                });
            }
            "fiche" => {
                let f = v.as_object().ok_or("« fiche » mal formée")?;
                let t = |c: &str| f.get(c).map(texte).unwrap_or_default();
                let gestes = f.get("gestes").and_then(|g| g.as_array()).ok_or("« fiche.gestes » doit être une liste")?;
                if gestes.iter().any(|g| !g.is_string()) {
                    return Err("chaque geste doit être un texte (mettre entre guillemets s'il contient « : »)".into());
                }
                r.fiche = Fiche {
                    titre: t("titre"),
                    question: t("question"),
                    passe: t("passe"),
                    pourquoi: t("pourquoi"),
                    gestes: gestes.iter().map(texte).collect(),
                    expert: t("expert"),
                };
                if r.fiche.titre.is_empty() || r.fiche.passe.is_empty() || r.fiche.pourquoi.is_empty() || r.fiche.expert.is_empty() {
                    return Err("la fiche doit contenir titre, passe, pourquoi, gestes et expert".into());
                }
            }
            "technique" => {
                let f = v.as_object().ok_or("« technique » mal formée")?;
                r.technique = Technique {
                    resume: f.get("resume").map(texte).unwrap_or_default(),
                    verifications: liste(f.get("verifications")),
                };
            }
            autre => return Err(format!("champ « nexlog.{autre} » inconnu")),
        }
    }
    Ok(())
}

// ───────────────────────────── Application ─────────────────────────────

/// Un événement retenu dans une fenêtre de comptage.
struct Vu {
    ts: i64,
    id: i64,
    valeur: u64,
    etape: u8,
    nombre: u32,
}

#[derive(Default)]
struct Fenetre {
    vus: VecDeque<Vu>,
    comptes: Vec<String>,
    ips: Vec<String>,
    /// Au moins un compte visé existe réellement.
    existant: bool,
    dernier: i64,
}

/// Mémoire bornée : au-delà, les événements restent comptés mais ne sont plus
/// gardés un par un.
const VUS_MAX: usize = 400;
const EXEMPLES_MAX: usize = 8;
const FENETRES_MAX: usize = 20_000;

fn noter(liste: &mut Vec<String>, v: &str) {
    if !v.is_empty() && liste.len() < EXEMPLES_MAX && !liste.iter().any(|x| x.eq_ignore_ascii_case(v)) {
        liste.push(v.to_string());
    }
}

/// Résultat d'une règle qui se déclenche.
#[derive(Clone, Debug, Default)]
pub struct Declenchement {
    pub nombre: u32,
    /// Nombre de valeurs différentes (règles « value_count »).
    pub distincts: u32,
    pub premier: i64,
    pub dernier: i64,
    pub preuves: Vec<i64>,
    pub comptes: Vec<String>,
    pub ips: Vec<String>,
    pub existant: bool,
}

pub struct Etats {
    fenetres: HashMap<(u16, u64), Fenetre>,
}

impl Default for Etats {
    fn default() -> Self {
        Etats { fenetres: HashMap::new() }
    }
}

impl Etats {
    /// Oublie les fenêtres terminées. Appelé régulièrement par le moteur.
    pub fn nettoyer(&mut self, regles: &[Regle], maintenant: i64) {
        self.fenetres.retain(|(r, _), f| f.dernier + regles.get(*r as usize).map(|r| r.fenetre).unwrap_or(0) >= maintenant);
        if self.fenetres.len() > FENETRES_MAX {
            // Attaque massive depuis des milliers d'adresses : garder les récentes.
            let mut d: Vec<i64> = self.fenetres.values().map(|f| f.dernier).collect();
            d.sort_unstable();
            let seuil = d[d.len() - FENETRES_MAX / 2];
            self.fenetres.retain(|_, f| f.dernier >= seuil);
        }
        if self.fenetres.capacity() > 4 * self.fenetres.len().max(256) {
            self.fenetres.shrink_to_fit();
        }
    }
    pub fn vider(&mut self) {
        self.fenetres.clear();
    }
}

pub fn cle(champs: &[Champ], e: &Evenement) -> u64 {
    let mut h = Hache::default().nombre(e.agent * champs.contains(&Champ::Machine) as i64);
    for c in champs.iter().filter(|c| **c != Champ::Machine) {
        h = h.ajouter(&c.valeur(e));
    }
    h.fin()
}

impl Regle {
    /// L'événement remplit-il la condition ? (sans tenir compte du comptage)
    pub fn concerne(&self, e: &Evenement) -> bool {
        self.condition.vrai(&self.selections, e)
    }

    pub fn evaluer(&self, n: u16, e: &Evenement, id: i64, etats: &mut Etats) -> Option<Declenchement> {
        if !self.concerne(e) {
            return None;
        }
        if let Comptage::Unique = self.comptage {
            let mut d = Declenchement {
                nombre: e.nombre,
                distincts: 1,
                premier: e.ts,
                dernier: e.ts,
                preuves: vec![id],
                existant: e.existe.unwrap_or(true),
                ..Default::default()
            };
            noter(&mut d.comptes, &e.compte);
            noter(&mut d.ips, &e.ip);
            return Some(d);
        }
        let f = etats.fenetres.entry((n, cle(&self.grouper, e))).or_default();
        f.dernier = f.dernier.max(e.ts);
        let limite = f.dernier - self.fenetre;
        while f.vus.front().map(|v| v.ts < limite).unwrap_or(false) {
            f.vus.pop_front();
        }
        if f.vus.is_empty() {
            f.comptes.clear();
            f.ips.clear();
            f.existant = false;
        }
        noter(&mut f.comptes, &e.compte);
        noter(&mut f.ips, &e.ip);
        f.existant |= e.existe.unwrap_or(true);
        let (valeur, etape) = match &self.comptage {
            Comptage::Distincts { champ, .. } => (Hache::default().ajouter(&champ.valeur(e)).fin(), 0),
            Comptage::Sequence { etapes } => {
                // La dernière étape qui correspond l'emporte.
                (0, etapes.iter().rposition(|(s, _)| self.selections[*s].accepte(e)).unwrap_or(0) as u8)
            }
            _ => (0, 0),
        };
        if f.vus.len() >= VUS_MAX {
            // Fusionner les deux plus anciens plutôt que perdre le compte.
            if let Some(v) = f.vus.pop_front() {
                if let Some(s) = f.vus.front_mut() {
                    s.nombre += v.nombre;
                }
            }
        }
        // Insertion triée : un agent qui se reconnecte envoie du retard.
        let pos = f.vus.iter().rposition(|v| v.ts <= e.ts).map(|i| i + 1).unwrap_or(0);
        f.vus.insert(pos, Vu { ts: e.ts, id, valeur, etape, nombre: e.nombre });

        let total: u32 = f.vus.iter().map(|v| v.nombre).sum();
        let mut d = Declenchement {
            nombre: total,
            premier: f.vus.front().map(|v| v.ts).unwrap_or(e.ts),
            dernier: f.vus.back().map(|v| v.ts).unwrap_or(e.ts),
            comptes: f.comptes.clone(),
            ips: f.ips.clone(),
            existant: f.existant,
            ..Default::default()
        };
        let ok = match &self.comptage {
            Comptage::Unique => true,
            Comptage::Seuil { min } => total >= *min,
            Comptage::Distincts { min, .. } => {
                let mut v: Vec<u64> = f.vus.iter().map(|v| v.valeur).collect();
                v.sort_unstable();
                v.dedup();
                d.distincts = v.len() as u32;
                d.distincts >= *min
            }
            Comptage::Sequence { etapes } => {
                let derniere = etapes.len() as u8 - 1;
                if etape != derniere {
                    false
                } else {
                    // Vérifie que les étapes se sont bien suivies dans l'ordre.
                    let (mut k, mut n) = (0u8, 0u32);
                    for v in &f.vus {
                        if v.etape == k {
                            n += v.nombre;
                            if n >= etapes[k as usize].1 && k < derniere {
                                k += 1;
                                n = 0;
                            }
                        }
                    }
                    let fini = k == derniere && n >= etapes[derniere as usize].1;
                    if fini {
                        d.nombre = f.vus.iter().filter(|v| v.etape == 0).map(|v| v.nombre).sum();
                    }
                    fini
                }
            }
        };
        if !ok {
            return None;
        }
        // Preuves : les premiers et les derniers événements de la fenêtre.
        let ids: Vec<i64> = f.vus.iter().map(|v| v.id).filter(|i| *i > 0).collect();
        d.preuves = if ids.len() <= 20 {
            ids
        } else {
            ids[..5].iter().chain(&ids[ids.len() - 15..]).copied().collect()
        };
        if matches!(self.comptage, Comptage::Sequence { .. }) {
            // La séquence est complète : repartir de zéro pour la suivante.
            etats.fenetres.remove(&(n, cle(&self.grouper, e)));
        }
        Some(d)
    }
}

/// Index : pour chaque action, les règles à essayer.
pub struct Paquet {
    pub regles: Vec<Regle>,
    pub erreurs: Vec<(String, String)>,
    index: Vec<Vec<u16>>,
}

impl Paquet {
    pub fn nouveau(regles: Vec<Regle>, erreurs: Vec<(String, String)>) -> Paquet {
        let mut index = vec![vec![]; 256];
        for (i, r) in regles.iter().enumerate() {
            if r.actions.is_empty() {
                index.iter_mut().for_each(|v| v.push(i as u16));
            } else {
                for a in &r.actions {
                    index[*a as usize].push(i as u16);
                }
            }
        }
        Paquet { regles, erreurs, index }
    }
    pub fn pour(&self, a: Action) -> &[u16] {
        &self.index[a as usize]
    }
    pub fn trouver(&self, id: &str) -> Option<&Regle> {
        self.regles.iter().find(|r| r.id == id)
    }
    /// Plus longue fenêtre utilisée : durée à relire au démarrage.
    pub fn fenetre_max(&self) -> i64 {
        self.regles.iter().map(|r| r.fenetre).max().unwrap_or(0)
    }
}

// Règles livrées, intégrées au programme à la compilation.
include!(concat!(env!("OUT_DIR"), "/regles_livrees.rs"));

/// Charge les règles livrées, puis celles du dossier de l'équipe. Une règle
/// personnelle qui reprend l'identifiant d'une règle livrée la remplace.
pub fn charger(dossier: Option<&std::path::Path>) -> Paquet {
    let mut regles: Vec<Regle> = vec![];
    let mut erreurs = vec![];
    for (nom, yaml) in REGLES_LIVREES {
        match lire_regle(yaml, true) {
            Ok(r) => regles.push(r),
            Err(e) => erreurs.push((nom.to_string(), e)),
        }
    }
    let mut fichiers: Vec<std::path::PathBuf> = dossier
        .and_then(|d| std::fs::read_dir(d).ok())
        .map(|d| d.flatten().map(|f| f.path()).collect())
        .unwrap_or_default();
    fichiers.retain(|f| matches!(f.extension().and_then(|e| e.to_str()), Some("yml") | Some("yaml")));
    fichiers.sort();
    for f in fichiers {
        let nom = f.file_name().unwrap_or_default().to_string_lossy().to_string();
        let lu = std::fs::read_to_string(&f).map_err(|e| e.to_string()).and_then(|y| lire_regle(&y, false));
        match lu {
            Ok(r) => match regles.iter_mut().find(|x| x.id == r.id) {
                Some(x) => *x = r,
                None => regles.push(r),
            },
            Err(e) => erreurs.push((nom, e)),
        }
    }
    Paquet::nouveau(regles, erreurs)
}
