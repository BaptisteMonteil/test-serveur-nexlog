//! Le moteur : reçoit les lots des agents, range les événements, applique les
//! règles, écarte les faux positifs et regroupe ce qui reste en alertes.
//!
//! Un seul fil d'exécution, un seul écrivain en base : pas de verrou à partager
//! et un comportement identique d'un essai à l'autre.

pub mod evenement;
pub mod facteurs;
pub mod habitudes;
pub mod normaliser;
pub mod regles;

use crate::base;
use crate::horloge::{self, Horaires};
use evenement::{est_compte_systeme, Action, Evenement, Mode};
use facteurs::{Facteur, Tactique};
use habitudes::Habitudes;
use nexlog_commun::{EvenementBrut, Hache, Lot, ReponseLot, Source};
use regles::{Comptage, Declenchement, Etats, Paquet, Regle};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use std::collections::HashMap;

pub const VERT: i64 = 0;
pub const ORANGE: i64 = 1;
pub const ROUGE: i64 = 2;

const MINUTE: i64 = 60_000;
const HEURE: i64 = 3_600_000;
const JOUR: i64 = 86_400_000;
/// Règle qui ne sert qu'à vérifier la chaîne d'alerte (« Lancer un essai »).
pub const REGLE_ESSAI: &str = "NX-NEX-99";

/// Un signal plus faible que cela n'est même pas une information utile.
const SCORE_MINIMUM: i32 = 15;
/// Deux événements du même incident peuvent être séparés de ce délai.
const FENETRE_INCIDENT: i64 = 4 * HEURE;
const PREUVES_EN_PLUS: u32 = 10;
/// Avant d'écrire à l'entreprise, attendre un peu : si l'attaque continue, un
/// seul message rouge remplacera la question orange.
const DELAI_QUESTION: i64 = MINUTE;

/// Réglages modifiables dans l'interface.
#[derive(Clone, Debug)]
pub struct Reglages {
    pub horaires: Horaires,
    pub apprentissage: i64,
    /// Décale les seuils : −10 (vigilant), 0 (équilibré), +10 (discret).
    pub sensibilite: i32,
    pub courriel_entreprise: String,
    pub courriel_prestataire: String,
    /// Sans réponse à une question orange, délai avant de prévenir le prestataire.
    pub escalade: i64,
    /// Silence d'un serveur avant de s'inquiéter.
    pub silence: i64,
}

impl Default for Reglages {
    fn default() -> Self {
        Reglages {
            horaires: Horaires::default(),
            apprentissage: 7 * JOUR,
            sensibilite: 0,
            courriel_entreprise: String::new(),
            courriel_prestataire: String::new(),
            escalade: 4 * HEURE,
            silence: 10 * MINUTE,
        }
    }
}

impl Reglages {
    pub fn charger(c: &Connection) -> Reglages {
        let mut r = Reglages::default();
        let lire = |cle: &str| base::lire_reglage(c, cle);
        let nombre = |cle: &str| lire(cle).and_then(|v| v.parse::<i64>().ok());
        if let Some(h) = lire("horaires").and_then(|h| serde_json::from_str::<Value>(&h).ok()) {
            let t = |c: &str| h.get(c).and_then(|v| v.as_str()).and_then(Horaires::lire_heure);
            if let (Some(d), Some(f)) = (t("debut"), t("fin")) {
                r.horaires.debut = d;
                r.horaires.fin = f;
            }
            if let Some(j) = h.get("jours").and_then(|j| j.as_array()) {
                r.horaires.jours = std::array::from_fn(|i| j.iter().any(|x| x.as_u64() == Some(i as u64)));
            }
        }
        if let Some(n) = nombre("apprentissage_jours") {
            r.apprentissage = n.clamp(0, 60) * JOUR;
        }
        if let Some(n) = nombre("sensibilite") {
            r.sensibilite = n.clamp(-10, 10) as i32;
        }
        if let Some(n) = nombre("escalade_heures") {
            r.escalade = n.clamp(1, 72) * HEURE;
        }
        if let Some(n) = nombre("silence_minutes") {
            r.silence = n.clamp(3, 1440) * MINUTE;
        }
        r.courriel_entreprise = lire("courriel_entreprise").unwrap_or_default();
        r.courriel_prestataire = lire("courriel_prestataire").unwrap_or_default();
        r
    }

    pub fn niveau(&self, score: i32) -> i64 {
        if score >= 70 + self.sensibilite {
            ROUGE
        } else if score >= 40 + self.sensibilite {
            ORANGE
        } else {
            VERT
        }
    }
}

struct InfoAgent {
    nom: String,
    serveur: bool,
    importante: bool,
    admins: Vec<String>,
    cree: i64,
    /// Dernière installation ou mise à jour de l'agent.
    installe: i64,
    version: String,
    vu: i64,
    arret: String,
    muet: bool,
}

struct Exception {
    id: i64,
    regle: Option<String>,
    agent: Option<i64>,
    compte: Option<String>,
    ip: Option<String>,
    contient: Option<String>,
    expire: Option<i64>,
    motif: String,
    genre: String,
}

/// Une alerte encore vivante, à laquelle un nouveau signal peut se rattacher.
struct Ouverte {
    id: i64,
    dernier: i64,
    niveau: i64,
    score: i32,
    /// Score du signal qui donne son texte à l'alerte.
    score_principal: i32,
    regle: String,
    statut_info: bool,
    /// Meilleur score par étape d'attaque.
    tactiques: HashMap<u8, i32>,
    machines: Vec<i64>,
    comptes: Vec<String>,
    ips: Vec<String>,
    /// Dernière fois que quelqu'un a été prévenu.
    prevenue: i64,
}

struct SignalOuvert {
    id: i64,
    /// 0 : signal écarté, simplement compté.
    alerte: i64,
    dernier: i64,
    silence: i64,
    score: i32,
    ajout: u32,
    /// Répétitions déjà gardées comme preuves.
    preuves: u32,
    /// Compte et adresse en cause (0 : plusieurs, ou aucun).
    compte: u64,
    ip: u64,
    /// Raison de l'écart : les répétitions écartées pour la même raison se comptent
    /// ensemble.
    motif: u64,
}

fn empreinte(s: &str) -> u64 {
    if s.is_empty() {
        0
    } else {
        Hache::default().ajouter(s).fin()
    }
}

struct Signal {
    regle: usize,
    cle: u64,
    agent: i64,
    compte: String,
    cible: String,
    ip: String,
    d: Declenchement,
    score: i32,
    facteurs: Vec<(Facteur, i32)>,
    valeurs: Value,
}

struct Attente {
    echeance: i64,
    ts: i64,
    cle_annulation: u64,
    signal: Signal,
}

#[derive(Default, Clone, Copy)]
struct Compteurs {
    recus: i64,
    utiles: i64,
    signaux: i64,
    ecartes: i64,
    alertes: i64,
}

pub struct Moteur {
    pub base: Connection,
    pub paquet: Paquet,
    reglages_regles: HashMap<String, (bool, i32)>,
    pub reglages: Reglages,
    etats: Etats,
    habitudes: Habitudes,
    agents: HashMap<i64, InfoAgent>,
    exceptions: Vec<Exception>,
    ouvertes: Vec<Ouverte>,
    signaux: HashMap<u64, SignalOuvert>,
    attente: Vec<Attente>,
    positions: HashMap<(i64, u8, String), u64>,
    /// Dernier passage d'une mise à jour ou d'une installation, par machine.
    contexte: HashMap<(i64, u8), i64>,
    /// Même fait écrit deux fois par Windows (service créé : 4697 et 7045).
    jumeaux: HashMap<u64, (i64, u32)>,
    /// Dernière session réseau d'un administrateur, par machine : (date, compte, adresse).
    sessions_admin: HashMap<i64, (i64, String, String)>,
    stats: HashMap<(i64, i64), Compteurs>,
    /// Vrai si des courriels attendent : réveille le facteur.
    pub courrier: bool,
}

impl Moteur {
    pub fn nouveau(base: Connection, paquet: Paquet) -> rusqlite::Result<Moteur> {
        let mut m = Moteur {
            reglages: Reglages::charger(&base),
            habitudes: Habitudes::charger(&base)?,
            base,
            paquet,
            reglages_regles: HashMap::new(),
            etats: Etats::default(),
            agents: HashMap::new(),
            exceptions: vec![],
            ouvertes: vec![],
            signaux: HashMap::new(),
            attente: vec![],
            positions: HashMap::new(),
            contexte: HashMap::new(),
            jumeaux: HashMap::new(),
            sessions_admin: HashMap::new(),
            stats: HashMap::new(),
            courrier: false,
        };
        m.recharger(nexlog_commun::maintenant_ms())?;
        m.relire_positions()?;
        Ok(m)
    }

    fn relire_positions(&mut self) -> rusqlite::Result<()> {
        let mut r = self.base.prepare("SELECT agent, source, epoque, position FROM positions")?;
        let v: Vec<((i64, u8, String), u64)> = r
            .query_map([], |l| Ok(((l.get(0)?, l.get::<_, i64>(1)? as u8, l.get(2)?), l.get::<_, i64>(3)? as u64)))?
            .collect::<Result<_, _>>()?;
        drop(r);
        self.positions = v.into_iter().collect();
        Ok(())
    }

    /// Après une écriture annulée (disque plein…), repart de ce que dit la base.
    pub fn reprendre(&mut self, maintenant: i64) -> rusqlite::Result<()> {
        self.habitudes = Habitudes::charger(&self.base)?;
        self.relire_positions()?;
        self.stats.clear();
        self.attente.clear();
        self.etats.vider();
        self.recharger(maintenant)?;
        self.rejouer(maintenant)?;
        Ok(())
    }

    /// Relit ce que l'interface a pu changer : réglages, exceptions, statuts,
    /// machines, règles désactivées.
    pub fn recharger(&mut self, maintenant: i64) -> rusqlite::Result<()> {
        self.reglages = Reglages::charger(&self.base);
        self.agents = {
            let mut r = self.base.prepare("SELECT id,nom,surnom,role,importante,admins,cree,vu,arret,muet,installe,version FROM agents WHERE retire=0")?;
            let v: Vec<(i64, InfoAgent)> = r
                .query_map([], |l| {
                    let (nom, surnom): (String, String) = (l.get(1)?, l.get(2)?);
                    Ok((
                        l.get(0)?,
                        InfoAgent {
                            nom: if surnom.is_empty() { nom } else { surnom },
                            serveur: l.get::<_, String>(3)? == "serveur",
                            importante: l.get(4)?,
                            admins: serde_json::from_str(&l.get::<_, String>(5)?).unwrap_or_default(),
                            cree: l.get(6)?,
                            vu: l.get(7)?,
                            arret: l.get(8)?,
                            muet: l.get(9)?,
                            installe: l.get(10)?,
                            version: l.get(11)?,
                        },
                    ))
                })?
                .collect::<Result<_, _>>()?;
            v.into_iter().collect()
        };
        self.exceptions = {
            let mut r = self.base.prepare("SELECT id,regle,agent,compte,ip,contient,expire,motif,genre FROM exceptions WHERE expire IS NULL OR expire>?1")?;
            let v = r
                .query_map([maintenant], |l| {
                    Ok(Exception {
                        id: l.get(0)?,
                        regle: l.get(1)?,
                        agent: l.get(2)?,
                        compte: l.get(3)?,
                        ip: l.get(4)?,
                        contient: l.get(5)?,
                        expire: l.get(6)?,
                        motif: l.get(7)?,
                        genre: l.get(8)?,
                    })
                })?
                .collect::<Result<_, _>>()?;
            v
        };
        self.reglages_regles = {
            let mut r = self.base.prepare("SELECT id,active,decalage FROM regles_reglages")?;
            let v: Vec<(String, (bool, i32))> = r.query_map([], |l| Ok((l.get(0)?, (l.get(1)?, l.get(2)?))))?.collect::<Result<_, _>>()?;
            v.into_iter().collect()
        };
        self.charger_ouvertes(maintenant)
    }

    fn charger_ouvertes(&mut self, maintenant: i64) -> rusqlite::Result<()> {
        self.ouvertes.clear();
        let limite = maintenant - FENETRE_INCIDENT;
        let mut r = self.base.prepare(
            "SELECT id,dernier,niveau,score,regle,statut,machines,comptes,ips FROM alertes
             WHERE statut IN ('nouvelle','en_cours') OR (statut='info' AND dernier>?1) ORDER BY id DESC LIMIT 2000",
        )?;
        let v: Vec<Ouverte> = r
            .query_map([limite], |l| {
                let liste = |s: String| serde_json::from_str::<Vec<String>>(&s).unwrap_or_default();
                Ok(Ouverte {
                    id: l.get(0)?,
                    dernier: l.get(1)?,
                    niveau: l.get(2)?,
                    score: l.get(3)?,
                    score_principal: l.get(3)?,
                    regle: l.get(4)?,
                    statut_info: l.get::<_, String>(5)? == "info",
                    tactiques: HashMap::new(),
                    machines: serde_json::from_str(&l.get::<_, String>(6)?).unwrap_or_default(),
                    comptes: liste(l.get(7)?),
                    ips: liste(l.get(8)?),
                    prevenue: l.get(1)?,
                })
            })?
            .collect::<Result<_, _>>()?;
        drop(r);
        self.ouvertes = v;
        // Signaux rattachés : évite de créer un doublon après un redémarrage.
        self.signaux.clear();
        let mut r = self.base.prepare(
            "SELECT s.cle,s.id,s.alerte,s.dernier,s.score,s.regle,a.statut,COALESCE(a.close,0),s.compte,s.ip FROM signaux s JOIN alertes a ON a.id=s.alerte
             WHERE a.statut IN ('nouvelle','en_cours') OR s.dernier>?1 OR a.close>?1",
        )?;
        let mut l = r.query([maintenant - JOUR])?;
        while let Some(x) = l.next()? {
            let (cle, regle, statut): (i64, String, String) = (x.get(0)?, x.get(5)?, x.get(6)?);
            let Some(r) = self.paquet.trouver(&regle) else { continue };
            let vivante = matches!(statut.as_str(), "nouvelle" | "en_cours" | "info");
            let silence = match statut.as_str() {
                // Classée « faux positif » sans exception : ne pas redemander avant demain.
                "faux_positif" => JOUR,
                // Résolue : si cela recommence, ce ne l'était pas. Les règles qui
                // décrivent un état durable gardent leur propre délai.
                "resolue" if r.silence < JOUR => r.silence.min(30 * MINUTE),
                _ => r.silence,
            };
            self.signaux.insert(
                cle as u64,
                SignalOuvert {
                    id: x.get(1)?,
                    alerte: if vivante { x.get(2)? } else { -x.get::<_, i64>(2)? },
                    dernier: if vivante { x.get(3)? } else { x.get(7)? },
                    silence,
                    score: x.get(4)?,
                    ajout: 0,
                    preuves: 0,
                    compte: empreinte(&x.get::<_, String>(8)?),
                    ip: empreinte(&x.get::<_, String>(9)?),
                    motif: 0,
                },
            );
            if vivante {
                let (score, t) = (x.get::<_, i32>(4)?, r.tactique as u8);
                let id: i64 = x.get(2)?;
                if let Some(o) = self.ouvertes.iter_mut().find(|o| o.id == id) {
                    let m = o.tactiques.entry(t).or_insert(score);
                    *m = (*m).max(score);
                }
            }
        }
        Ok(())
    }

    /// Relit les dernières minutes au démarrage, pour qu'un redémarrage du
    /// serveur ne fasse pas oublier les tentatives déjà comptées.
    pub fn rejouer(&mut self, maintenant: i64) -> rusqlite::Result<usize> {
        let depuis = maintenant - self.paquet.fenetre_max().min(JOUR);
        let lignes: Vec<(i64, i64, i64, u8, u32, String, String)> = {
            let mut r = self.base.prepare("SELECT id,ts,agent,source,code,origine,brut FROM evenements WHERE ts>?1 ORDER BY ts LIMIT 200000")?;
            let v = r
                .query_map([depuis], |l| Ok((l.get(0)?, l.get(1)?, l.get(2)?, l.get(3)?, l.get(4)?, l.get(5)?, l.get(6)?)))?
                .collect::<Result<_, _>>()?;
            v
        };
        let n = lignes.len();
        for (id, ts, agent, source, code, origine, brut) in lignes {
            let b = relire_brut(ts, source, code, &origine, &brut);
            let Some(info) = self.agents.get(&agent) else { continue };
            let src = b.source;
            let mut e = Evenement::depuis(b, agent, &info.nom);
            normaliser::normaliser(&mut e, src);
            e.serveur = info.serveur;
            e.hors_horaires = !self.reglages.horaires.ouvert(e.ts);
            for i in self.paquet.pour(e.action) {
                self.paquet.regles[*i as usize].evaluer(*i, &e, id, &mut self.etats);
            }
        }
        Ok(n)
    }

    // ───────────────────────── Réception ─────────────────────────

    /// Traite un lot. L'appelant ouvre et valide la transaction : plusieurs lots
    /// arrivés ensemble ne coûtent qu'une écriture sur le disque.
    pub fn traiter(&mut self, agent: i64, ip: &str, lot: Lot, maintenant: i64) -> rusqlite::Result<ReponseLot> {
        let mut rep = ReponseLot { battement: 60, ..Default::default() };
        if !self.agents.contains_key(&agent) {
            return Ok(rep);
        }
        let derive = maintenant - lot.envoye;
        // Au-delà de 30 s, l'horloge de la machine est fausse : corriger, sinon la
        // chronologie d'une attaque sur plusieurs machines n'a plus de sens.
        let correction = if derive.abs() > 30_000 { derive } else { 0 };
        self.noter_presence(agent, ip, &lot, derive, maintenant)?;

        let mut dernieres: HashMap<(u8, String), u64> = HashMap::new();
        for mut b in lot.ev.into_iter().take(nexlog_commun::EVENEMENTS_MAX) {
            if !b.epoque.is_empty() {
                let k = (agent, b.source as u8, b.epoque.to_string());
                let vu = self.positions.get(&k).copied().unwrap_or(0);
                if b.position <= vu {
                    rep.doublons += 1;
                    continue;
                }
                self.positions.insert(k, b.position);
                dernieres.insert((b.source as u8, b.epoque.to_string()), b.position);
            }
            b.ts = (b.ts + correction).min(maintenant + MINUTE);
            self.evenement(agent, b, maintenant)?;
            rep.acceptes += 1;
        }
        for ((s, ep), p) in dernieres {
            self.base
                .prepare_cached(
                    "INSERT INTO positions(agent,source,epoque,position,maj) VALUES(?1,?2,?3,?4,?5)
                     ON CONFLICT(agent,source,epoque) DO UPDATE SET position=excluded.position, maj=excluded.maj",
                )?
                .execute(params![agent, s, ep, p as i64, maintenant])?;
        }
        Ok(rep)
    }

    fn noter_presence(&mut self, agent: i64, ip: &str, lot: &Lot, derive: i64, maintenant: i64) -> rusqlite::Result<()> {
        let Some(a) = self.agents.get_mut(&agent) else { return Ok(()) };
        let revenu = a.muet;
        a.vu = maintenant;
        a.muet = false;
        match &lot.etat {
            Some(e) => {
                a.arret = e.arret.clone().unwrap_or_default();
                a.admins = e.admins.clone();
                if a.version != e.version {
                    a.installe = maintenant;
                    a.version = e.version.clone();
                }
                self.base
                    .prepare_cached(
                        "UPDATE agents SET vu=?2, ip=?3, derive_ms=?4, arret=?5, muet=0, version=?6, systeme=?7, memoire_ko=?8, cpu_ms=?9,
                         demarre=?10, sources=?11, admins=?12, nom=?13, installe=?14 WHERE id=?1",
                    )?
                    .execute(params![
                        agent,
                        maintenant,
                        ip,
                        derive,
                        a.arret,
                        e.version,
                        e.systeme,
                        e.memoire_ko as i64,
                        e.cpu_ms as i64,
                        e.demarre,
                        serde_json::to_string(&e.sources).unwrap_or_default(),
                        serde_json::to_string(&e.admins).unwrap_or_default(),
                        e.nom,
                        a.installe
                    ])?;
            }
            None => {
                a.arret.clear();
                self.base
                    .prepare_cached("UPDATE agents SET vu=?2, ip=?3, derive_ms=?4, arret='', muet=0 WHERE id=?1")?
                    .execute(params![agent, maintenant, ip, derive])?;
            }
        }
        if revenu {
            // La machine reparle : le signal de silence encore en attente tombe.
            self.attente.retain(|w| !(w.signal.agent == agent && self.paquet.regles[w.signal.regle].actions == [Action::AgentMuet]));
        }
        Ok(())
    }

    fn compteur(&mut self, agent: i64, ts: i64) -> &mut Compteurs {
        self.stats.entry((ts.div_euclid(HEURE), agent)).or_default()
    }

    /// Range un événement puis le soumet aux règles.
    pub fn evenement(&mut self, agent: i64, b: EvenementBrut, maintenant: i64) -> rusqlite::Result<()> {
        let Some(info) = self.agents.get(&agent) else { return Ok(()) };
        let nom = info.nom.clone();
        let serveur = info.serveur;
        let source = b.source;
        let champs_json = if b.message.is_empty() { serde_json::to_string(&b.donnees).unwrap_or_default() } else { String::new() };
        let mut e = Evenement::depuis(b, agent, &nom);
        normaliser::normaliser(&mut e, source);
        e.serveur = serveur;
        e.hors_horaires = !self.reglages.horaires.ouvert(e.ts);

        let brut: &str = if e.message.is_empty() { &champs_json } else { &e.message };
        let id = {
            let nul = |s: &str| if s.is_empty() { None } else { Some(s.to_string()) };
            // Le compte recherché est celui dont on parle : la cible si l'acteur est absent.
            let compte = if e.compte.is_empty() { &e.cible } else { &e.compte };
            self.base
                .prepare_cached("INSERT INTO evenements(ts,agent,source,action,code,origine,compte,ip,brut) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)")?
                .insert(params![e.ts, agent, source as u8, e.action as u8, e.code, e.origine, nul(compte), nul(&e.ip), brut])?
        };
        let utile = e.action != Action::Autre;
        let c = self.compteur(agent, e.ts);
        c.recus += 1;
        if !utile {
            // Une règle Sigma personnelle peut porter sur un événement non traduit.
            if self.paquet.pour(Action::Autre).is_empty() {
                return Ok(());
            }
        } else {
            c.utiles += 1;
        }

        match e.action {
            Action::MajSysteme => {
                self.contexte.insert((agent, 0), e.ts);
            }
            Action::LogicielInstalle => {
                self.contexte.insert((agent, 1), e.ts);
            }
            Action::SystemeArrete => {
                self.contexte.insert((agent, 2), e.ts);
            }
            Action::ElevationOk if self.habitudes.connue(regles::Habitude::Elevation, &e) => {
                self.contexte.insert((agent, 3), e.ts);
            }
            _ => {}
        }
        if e.donnees.get("maj") == Some("oui") {
            self.contexte.insert((agent, 0), e.ts);
        }
        self.situer(&mut e);
        self.annuler(&e)?;
        if self.jumeau(&e) {
            return Ok(());
        }
        for k in 0..self.paquet.pour(e.action).len() {
            let i = self.paquet.pour(e.action)[k];
            let r = &self.paquet.regles[i as usize];
            let (active, decalage) = self.reglages_regles.get(&r.id).copied().unwrap_or((true, 0));
            if !active {
                continue;
            }
            if let Some(d) = r.evaluer(i, &e, id, &mut self.etats) {
                self.declencher(i as usize, &e, d, decalage, maintenant)?;
            }
        }
        let recent = self.agents.get(&agent).map(|a| maintenant - a.cree < self.reglages.apprentissage).unwrap_or(false);
        if !habitudes::a_apprendre(&e).is_empty() {
            let suspect = self.suspect(&e);
            self.habitudes.apprendre(&self.base, &e, recent, suspect)?;
        }
        Ok(())
    }

    /// Un programme lancé à distance (PsExec, WMI, WinRM) ne dit pas d'où : Windows
    /// a noté juste avant la session réseau de l'administrateur qui l'a lancé.
    fn situer(&mut self, e: &mut Evenement) {
        if e.action == Action::ConnexionOk && matches!(e.mode, Mode::Reseau | Mode::Distance) && !e.ip.is_empty() && self.est_admin(e) {
            self.sessions_admin.insert(e.agent, (e.ts, e.compte.to_string(), e.ip.to_string()));
            return;
        }
        let parent = e.parent.to_ascii_lowercase();
        let a_distance = e.action == Action::ServiceCree && e.service.to_ascii_uppercase().starts_with("PSEXESVC")
            || e.action == Action::ProgrammeLance && matches!(parent.as_str(), "psexesvc.exe" | "wmiprvse.exe" | "wsmprovhost.exe" | "winrshost.exe");
        if !a_distance || !e.ip.is_empty() {
            return;
        }
        if let Some((_, compte, ip)) = self.sessions_admin.get(&e.agent).filter(|(t, ..)| (0..60_000).contains(&(e.ts - t))) {
            e.ip = ip.clone().into();
            if e.compte.is_empty() || est_compte_systeme(&e.compte) {
                e.compte = compte.clone().into();
            }
        }
    }

    /// Windows écrit certains faits dans deux journaux : n'évaluer que le premier.
    fn jumeau(&mut self, e: &Evenement) -> bool {
        if !matches!(e.action, Action::ServiceCree | Action::TacheCreee | Action::JournalEfface) || e.code == 0 {
            return false;
        }
        let objet = if e.fichier.is_empty() { &e.service } else { &e.fichier };
        let k = Hache::default().nombre(e.agent).nombre(e.action as i64).ajouter(objet).fin();
        match self.jumeaux.insert(k, (e.ts, e.code)) {
            Some((ts, code)) => code != e.code && (e.ts - ts).abs() < 30_000,
            None => false,
        }
    }

    /// Une alerte sérieuse et encore ouverte parle-t-elle de ce compte ou de cette adresse ?
    fn suspect(&self, e: &Evenement) -> bool {
        self.ouvertes.iter().any(|o| {
            o.niveau >= ORANGE
                && ((!e.ip.is_empty() && o.ips.iter().any(|i| i.as_str() == e.ip))
                    || (o.machines.contains(&e.agent) && o.comptes.iter().any(|c| c.eq_ignore_ascii_case(&e.compte) || c.eq_ignore_ascii_case(&e.cible))))
        })
    }

    // ───────────────────────── Du déclenchement au signal ─────────────────────────

    fn est_admin(&self, e: &Evenement) -> bool {
        let admins = self.agents.get(&e.agent).map(|a| a.admins.as_slice()).unwrap_or(&[]);
        [&e.compte, &e.cible].iter().any(|c| {
            !c.is_empty()
                && (matches!(c.to_ascii_lowercase().as_str(), "root" | "administrateur" | "administrator" | "admin")
                    || admins.iter().any(|a| a.eq_ignore_ascii_case(c)))
        })
    }

    fn facteur_present(&self, f: Facteur, r: &Regle, e: &Evenement, d: &Declenchement, maintenant: i64) -> bool {
        let depuis_contexte = |quoi: u8, delai: i64| self.contexte.get(&(e.agent, quoi)).map(|t| (e.ts - t).abs() <= delai).unwrap_or(false);
        let agent = self.agents.get(&e.agent);
        let apprend = agent.map(|a| maintenant - a.cree < self.reglages.apprentissage).unwrap_or(false);
        let connue = || r.habitude.map(|h| self.habitudes.connue(h, e)).unwrap_or(false);
        match f {
            Facteur::IpExterne => e.ip_publique(),
            Facteur::ReseauInterne => !e.ip.is_empty() && !e.ip_publique(),
            Facteur::HorsHoraires => e.hors_horaires,
            Facteur::Nuit => {
                let (_, m) = horloge::dans_la_semaine(e.ts);
                m >= 23 * 60 || m < 5 * 60
            }
            Facteur::CompteAdmin => self.est_admin(e),
            Facteur::MachineImportante => agent.map(|a| a.importante).unwrap_or(false),
            Facteur::Serveur => e.serveur,
            Facteur::Volume => match &r.comptage {
                Comptage::Seuil { min } => d.nombre >= min.saturating_mul(5),
                Comptage::Distincts { min, .. } => d.distincts >= min.saturating_mul(3),
                Comptage::Sequence { etapes } => d.nombre >= etapes[0].1.saturating_mul(4),
                Comptage::Unique => d.nombre >= 20,
            },
            Facteur::Habituel => connue(),
            Facteur::JamaisVu => r.habitude.is_some() && !apprend && !connue(),
            Facteur::ConnexionLocale => matches!(e.mode, Mode::Clavier | Mode::Deverrouillage),
            // Pour un fichier, l'agent sait s'il vient du paquet qu'on installe.
            Facteur::MiseAJour if e.action == Action::FichierModifie => e.donnees.get("maj") == Some("oui"),
            // Un paquet crée des comptes système, jamais celui d'une personne.
            Facteur::MiseAJour if e.action == Action::CompteCree => e.motif == "compte système" && depuis_contexte(0, 30 * MINUTE),
            Facteur::MiseAJour => depuis_contexte(0, 30 * MINUTE),
            Facteur::LogicielInstalle => depuis_contexte(1, 15 * MINUTE),
            Facteur::ArretMachine => depuis_contexte(2, 5 * MINUTE),
            Facteur::AdminPresent => depuis_contexte(3, 15 * MINUTE),
            Facteur::CompteTechnique => e.motif == "compte technique",
            Facteur::ComptesInexistants => !d.existant,
            Facteur::AdminHabituel => self.habitudes.connue(regles::Habitude::Administration, e),
            Facteur::MenaceMineure => {
                let m = e.menace.to_ascii_lowercase();
                ["pua", "adware", "potentially", "softwarebundler", "app/", "eicar"].iter().any(|x| m.contains(x))
            }
            // Pendant l'apprentissage, tout est nouveau : ce qui repose sur les
            // habitudes est moins fiable. Les règles sans habitude ne changent pas.
            Facteur::Apprentissage => apprend && r.habitude.is_some(),
            // Seulement ce que notre programme d'installation fait lui-même : régler
            // l'audit, poser son service, créer son compte. Rien d'autre n'est excusé.
            Facteur::InstallationNexlog => {
                // Noms exacts : « support-nexlog » n'est pas à nous.
                const NOMS: [&str; 6] = ["nexlog", "nexlog-agent", "nexlog-serveur", "NexlogAgent", "Agent Nexlog", "NT SERVICE\\NexlogAgent"];
                let a_nous = |t: &str| NOMS.iter().any(|n| n.eq_ignore_ascii_case(t));
                let notre_fichier = matches!(e.fichier.rsplit('/').next(), Some("nexlog-agent.service" | "nexlog-serveur.service"));
                (e.action == Action::AuditModifie || a_nous(&e.service) || a_nous(&e.cible) || notre_fichier)
                    && agent.map(|a| (e.ts - a.installe).abs() < 15 * MINUTE).unwrap_or(false)
            }
        }
    }

    fn declencher(&mut self, i: usize, e: &Evenement, d: Declenchement, decalage: i32, maintenant: i64) -> rusqlite::Result<()> {
        let r = &self.paquet.regles[i];
        if r.nouveau_seulement && r.habitude.map(|h| self.habitudes.connue(h, e)).unwrap_or(false) {
            return Ok(()); // déjà connu : même pas un signal
        }
        // Le regroupement par machine et par règle passe avant tout : une attaque
        // déjà signalée ne fait que grossir le compteur.
        let cle = Hache::default().ajouter(&r.id).nombre(regles::cle(&r.regrouper, e) as i64).fin();
        let mut facteurs = vec![];
        let mut score = r.score + decalage;
        for (f, p) in r.facteurs.iter().copied().chain([
            (Facteur::Apprentissage, Facteur::Apprentissage.points()),
            (Facteur::InstallationNexlog, Facteur::InstallationNexlog.points()),
        ]) {
            if self.facteur_present(f, r, e, &d, maintenant) {
                score += p;
                facteurs.push((f, p));
            }
        }
        let score = score.clamp(0, 100);
        let encore_ouverte = |id: i64| self.ouvertes.iter().any(|o| o.id == id && !o.statut_info);
        // Un signal écarté n'impose jamais le silence : son exception a pu finir, et
        // une surveillance arrêtée puis relancée ce matin peut l'être encore ce soir.
        if let Some(s) = self.signaux.get(&cle).filter(|s| s.alerte != 0) {
            let encore = if s.alerte > 0 {
                // Alerte encore à traiter : même problème, quelle que soit l'ancienneté.
                encore_ouverte(s.alerte) || e.ts - s.dernier <= s.silence.max(6 * HEURE)
            } else {
                // Alerte classée : seule la suite du même fait se tait, pas un autre
                // compte ni une autre adresse.
                let meme = |a: u64, b: &str| a == 0 || a == empreinte(b);
                e.ts - s.dernier <= s.silence && meme(s.compte, &e.compte) && meme(s.ip, &e.ip)
            };
            if encore {
                let s = self.signaux.get_mut(&cle).unwrap();
                s.ajout += e.nombre;
                let monte = s.alerte > 0 && score > s.score;
                if s.alerte > 0 {
                    s.dernier = s.dernier.max(e.ts);
                }
                if monte {
                    s.score = score;
                }
                let (id, alerte) = (s.id, s.alerte);
                if let Some(o) = self.ouvertes.iter_mut().find(|o| o.id == alerte) {
                    o.dernier = o.dernier.max(e.ts);
                }
                // Garder quelques répétitions pour la chronologie, sans tout empiler.
                let s = self.signaux.get_mut(&cle).unwrap();
                let garder = s.alerte > 0 && s.preuves < PREUVES_EN_PLUS;
                if garder {
                    s.preuves += 1;
                    self.lier_preuves(id, d.preuves.last().map(std::slice::from_ref).unwrap_or(&[]))?;
                }
                if monte {
                    self.vider_ajouts()?;
                    let f = facteurs_json(&facteurs);
                    self.base.execute("UPDATE signaux SET score=?2, facteurs=?3 WHERE id=?1", params![id, score, f])?;
                    self.lier_preuves(id, &d.preuves)?;
                    let t = self.paquet.regles[i].tactique;
                    if let Some(o) = self.ouvertes.iter_mut().find(|o| o.id == alerte) {
                        let m = o.tactiques.entry(t as u8).or_insert(score);
                        *m = (*m).max(score);
                        if o.regle == self.paquet.regles[i].id {
                            o.score_principal = o.score_principal.max(score);
                        }
                    }
                    self.reevaluer(alerte, e.ts, maintenant)?;
                }
                return Ok(());
            }
            self.vider_ajouts()?;
            self.signaux.remove(&cle);
        }

        let s = Signal {
            regle: i,
            cle,
            agent: e.agent,
            compte: e.compte.to_string(),
            cible: e.cible.to_string(),
            // Une vague d'adresses différentes n'a pas « une » adresse.
            ip: if d.ips.len() > 1 { String::new() } else { e.ip.to_string() },
            valeurs: valeurs(e, &d),
            d,
            score,
            facteurs,
        };
        let r = &self.paquet.regles[i];
        if let Some(a) = &r.annulation {
            let cle_annulation = Hache::default().ajouter(&r.id).nombre(regles::cle(&a.meme, e) as i64).fin();
            if !self.attente.iter().any(|w| w.signal.cle == cle) {
                self.attente.push(Attente { echeance: e.ts + a.delai, ts: e.ts, cle_annulation, signal: s });
            }
            return Ok(());
        }
        self.retenir(s, maintenant)
    }

    /// Une action inverse est-elle arrivée à temps ?
    fn annuler(&mut self, e: &Evenement) -> rusqlite::Result<()> {
        if self.attente.is_empty() {
            return Ok(());
        }
        let mut k = 0;
        while k < self.attente.len() {
            let w = &self.attente[k];
            let r = &self.paquet.regles[w.signal.regle];
            let annule = r.annulation.as_ref().filter(|a| {
                a.actions.contains(&e.action)
                    && w.signal.agent == e.agent
                    && e.ts >= w.ts
                    // L'extinction de la machine explique tout ce qui s'y arrête.
                    && (e.action == Action::SystemeArrete || Hache::default().ajouter(&r.id).nombre(regles::cle(&a.meme, e) as i64).fin() == w.cle_annulation)
            });
            if let Some(a) = annule {
                let motif = a.texte.clone();
                let w = self.attente.swap_remove(k);
                self.ecarter(w.signal, &motif, 0)?;
            } else {
                k += 1;
            }
        }
        Ok(())
    }

    fn exception_pour(&self, s: &Signal, r: &Regle, ts: i64) -> Option<&Exception> {
        self.exceptions.iter().find(|x| {
            if x.expire.map(|t| t < ts).unwrap_or(false) {
                return false;
            }
            // Une alerte critique ne se masque qu'avec une exception précise.
            if r.toujours && (x.regle.is_none() || (x.compte.is_none() && x.ip.is_none() && x.contient.is_none())) {
                return false;
            }
            x.regle.as_ref().map(|v| *v == r.id).unwrap_or(true)
                && x.agent.map(|a| a == s.agent).unwrap_or(true)
                && x.compte.as_ref().map(|c| c.eq_ignore_ascii_case(&s.compte) || c.eq_ignore_ascii_case(&s.cible)).unwrap_or(true)
                && x.ip.as_ref().map(|i| !s.ip.is_empty() && regles::ip_correspond(&s.ip, i)).unwrap_or(true)
                && x.contient.as_ref().map(|c| s.valeurs.to_string().to_lowercase().contains(&json_nu(c).to_lowercase())).unwrap_or(true)
        })
    }

    /// Garde la trace d'un signal écarté : « Pourquoi n'ai-je pas été prévenu ? »
    fn ecarter(&mut self, s: Signal, motif: &str, exception: i64) -> rusqlite::Result<()> {
        let (cle, agent, dernier) = (s.cle, s.agent, s.d.dernier);
        let silence = self.paquet.regles[s.regle].silence;
        let raison = empreinte(motif);
        match self.signaux.get_mut(&cle).filter(|x| x.alerte == 0 && x.motif == raison && dernier - x.dernier <= silence.max(HEURE)) {
            // Même fait, même raison : compté, sans nouvelle ligne.
            Some(x) => {
                x.ajout += 1;
                x.dernier = x.dernier.max(dernier);
            }
            None => {
                self.vider_ajouts()?;
                let id = self.inserer_signal(&s, None, motif)?;
                self.signaux.insert(cle, SignalOuvert { motif: raison, ..self.ouvrir_signal(&s, id, 0) });
                self.compteur(agent, dernier).ecartes += 1;
            }
        }
        if exception > 0 {
            self.base
                .prepare_cached("UPDATE exceptions SET utilisations=utilisations+1, derniere=?2 WHERE id=?1")?
                .execute(params![exception, dernier])?;
        }
        Ok(())
    }

    fn ouvrir_signal(&self, s: &Signal, id: i64, alerte: i64) -> SignalOuvert {
        SignalOuvert {
            id,
            alerte,
            dernier: s.d.dernier,
            silence: self.paquet.regles[s.regle].silence,
            score: s.score,
            ajout: 0,
            preuves: 0,
            compte: empreinte(&s.compte),
            ip: empreinte(&s.ip),
            motif: 0,
        }
    }

    fn inserer_signal(&mut self, s: &Signal, alerte: Option<i64>, motif: &str) -> rusqlite::Result<i64> {
        let r = &self.paquet.regles[s.regle];
        let id = self
            .base
            .prepare_cached(
                "INSERT INTO signaux(alerte,cree,regle,cle,agent,compte,ip,premier,dernier,nombre,score,facteurs,valeurs,motif)
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)",
            )?
            .insert(params![
                alerte,
                s.d.dernier,
                r.id,
                s.cle as i64,
                s.agent,
                s.compte,
                s.ip,
                s.d.premier,
                s.d.dernier,
                s.d.nombre,
                s.score,
                facteurs_json(&s.facteurs),
                s.valeurs.to_string(),
                motif
            ])?;
        self.lier_preuves(id, &s.d.preuves)?;
        self.compteur(s.agent, s.d.dernier).signaux += 1;
        Ok(id)
    }

    fn lier_preuves(&self, signal: i64, ids: &[i64]) -> rusqlite::Result<()> {
        for e in ids.iter().filter(|e| **e > 0) {
            self.base.prepare_cached("INSERT OR IGNORE INTO preuves(signal,evenement) VALUES(?1,?2)")?.execute([signal, *e])?;
            self.base.prepare_cached("UPDATE evenements SET garde=1 WHERE id=?1 AND garde=0")?.execute([*e])?;
        }
        Ok(())
    }

    // ───────────────────────── Du signal à l'alerte ─────────────────────────

    fn retenir(&mut self, s: Signal, maintenant: i64) -> rusqlite::Result<()> {
        let r = &self.paquet.regles[s.regle];
        if let Some(x) = self.exception_pour(&s, r, s.d.dernier) {
            let motif = match x.genre.as_str() {
                "reponse" => "L'entreprise a déjà confirmé ce comportement.".to_string(),
                "intervention" => format!("Intervention en cours : {}", x.motif),
                _ => format!("Exception : {}", x.motif),
            };
            let id = x.id;
            return self.ecarter(s, &motif, id);
        }
        if s.score < SCORE_MINIMUM {
            let motif = match s.facteurs.iter().filter(|(_, p)| *p < 0).min_by_key(|(_, p)| *p) {
                Some((f, _)) => f.texte().to_string(),
                None => "Trop peu important pour vous déranger.".to_string(),
            };
            return self.ecarter(s, &motif, 0);
        }
        match self.rattacher(&s) {
            Some(k) => self.completer(k, s, maintenant),
            None => self.creer(s, maintenant),
        }
    }

    /// Cherche l'incident en cours auquel ce signal appartient.
    fn rattacher(&self, s: &Signal) -> Option<usize> {
        let r = &self.paquet.regles[s.regle];
        // « root » ou « administrateur » existent partout : les voir deux fois ne relie rien.
        let generique = |c: &str| matches!(c.to_ascii_lowercase().as_str(), "root" | "administrateur" | "administrator" | "admin");
        // De simples essais de mots de passe venus du réseau durent parfois des
        // semaines : ils ne doivent pas aspirer tout ce qui arrive à la machine.
        const ESSAIS: [u8; 2] = [Tactique::MotsDePasse as u8, Tactique::Reconnaissance as u8];
        let essais_seuls = |o: &Ouverte| o.tactiques.keys().all(|t| ESSAIS.contains(t));
        let mut meilleur: Option<(i32, usize)> = None;
        for (k, o) in self.ouvertes.iter().enumerate() {
            let ecart = (s.d.dernier - o.dernier).abs();
            if ecart > 7 * JOUR || (o.statut_info && ecart > FENETRE_INCIDENT) {
                continue;
            }
            let meme_machine = o.machines.contains(&s.agent);
            let meme_ip = (!s.ip.is_empty() && o.ips.contains(&s.ip)) || s.d.ips.iter().any(|i| o.ips.contains(i));
            let commun = |c: &str| !c.is_empty() && !est_compte_systeme(c) && !generique(c) && o.comptes.iter().any(|x| x.eq_ignore_ascii_case(c));
            let meme_compte = commun(&s.compte) || commun(&s.cible);
            let mut lien = meme_ip as i32 * 3 + meme_compte as i32 * 2 + meme_machine as i32;
            // Passé quelques heures, seule la même adresse sur la même machine
            // rattache encore à une alerte restée ouverte. Un compte ne suffit
            // pas : la question sans réponse de lundi cacherait l'attaque de jeudi.
            if ecart > FENETRE_INCIDENT {
                if meme_ip && meme_machine && meilleur.map(|(l, _)| lien > l).unwrap_or(true) {
                    meilleur = Some((lien, k));
                }
                continue;
            }
            let tous_serieux = s.score >= 40 && o.score >= 40;
            let proche = (s.d.dernier - o.dernier).abs() <= 45 * MINUTE;
            // Même machine, étape d'attaque différente, coup sur coup : même histoire.
            // Même étape : seulement si les faits se suivent de près.
            let essai = essais_seuls(o) || ESSAIS.contains(&(r.tactique as u8));
            let autre_etape = !o.tactiques.contains_key(&(r.tactique as u8));
            if meme_machine && lien < 3 && tous_serieux && proche && !essai && (autre_etape || ecart <= 15 * MINUTE) {
                lien = 3;
            }
            // Pendant une attaque reconnue, les petits indices de la même machine en
            // font partie : ils complètent la chronologie du prestataire.
            if meme_machine && lien < 3 && o.niveau == ROUGE && proche && !essai {
                lien = 3;
            }
            if meme_compte && !meme_machine && lien < 3 && tous_serieux && (s.d.dernier - o.dernier).abs() <= HEURE {
                lien = 3;
            }
            if lien >= 3 && meilleur.map(|(l, _)| lien > l).unwrap_or(true) {
                meilleur = Some((lien, k));
            }
        }
        meilleur.map(|(_, k)| k)
    }

    fn creer(&mut self, s: Signal, maintenant: i64) -> rusqlite::Result<()> {
        let r = &self.paquet.regles[s.regle];
        let niveau = self.reglages.niveau(s.score);
        let mut comptes = vec![];
        let mut ips = vec![];
        ajouter_entites(&s, &mut comptes, &mut ips);
        let statut = if niveau == VERT { "info" } else { "nouvelle" };
        let titre = crate::traduction::titre(&r.fiche.titre, &s.valeurs);
        let id = self
            .base
            .prepare_cached(
                "INSERT INTO alertes(cree,maj,premier,dernier,niveau,score,statut,regle,tactiques,titre,machines,comptes,ips)
                 VALUES(?1,?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
            )?
            .insert(params![
                maintenant,
                s.d.premier,
                s.d.dernier,
                niveau,
                s.score,
                statut,
                r.id,
                r.tactique.bit(),
                titre,
                json!([s.agent]).to_string(),
                json!(comptes).to_string(),
                json!(ips).to_string()
            ])?;
        let sid = self.inserer_signal(&s, Some(id), "")?;
        self.base.execute("UPDATE alertes SET signal=?2 WHERE id=?1", [id, sid])?;
        let r = &self.paquet.regles[s.regle];
        self.signaux.insert(s.cle, self.ouvrir_signal(&s, sid, id));
        self.ouvertes.push(Ouverte {
            id,
            dernier: s.d.dernier,
            niveau,
            score: s.score,
            score_principal: s.score,
            regle: r.id.clone(),
            statut_info: niveau == VERT,
            tactiques: HashMap::from([(r.tactique as u8, s.score)]),
            machines: vec![s.agent],
            comptes,
            ips,
            prevenue: maintenant,
        });
        if niveau > VERT {
            self.compteur(s.agent, s.d.dernier).alertes += 1;
            self.prevenir(id, VERT, niveau, maintenant)?;
        }
        Ok(())
    }

    fn completer(&mut self, k: usize, s: Signal, maintenant: i64) -> rusqlite::Result<()> {
        let id = self.ouvertes[k].id;
        let sid = self.inserer_signal(&s, Some(id), "")?;
        let r = &self.paquet.regles[s.regle];
        self.signaux.insert(s.cle, self.ouvrir_signal(&s, sid, id));
        let (t, rid) = (r.tactique as u8, r.id.clone());
        let titre = crate::traduction::titre(&r.fiche.titre, &s.valeurs);
        let o = &mut self.ouvertes[k];
        o.dernier = o.dernier.max(s.d.dernier);
        if !o.machines.contains(&s.agent) {
            o.machines.push(s.agent);
        }
        ajouter_entites(&s, &mut o.comptes, &mut o.ips);
        let m = o.tactiques.entry(t).or_insert(s.score);
        *m = (*m).max(s.score);
        // Le signal le plus grave donne son texte à l'alerte.
        let avant = o.niveau;
        let change = s.score > o.score_principal && !o.regle.starts_with("NX-COR");
        if change {
            o.score_principal = s.score;
            o.regle = rid.clone();
            self.base.execute("UPDATE alertes SET regle=?2, signal=?3, titre=?4 WHERE id=?1", params![id, rid, sid, titre])?;
        }
        let o = &self.ouvertes[k];
        self.base.prepare_cached("UPDATE alertes SET machines=?2, comptes=?3, ips=?4 WHERE id=?1")?.execute(params![
            id,
            json!(o.machines).to_string(),
            json!(o.comptes).to_string(),
            json!(o.ips).to_string()
        ])?;
        self.reevaluer(id, s.d.dernier, maintenant)?;
        // La question a changé depuis le dernier e-mail : la reposer.
        if change && avant == ORANGE && self.ouvertes[k].niveau == ORANGE && maintenant - self.ouvertes[k].prevenue > 30 * MINUTE {
            self.prevenir(id, VERT, ORANGE, maintenant)?;
        }
        Ok(())
    }

    /// Recalcule la gravité d'une alerte à partir de tous ses signaux.
    fn reevaluer(&mut self, id: i64, ts: i64, maintenant: i64) -> rusqlite::Result<()> {
        let Some(k) = self.ouvertes.iter().position(|o| o.id == id) else { return Ok(()) };
        let sensibilite = self.reglages.sensibilite;
        let o = &mut self.ouvertes[k];
        let fortes = o.tactiques.values().filter(|s| **s >= 40).count() as i32;
        let faibles = o.tactiques.values().filter(|s| (28..40).contains(*s)).count() as i32;
        let base_score = o.tactiques.values().copied().max().unwrap_or(o.score);
        // Plusieurs étapes d'attaque différentes : bien plus inquiétant que la somme.
        let mut score = base_score + 10 * (fortes - 1).max(0) + if fortes > 0 { 4 * faibles } else { 5 * (faibles - 1).max(0) };
        // Des informations vertes ne deviennent une question que si elles
        // racontent au moins trois étapes différentes.
        if fortes == 0 && faibles < 3 {
            score = score.min(39 + sensibilite);
        }
        // « Entrée » = quelqu'un est réellement entré. De simples essais ratés ne
        // suffisent pas, sinon tout serveur exposé à Internet finirait en rouge.
        let entree = o.tactiques.get(&(Tactique::Acces as u8)).map(|s| *s >= 40).unwrap_or(false);
        let suite = [Tactique::Persistance, Tactique::Privileges, Tactique::Dissimulation, Tactique::Impact]
            .iter()
            .filter(|t| o.tactiques.get(&(**t as u8)).map(|s| *s >= 40).unwrap_or(false))
            .count();
        let mut scenario = None;
        if fortes >= 3 || (entree && suite >= 1 && base_score >= 60) {
            score = score.max(88);
            scenario = Some("NX-COR-01");
        }
        if o.machines.len() >= 3 && fortes > 0 {
            score = score.max(82);
            scenario = scenario.or(Some("NX-COR-02"));
        }
        let score = score.clamp(0, 100);
        let ancien = o.niveau;
        o.score = o.score.max(score);
        o.niveau = o.niveau.max(self.reglages.niveau(o.score));
        o.dernier = o.dernier.max(ts);
        let (niveau, score) = (o.niveau, o.score);
        let masque: u16 = o.tactiques.keys().map(|t| 1u16 << t).sum();
        let devient_alerte = o.statut_info && niveau > VERT;
        if devient_alerte {
            o.statut_info = false;
        }
        self.base
            .prepare_cached("UPDATE alertes SET maj=?2, dernier=MAX(dernier,?3), niveau=?4, score=?5, tactiques=?6 WHERE id=?1")?
            .execute(params![id, maintenant, ts, niveau, score, masque])?;
        if devient_alerte {
            self.base.execute("UPDATE alertes SET statut='nouvelle' WHERE id=?1 AND statut='info'", [id])?;
            let m = self.ouvertes[k].machines[0];
            self.compteur(m, ts).alertes += 1;
        }
        if let Some(sc) = scenario {
            if self.ouvertes[k].regle != sc && self.paquet.trouver(sc).is_some() && !self.ouvertes[k].regle.starts_with("NX-COR") {
                let machines: Vec<String> = self.ouvertes[k].machines.iter().filter_map(|m| self.agents.get(m)).map(|a| a.nom.clone()).collect();
                let etapes: Vec<&str> = {
                    let mut t: Vec<Tactique> = Tactique::TOUTES.iter().copied().filter(|t| self.ouvertes[k].tactiques.contains_key(&(*t as u8))).collect();
                    t.sort();
                    t.iter().map(|t| t.texte()).collect()
                };
                let v = json!({
                    "machine": machines.first().cloned().unwrap_or_default(), "machines": machines.join(", "),
                    "nombre": self.ouvertes[k].machines.len(), "etapes": etapes.join(", ").to_lowercase(),
                    "compte": self.ouvertes[k].comptes.first().cloned().unwrap_or_default(),
                    "ip": self.ouvertes[k].ips.first().cloned().unwrap_or_default(), "ts": ts,
                });
                let r = self.paquet.trouver(sc).unwrap();
                let titre = crate::traduction::titre(&r.fiche.titre, &v);
                self.base.execute("UPDATE alertes SET regle=?2, titre=?3 WHERE id=?1", params![id, sc, titre])?;
                self.base.execute(
                    "INSERT INTO suivi(alerte,ts,auteur,genre,texte) VALUES(?1,?2,'Nexlog','scenario',?3)",
                    params![id, maintenant, v.to_string()],
                )?;
                self.ouvertes[k].regle = sc.to_string();
            }
        }
        if niveau > ancien {
            self.prevenir(id, ancien, niveau, maintenant)?;
        }
        Ok(())
    }

    // ───────────────────────── Escalade ─────────────────────────

    /// Décide qui est prévenu, selon la gravité seule.
    fn prevenir(&mut self, id: i64, ancien: i64, niveau: i64, maintenant: i64) -> rusqlite::Result<()> {
        let (e, p) = (self.reglages.courriel_entreprise.clone(), self.reglages.courriel_prestataire.clone());
        if let Some(o) = self.ouvertes.iter_mut().find(|o| o.id == id) {
            o.prevenue = maintenant;
        }
        let mut poster = |genre: &str, dest: &str, quand: i64| -> rusqlite::Result<()> {
            if !dest.is_empty() {
                self.base.execute(
                    "INSERT INTO courriels(alerte,genre,destinataire,pas_avant,cree) VALUES(?1,?2,?3,?4,?5)",
                    params![id, genre, dest, quand, maintenant],
                )?;
                self.courrier = true;
            }
            Ok(())
        };
        if niveau == ROUGE {
            poster("consigne", &e, maintenant)?;
            poster("dossier", &p, maintenant)?;
            // La question en attente n'a plus de sens.
            self.base.execute("DELETE FROM courriels WHERE alerte=?1 AND genre='question' AND envoye IS NULL", [id])?;
            self.base.execute("UPDATE alertes SET escalade=COALESCE(escalade,?2) WHERE id=?1", [id, maintenant])?;
        } else if niveau == ORANGE && ancien < ORANGE {
            if e.is_empty() {
                poster("dossier", &p, maintenant + DELAI_QUESTION)?;
                self.base.execute("UPDATE alertes SET escalade=COALESCE(escalade,?2) WHERE id=?1", [id, maintenant])?;
            } else {
                poster("question", &e, maintenant + DELAI_QUESTION)?;
            }
        }
        Ok(())
    }

    // ───────────────────────── Tâches régulières ─────────────────────────

    /// À appeler toutes les quelques secondes, dans une transaction.
    pub fn tic(&mut self, maintenant: i64) -> rusqlite::Result<()> {
        // Signaux dont l'annulation n'est pas venue.
        let mut k = 0;
        while k < self.attente.len() {
            if self.attente[k].echeance <= maintenant {
                let w = self.attente.swap_remove(k);
                self.retenir(w.signal, maintenant)?;
            } else {
                k += 1;
            }
        }
        self.surveiller_silences(maintenant)?;
        self.escalader(maintenant)?;
        self.vider_ajouts()?;
        self.vider_stats()?;
        self.etats.nettoyer(&self.paquet.regles, maintenant - MINUTE);
        self.jumeaux.retain(|_, (t, _)| maintenant - *t < 5 * MINUTE);
        self.signaux.retain(|_, s| s.alerte > 0 || maintenant - s.dernier < s.silence);
        // Une alerte ouverte reste suivie ; une simple information s'oublie.
        self.ouvertes.retain(|o| !o.statut_info || maintenant - o.dernier < FENETRE_INCIDENT);
        let avant = self.exceptions.len();
        self.exceptions.retain(|x| x.expire.map(|t| t > maintenant).unwrap_or(true));
        if self.exceptions.len() < avant {
            self.signaux.retain(|_, s| s.alerte != 0);
        }
        Ok(())
    }

    fn surveiller_silences(&mut self, maintenant: i64) -> rusqlite::Result<()> {
        let muets: Vec<(i64, i64)> = self
            .agents
            .iter()
            .filter(|(id, a)| {
                if a.muet || !a.arret.is_empty() || maintenant - a.vu < self.reglages.silence {
                    return false;
                }
                // Un poste éteint ou en veille n'est pas une anomalie, sauf s'il se
                // tait alors qu'une alerte le concerne.
                a.serveur || self.ouvertes.iter().any(|o| o.niveau >= ORANGE && o.machines.contains(id) && maintenant - o.dernier < JOUR)
            })
            .map(|(id, a)| (*id, a.vu))
            .collect();
        for (id, vu) in muets {
            if let Some(a) = self.agents.get_mut(&id) {
                a.muet = true;
            }
            self.base.execute("UPDATE agents SET muet=1 WHERE id=?1", [id])?;
            let b = EvenementBrut::nouveau(Source::Serveur, maintenant)
                .origine("muet")
                .champ("motif", format!("aucune nouvelle depuis {}", horloge::duree(maintenant - vu)));
            self.evenement(id, b, maintenant)?;
        }
        Ok(())
    }

    /// Une question restée sans réponse part chez le prestataire.
    fn escalader(&mut self, maintenant: i64) -> rusqlite::Result<()> {
        let p = self.reglages.courriel_prestataire.clone();
        let limite = maintenant - self.reglages.escalade;
        let ids: Vec<i64> = {
            let mut r = self.base.prepare_cached(
                "SELECT id FROM alertes WHERE statut='nouvelle' AND niveau=1 AND reponse='' AND escalade IS NULL AND cree<?1 LIMIT 50",
            )?;
            let v = r.query_map([limite], |l| l.get(0))?.collect::<Result<_, _>>()?;
            v
        };
        for id in ids {
            self.base.execute("UPDATE alertes SET escalade=?2 WHERE id=?1", [id, maintenant])?;
            self.base.execute(
                "INSERT INTO suivi(alerte,ts,auteur,genre,texte) VALUES(?1,?2,'Nexlog','escalade',?3)",
                params![id, maintenant, format!("Pas de réponse depuis {} : dossier transmis au prestataire.", horloge::duree(self.reglages.escalade))],
            )?;
            if !p.is_empty() {
                self.base.execute(
                    "INSERT INTO courriels(alerte,genre,destinataire,pas_avant,cree) VALUES(?1,'dossier',?2,?3,?3)",
                    params![id, p, maintenant],
                )?;
                self.courrier = true;
            }
        }
        Ok(())
    }

    /// Écrit en une fois les répétitions comptées en mémoire.
    pub fn vider_ajouts(&mut self) -> rusqlite::Result<()> {
        for s in self.signaux.values_mut().filter(|s| s.ajout > 0) {
            self.base
                .prepare_cached("UPDATE signaux SET nombre=nombre+?2, dernier=MAX(dernier,?3) WHERE id=?1")?
                .execute(params![s.id, s.ajout, s.dernier])?;
            if s.alerte > 0 {
                self.base
                    .prepare_cached("UPDATE alertes SET dernier=MAX(dernier,?2), maj=MAX(maj,?2) WHERE id=?1")?
                    .execute([s.alerte, s.dernier])?;
            }
            s.ajout = 0;
        }
        Ok(())
    }

    pub fn vider_stats(&mut self) -> rusqlite::Result<()> {
        for ((heure, agent), c) in self.stats.drain() {
            self.base
                .prepare_cached(
                    "INSERT INTO stats(heure,agent,recus,utiles,signaux,ecartes,alertes) VALUES(?1,?2,?3,?4,?5,?6,?7)
                     ON CONFLICT(heure,agent) DO UPDATE SET recus=recus+excluded.recus, utiles=utiles+excluded.utiles,
                     signaux=signaux+excluded.signaux, ecartes=ecartes+excluded.ecartes, alertes=alertes+excluded.alertes",
                )?
                .execute(params![heure, agent, c.recus, c.utiles, c.signaux, c.ecartes, c.alertes])?;
        }
        Ok(())
    }

    /// Retient comme normal ce qui a déclenché une alerte, après confirmation humaine.
    pub fn confirmer_habitudes(&mut self, alerte: i64) -> rusqlite::Result<()> {
        let lignes: Vec<(i64, i64, u8, u32, String, String)> = {
            let mut r = self.base.prepare(
                "SELECT e.ts,e.agent,e.source,e.code,e.origine,e.brut FROM evenements e JOIN preuves p ON p.evenement=e.id
                 JOIN signaux s ON s.id=p.signal WHERE s.alerte=?1",
            )?;
            let v = r.query_map([alerte], |l| Ok((l.get(0)?, l.get(1)?, l.get(2)?, l.get(3)?, l.get(4)?, l.get(5)?)))?.collect::<Result<_, _>>()?;
            v
        };
        for (ts, agent, source, code, origine, brut) in lignes {
            let Some(a) = self.agents.get(&agent) else { continue };
            let b = relire_brut(ts, source, code, &origine, &brut);
            let src = b.source;
            let mut e = Evenement::depuis(b, agent, &a.nom);
            normaliser::normaliser(&mut e, src);
            self.habitudes.apprendre(&self.base, &e, true, false)?;
        }
        Ok(())
    }
}

/// Reconstitue un événement brut à partir de sa ligne en base.
pub fn relire_brut<'a>(ts: i64, source: u8, code: u32, origine: &'a str, brut: &'a str) -> EvenementBrut<'a> {
    let mut b = EvenementBrut::nouveau(Source::depuis(source as i64), ts).origine(origine).code(code);
    if brut.starts_with('{') {
        if let Ok(d) = serde_json::from_str(brut) {
            b.donnees = d;
            return b;
        }
    }
    b.message = brut.into();
    b
}

fn json_nu(s: &str) -> String {
    let j = serde_json::to_string(s).unwrap_or_default();
    j.trim_matches('"').to_string()
}

fn facteurs_json(f: &[(Facteur, i32)]) -> String {
    json!(f.iter().map(|(f, p)| json!([f.cle(), p])).collect::<Vec<_>>()).to_string()
}

fn ajouter_entites(s: &Signal, comptes: &mut Vec<String>, ips: &mut Vec<String>) {
    let noter = |l: &mut Vec<String>, v: &str| {
        if !v.is_empty() && l.len() < 12 && !l.iter().any(|x| x.eq_ignore_ascii_case(v)) {
            l.push(v.to_string());
        }
    };
    // Une liste de noms essayés au hasard ne désigne personne.
    if s.d.comptes.len() > 2 {
        for i in s.d.ips.iter().map(|c| c.as_str()) {
            noter(ips, i);
        }
        return;
    }
    for c in s.d.comptes.iter().map(|c| c.as_str()).chain([s.compte.as_str(), s.cible.as_str()]) {
        if !est_compte_systeme(c) {
            noter(comptes, c);
        }
    }
    for i in s.d.ips.iter().map(|c| c.as_str()).chain([s.ip.as_str()]) {
        noter(ips, i);
    }
}

/// Une seule ligne, de longueur bornée : ces textes viennent des journaux, et donc
/// parfois du pirate. Un nom de compte ne doit pas pouvoir écrire tout un message.
fn court(s: &str, n: usize) -> String {
    let mut r = String::with_capacity(s.len().min(n * 2));
    for (i, c) in s.chars().enumerate() {
        if i == n {
            r.push('…');
            break;
        }
        r.push(if c.is_control() { ' ' } else { c });
    }
    r
}

/// Tout ce qui peut compléter un texte de fiche.
fn valeurs(e: &Evenement, d: &Declenchement) -> Value {
    let mut m = serde_json::Map::new();
    let mut mettre = |c: &str, v: String| {
        if !v.is_empty() {
            m.insert(c.into(), Value::String(v));
        }
    };
    mettre("machine", e.machine.to_string());
    mettre("compte", if est_compte_systeme(&e.compte) { String::new() } else { court(&e.compte, 60) });
    mettre("cible", court(&e.cible, 60));
    mettre("ip", if d.ips.len() > 1 { String::new() } else { e.ip.to_string() });
    mettre("ips", d.ips.join(", "));
    mettre("comptes", court(&d.comptes.join(", "), 300));
    mettre("mode", e.mode.nom().to_string());
    mettre("processus", court(&e.processus, 100));
    mettre("commande", court(&e.commande, 400));
    mettre("parent", court(&e.parent, 200));
    mettre("fichier", court(&e.fichier, 300));
    mettre("service", court(&e.service, 100));
    mettre("groupe", court(&e.groupe, 100));
    mettre("motif", court(&e.motif, 200));
    mettre("appareil", court(&e.appareil, 100));
    mettre("menace", court(&e.menace, 120));
    m.insert("nombre".into(), json!(d.nombre));
    m.insert("distincts".into(), json!(d.distincts));
    m.insert("nb_ips".into(), json!(d.ips.len()));
    m.insert("premier".into(), json!(d.premier));
    m.insert("ts".into(), json!(d.dernier));
    Value::Object(m)
}

/// Enregistre une machine (nouvelle, ou réinstallée : même identifiant matériel).
#[allow(clippy::too_many_arguments)]
pub fn enregistrer_agent(
    c: &Connection,
    machine: &str,
    etat: &nexlog_commun::EtatAgent,
    ip: &str,
    empreinte: &str,
    expire: i64,
    maintenant: i64,
) -> rusqlite::Result<i64> {
    // Deux machines virtuelles clonées partagent le même identifiant matériel. Un
    // autre nom, alors que la première parle encore : ce sont bien deux machines.
    let jumelle = format!("{machine}/{}", etat.nom.to_lowercase());
    let connu: Option<i64> = c
        .query_row(
            "SELECT id FROM agents WHERE machine=?1 OR (machine=?2 AND (retire=1 OR LOWER(nom)=LOWER(?3) OR vu<?4)) ORDER BY machine=?1 DESC LIMIT 1",
            params![jumelle, machine, etat.nom, maintenant - 2 * JOUR],
            |l| l.get(0),
        )
        .optional()?;
    let prise: bool = connu.is_none() && c.query_row("SELECT EXISTS(SELECT 1 FROM agents WHERE machine=?1)", [machine], |l| l.get(0))?;
    let machine = if prise { jumelle.as_str() } else { machine };
    let role = if etat.role == "serveur" { "serveur" } else { "poste" };
    match connu {
        Some(id) => {
            c.execute(
                "UPDATE agents SET nom=?2, os=?3, systeme=?4, arch=?5, version=?6, ip=?7, empreinte=?8, cert_expire=?9, vu=?10, installe=?10, retire=0, arret='', muet=0 WHERE id=?1",
                params![id, etat.nom, etat.os, etat.systeme, etat.arch, etat.version, ip, empreinte, expire, maintenant],
            )?;
            Ok(id)
        }
        None => {
            c.execute(
                "INSERT INTO agents(machine,nom,os,systeme,arch,role,version,ip,empreinte,cert_expire,cree,vu,installe) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?11,?11)",
                params![machine, etat.nom, etat.os, etat.systeme, etat.arch, role, etat.version, ip, empreinte, expire, maintenant],
            )?;
            Ok(c.last_insert_rowid())
        }
    }
}

#[cfg(test)]
mod essais;
