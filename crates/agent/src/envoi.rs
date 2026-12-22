//! Boucle principale : rassemble les événements, les envoie, puis seulement
//! avance la position de lecture.
//!
//! Mémoire bornée : quand le serveur ne répond plus, la file se remplit et les
//! lectures se mettent en pause d'elles-mêmes. Le journal du système garde la suite.

use crate::etat::{Element, Marque, Positions};
use crate::liaison::{Echec, Liaison};
use crate::{info, machine, souci};
use nexlog_commun::{compresser, maintenant_ms, EtatSource, EvenementBrut, Lot, ReponseLot, Source, PROTOCOLE};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

const LOT: usize = 500;
/// Délai pour regrouper une rafale : une alerte reste quasi immédiate.
const REGROUPER: Duration = Duration::from_millis(1500);
const ENREGISTRER: Duration = Duration::from_secs(10);
/// La description complète de la machine part toutes les 5 minutes.
const DESCRIPTION: Duration = Duration::from_secs(300);

struct Envoi {
    liaison: Liaison,
    positions: Positions,
    sources: Vec<EtatSource>,
    lot: Vec<EvenementBrut<'static>>,
    marques: Vec<Marque>,
    demarre: i64,
    battement: Duration,
    modifie: bool,
    enregistre: Instant,
    decrit: Option<Instant>,
    integrite: bool,
}

/// `arret` reçoit vrai si toute la machine s'éteint, faux si seul le service s'arrête.
pub fn tourner(liaison: Liaison, positions: Positions, integrite: bool, rx: Receiver<Element>, arret: Receiver<bool>) -> Result<(), String> {
    let mut e = Envoi {
        liaison,
        positions,
        sources: vec![],
        lot: vec![interne("demarrage")],
        marques: vec![],
        demarre: maintenant_ms(),
        battement: Duration::from_secs(60),
        modifie: false,
        enregistre: Instant::now(),
        decrit: None,
        integrite,
    };
    loop {
        e.remplir(&rx)?;
        if let Ok(machine) = arret.try_recv() {
            return e.terminer(machine);
        }
        let mut essai = 0u32;
        let mut derniere = String::new();
        while let Err(x) = e.transmettre() {
            // 1 s, 2 s, 4 s… jusqu'à 1 minute, avec un peu de hasard pour que toutes
            // les machines ne reviennent pas au même instant.
            let base = (1000u64 << essai.min(6)).min(60_000);
            let attente = base * (80 + maintenant_ms() as u64 % 41) / 100;
            essai += 1;
            let m = x.to_string();
            if m != derniere {
                souci!("envoi impossible, nouvel essai plus tard : {m}");
                derniere = m;
            }
            if let Ok(machine) = arret.recv_timeout(Duration::from_millis(attente)) {
                return e.terminer(machine);
            }
        }
        if essai > 0 {
            info!("liaison rétablie après {essai} essai(s)");
        }
        if e.modifie && e.enregistre.elapsed() >= ENREGISTRER {
            e.enregistrer();
        }
    }
}

/// Événement propre à l'agent. Son numéro est l'heure : jamais deux fois le même.
fn interne(quoi: &'static str) -> EvenementBrut<'static> {
    let t = maintenant_ms();
    EvenementBrut::nouveau(Source::Agent, t).origine(quoi).position("agent", t as u64)
}

impl Envoi {
    /// Attend le premier événement (ou l'heure du battement), puis la fin de la rafale.
    fn remplir(&mut self, rx: &Receiver<Element>) -> Result<(), String> {
        let mut fin = Instant::now() + if self.lot.is_empty() { self.battement } else { REGROUPER };
        while self.lot.len() < LOT {
            match rx.recv_timeout(fin.saturating_duration_since(Instant::now())) {
                Ok(Element::Evenement(ev, m)) => {
                    if self.lot.is_empty() {
                        fin = Instant::now() + REGROUPER;
                    }
                    self.lot.push(ev);
                    self.marques.push(m);
                }
                Ok(Element::Avance(m)) => {
                    if self.lot.is_empty() {
                        self.positions.avancer(m);
                        self.modifie = true;
                    } else {
                        // Rester derrière les événements pas encore arrivés.
                        self.marques.push(m);
                    }
                }
                Ok(Element::Source(s)) => {
                    match self.sources.iter_mut().find(|x| x.nom == s.nom) {
                        Some(x) => *x = s,
                        None => self.sources.push(s),
                    }
                    self.decrit = None;
                }
                Ok(Element::Reveil) | Err(RecvTimeoutError::Timeout) => return Ok(()),
                Err(RecvTimeoutError::Disconnected) => return Err("toutes les lectures se sont arrêtées".into()),
            }
        }
        Ok(())
    }

    /// Envoie le lot en attente et avance la position. Un lot vide sert de battement.
    fn transmettre(&mut self) -> Result<(), Echec> {
        let r = match self.envoyer(None) {
            Err(Echec::Refus(400, m)) => {
                // Le serveur ne peut pas lire ce lot. Isoler l'événement fautif
                // plutôt que de rester bloqué dessus pour toujours.
                souci!("lot refusé par le serveur : {m}");
                let tous = std::mem::take(&mut self.lot);
                for ev in tous {
                    self.lot = vec![ev];
                    match self.envoyer(None) {
                        Ok(_) => {}
                        Err(Echec::Refus(400, m)) => souci!("événement abandonné : {m}"),
                        Err(x) => return Err(x),
                    }
                }
                ReponseLot::default()
            }
            r => r?,
        };
        self.lot.clear();
        self.valider();
        if r.battement >= 10 {
            self.battement = Duration::from_secs(r.battement as u64);
        }
        if r.renouveler {
            match self.liaison.renouveler() {
                Ok(()) => info!("certificat renouvelé"),
                Err(m) => souci!("renouvellement du certificat remis à plus tard : {m}"),
            }
        }
        Ok(())
    }

    fn valider(&mut self) {
        for m in self.marques.drain(..) {
            self.positions.avancer(m);
            self.modifie = true;
        }
    }

    fn enregistrer(&mut self) {
        match self.positions.enregistrer() {
            Ok(()) => self.modifie = false,
            Err(x) => souci!("position non enregistrée : {x}"),
        }
        self.enregistre = Instant::now();
    }

    /// Une seule tentative : ne pas retarder l'extinction de la machine.
    fn terminer(mut self, machine: bool) -> Result<(), String> {
        if !machine && self.integrite {
            // Ce qui est déjà dans le lot compte comme vu, pour ne pas le redire.
            let mut vues = self.positions.clone();
            self.marques.iter().for_each(|m| vues.avancer(m.clone()));
            for e in crate::integrite::dernier_regard(&vues) {
                match e {
                    Element::Evenement(ev, m) => {
                        self.lot.push(ev);
                        self.marques.push(m);
                    }
                    Element::Avance(m) => self.marques.push(m),
                    _ => {}
                }
            }
        }
        self.lot.push(interne(if machine { "arret_machine" } else { "arret_service" }));
        if self.envoyer(Some(if machine { "machine" } else { "service" })).is_ok() {
            self.valider();
        }
        self.enregistrer();
        self.liaison.fermer();
        Ok(())
    }

    fn envoyer(&mut self, arret: Option<&str>) -> Result<ReponseLot, Echec> {
        let decrire = arret.is_some() || self.decrit.map(|d| d.elapsed() >= DESCRIPTION).unwrap_or(true);
        let etat = decrire.then(|| {
            let mut x = machine::decrire(self.demarre);
            x.sources = self.sources.clone();
            x.arret = arret.map(String::from);
            x
        });
        let l = Lot { v: PROTOCOLE, envoye: maintenant_ms(), etat, ev: std::mem::take(&mut self.lot) };
        let j = serde_json::to_vec(&l);
        self.lot = l.ev;
        let r = self.liaison.poster("/agent/v1/lot", "application/gzip", &compresser(&j.map_err(|e| Echec::Passager(e.to_string()))?))?;
        if decrire {
            self.decrit = Some(Instant::now());
        }
        serde_json::from_slice(&r).map_err(|e| Echec::Passager(format!("réponse illisible : {e}")))
    }
}
