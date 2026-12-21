//! Où l'agent en est de sa lecture. Il n'enregistre aucun événement lui-même :
//! le journal du système sert de réserve, et la position n'avance qu'une fois
//! l'événement écrit par le serveur.

use crate::config;
use nexlog_commun::EvenementBrut;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Position à retenir quand un événement est bien arrivé.
#[derive(Clone, Debug, Default)]
pub enum Marque {
    #[default]
    Aucune,
    /// Repère du journal système Linux.
    #[cfg_attr(windows, allow(dead_code))]
    Journal(String),
    /// Fichier suivi : identifiant (inode) et octet atteint.
    #[cfg_attr(windows, allow(dead_code))]
    Fichier(String, u64, u64),
    /// Canal Windows : numéro du dernier événement.
    #[cfg_attr(not(windows), allow(dead_code))]
    Canal(String, u64),
    /// Nouvelle référence pour un élément contrôlé (intégrité). `None` : disparu.
    Reference(String, Option<String>),
}

#[derive(Debug)]
pub enum Element {
    Evenement(EvenementBrut<'static>, Marque),
    /// Lu mais sans intérêt : permet d'avancer la position malgré tout.
    Avance(Marque),
    /// État d'une source, pour la page « Machines ».
    Source(nexlog_commun::EtatSource),
    /// Rien à transmettre : réveille l'envoi pour qu'il constate l'arrêt demandé.
    Reveil,
}

#[derive(Serialize, Deserialize, Default, Clone, Debug, PartialEq)]
#[serde(default)]
pub struct Positions {
    pub journal: String,
    pub fichiers: BTreeMap<String, (u64, u64)>,
    pub canaux: BTreeMap<String, u64>,
    /// Références du contrôle d'intégrité.
    pub references: BTreeMap<String, String>,
}

impl Positions {
    pub fn charger() -> Positions {
        std::fs::read(config::dossier().join("positions.json")).ok().and_then(|t| serde_json::from_slice(&t).ok()).unwrap_or_default()
    }
    pub fn enregistrer(&self) -> std::io::Result<()> {
        config::ecrire("positions.json", &serde_json::to_vec(self).unwrap_or_default(), false)
    }
    pub fn avancer(&mut self, m: Marque) {
        match m {
            Marque::Aucune => {}
            Marque::Journal(c) => self.journal = c,
            Marque::Fichier(f, i, o) => {
                self.fichiers.insert(f, (i, o));
            }
            Marque::Canal(c, n) => {
                let x = self.canaux.entry(c).or_default();
                *x = (*x).max(n);
            }
            Marque::Reference(c, Some(v)) => {
                self.references.insert(c, v);
            }
            Marque::Reference(c, None) => {
                self.references.remove(&c);
            }
        }
    }
}
