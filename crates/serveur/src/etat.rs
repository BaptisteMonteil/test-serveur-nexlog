//! Ce que partagent les différentes parties du serveur.

use crate::base::{self, Usage};
use crate::config::Config;
use crate::pki::Pki;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use nexlog_commun::{EvenementBrut, ReponseLot, Source};
use rusqlite::Connection;
use std::collections::HashMap;
use std::sync::mpsc::SyncSender;
use std::sync::{Arc, Mutex, RwLock};
use tokio::sync::oneshot;

/// Identifiant matériel réservé à la console elle-même, qui se surveille aussi.
pub const MACHINE_CONSOLE: &str = "nexlog-console";

pub enum EchecLot {
    /// Le contenu est invalide : inutile de le renvoyer tel quel.
    Illisible(String),
    /// Le serveur n'a pas pu l'enregistrer : l'agent doit réessayer.
    Temporaire,
}

/// Messages adressés au fil du moteur, seul à écrire les événements.
pub enum Message {
    Lot { agent: i64, ip: String, corps: Vec<u8>, rep: oneshot::Sender<Result<ReponseLot, EchecLot>> },
    /// Fait survenu dans la console (connexion refusée…), traité comme un événement.
    Interne { origine: &'static str, champs: Vec<(&'static str, String)> },
    /// L'interface a changé un réglage, une exception, un statut…
    Recharger(Option<oneshot::Sender<()>>),
    /// Une alerte est confirmée comme normale : retenir l'habitude.
    Confirmer(i64, oneshot::Sender<()>),
    Arret(oneshot::Sender<()>),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AgentConnu {
    pub id: i64,
    pub expire: i64,
    /// Certificat renouvelé dont c'est peut-être la première utilisation.
    pub suivante: bool,
}

pub struct Etat {
    pub config: Config,
    pub pki: Pki,
    pub moteur: SyncSender<Message>,
    /// Réveille l'envoi des courriels.
    pub courrier: SyncSender<()>,
    /// Empreinte de certificat → agent.
    pub agents: RwLock<HashMap<String, AgentConnu>>,
    /// Tentatives récentes par adresse (connexion à la console, enrôlement).
    pub tentatives: Mutex<HashMap<String, Vec<i64>>>,
    connexions: Mutex<Vec<Connection>>,
}

/// Erreur renvoyée à l'interface, avec une phrase affichable telle quelle.
#[derive(Debug)]
pub struct Echec(pub StatusCode, pub String);

impl Echec {
    pub fn refus(m: impl Into<String>) -> Echec {
        Echec(StatusCode::BAD_REQUEST, m.into())
    }
    pub fn absent() -> Echec {
        Echec(StatusCode::NOT_FOUND, "Cet élément n'existe pas ou plus.".into())
    }
    pub fn interne() -> Echec {
        Echec(StatusCode::INTERNAL_SERVER_ERROR, "Le serveur a rencontré une erreur. Réessayez dans un instant.".into())
    }
}
impl From<rusqlite::Error> for Echec {
    fn from(e: rusqlite::Error) -> Self {
        match e {
            rusqlite::Error::QueryReturnedNoRows => Echec::absent(),
            rusqlite::Error::SqliteFailure(f, _) if f.code == rusqlite::ErrorCode::OperationInterrupted => {
                Echec::refus("La recherche est trop longue. Choisissez une période plus courte ou une machine précise.")
            }
            e => {
                eprintln!("<3>base de données : {e}");
                Echec::interne()
            }
        }
    }
}
impl IntoResponse for Echec {
    fn into_response(self) -> Response {
        (self.0, axum::Json(serde_json::json!({ "erreur": self.1 }))).into_response()
    }
}

impl Etat {
    pub fn nouveau(config: Config, pki: Pki, moteur: SyncSender<Message>, courrier: SyncSender<()>) -> rusqlite::Result<Etat> {
        let e = Etat {
            config,
            pki,
            moteur,
            courrier,
            agents: RwLock::default(),
            tentatives: Mutex::default(),
            connexions: Mutex::default(),
        };
        let c = e.connexion()?;
        e.relire_agents(&c)?;
        e.rendre(c);
        Ok(e)
    }

    fn connexion(&self) -> rusqlite::Result<Connection> {
        if let Some(c) = self.connexions.lock().unwrap_or_else(|e| e.into_inner()).pop() {
            return Ok(c);
        }
        base::ouvrir(&self.config.base(), Usage::Lecture)
    }
    fn rendre(&self, c: Connection) {
        let mut v = self.connexions.lock().unwrap_or_else(|e| e.into_inner());
        if v.len() < 2 {
            v.push(c);
        }
    }

    /// Exécute une requête hors du fil réseau, avec un temps limité.
    pub async fn base<T: Send + 'static>(
        self: &Arc<Self>,
        f: impl FnOnce(&mut Connection) -> Result<T, Echec> + Send + 'static,
    ) -> Result<T, Echec> {
        let e = self.clone();
        tokio::task::spawn_blocking(move || {
            let mut c = e.connexion()?;
            let fin = std::time::Instant::now() + std::time::Duration::from_secs(6);
            let _ = c.progress_handler(20_000, Some(move || std::time::Instant::now() > fin));
            let r = f(&mut c);
            let _ = c.progress_handler(0, None::<fn() -> bool>);
            if r.is_ok() || c.is_autocommit() {
                e.rendre(c);
            }
            r
        })
        .await
        .unwrap_or_else(|_| Err(Echec::interne()))
    }

    pub fn relire_agents(&self, c: &Connection) -> rusqlite::Result<()> {
        let mut m = HashMap::new();
        let mut r = c.prepare("SELECT id,empreinte,cert_expire,suivante,suivante_expire FROM agents WHERE retire=0 AND machine<>?1")?;
        let mut l = r.query([MACHINE_CONSOLE])?;
        while let Some(x) = l.next()? {
            let id = x.get(0)?;
            m.insert(x.get::<_, String>(1)?, AgentConnu { id, expire: x.get(2)?, suivante: false });
            let s: String = x.get(3)?;
            if !s.is_empty() {
                m.insert(s, AgentConnu { id, expire: x.get(4)?, suivante: true });
            }
        }
        *self.agents.write().unwrap_or_else(|e| e.into_inner()) = m;
        Ok(())
    }

    /// Demande au moteur de relire ses réglages et attend que ce soit fait.
    pub async fn recharger(&self) {
        let (t, r) = oneshot::channel();
        if self.poster(Message::Recharger(Some(t))) {
            let _ = tokio::time::timeout(std::time::Duration::from_secs(10), r).await;
        }
    }

    pub fn poster(&self, m: Message) -> bool {
        self.moteur.try_send(m).is_ok()
    }

    pub fn signaler(&self, origine: &'static str, champs: Vec<(&'static str, String)>) {
        self.poster(Message::Interne { origine, champs });
    }

    /// Vrai si cette adresse a dépassé `max` essais sur la fenêtre donnée.
    pub fn trop_d_essais(&self, cle: &str, max: usize, fenetre_ms: i64) -> bool {
        let t = nexlog_commun::maintenant_ms();
        let mut m = self.tentatives.lock().unwrap_or_else(|e| e.into_inner());
        if m.len() > 5000 {
            m.retain(|_, v| v.last().map(|x| t - x < 3_600_000).unwrap_or(false));
        }
        match m.get_mut(cle) {
            Some(v) => {
                v.retain(|x| t - x < fenetre_ms);
                v.len() >= max
            }
            None => false,
        }
    }
    pub fn noter_essai(&self, cle: &str) {
        let mut m = self.tentatives.lock().unwrap_or_else(|e| e.into_inner());
        let v = m.entry(cle.to_string()).or_default();
        v.push(nexlog_commun::maintenant_ms());
        if v.len() > 100 {
            v.remove(0);
        }
    }
    pub fn oublier_essais(&self, cle: &str) {
        self.tentatives.lock().unwrap_or_else(|e| e.into_inner()).remove(cle);
    }
}

pub fn evenement_interne(origine: &'static str, champs: Vec<(&'static str, String)>) -> EvenementBrut<'static> {
    let mut b = EvenementBrut::nouveau(Source::Serveur, nexlog_commun::maintenant_ms()).origine(origine);
    for (c, v) in champs {
        b.donnees.mettre(c, v);
    }
    b
}
