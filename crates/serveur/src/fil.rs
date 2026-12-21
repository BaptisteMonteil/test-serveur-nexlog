//! Le fil du moteur : regroupe les lots arrivés ensemble dans une seule écriture
//! sur le disque, et ne répond « reçu » aux agents qu'une fois l'écriture faite.

use crate::etat::{evenement_interne, EchecLot, Message, MACHINE_CONSOLE};
use crate::moteur::Moteur;
use nexlog_commun::{decompresser, maintenant_ms, EtatAgent, Lot, ReponseLot, LOT_DECOMPRESSE_MAX, PROTOCOLE};
use rusqlite::OptionalExtension;
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender};
use std::time::Duration;
use tokio::sync::oneshot;

const LOTS_PAR_ECRITURE: usize = 64;
const TIC: i64 = 5_000;

/// La console figure parmi les machines : ses propres connexions sont surveillées.
pub fn machine_console(c: &rusqlite::Connection) -> rusqlite::Result<i64> {
    let id: Option<i64> = c.query_row("SELECT id FROM agents WHERE machine=?1", [MACHINE_CONSOLE], |l| l.get(0)).optional()?;
    if let Some(id) = id {
        return Ok(id);
    }
    let e = EtatAgent { nom: "Console Nexlog".into(), role: "serveur".into(), os: "nexlog".into(), ..Default::default() };
    let id = crate::moteur::enregistrer_agent(c, MACHINE_CONSOLE, &e, "", MACHINE_CONSOLE, i64::MAX, maintenant_ms())?;
    // « arret » renseigné : elle ne bat pas et ne peut donc pas être « muette ».
    c.execute("UPDATE agents SET arret='interne' WHERE id=?1", [id])?;
    Ok(id)
}

pub fn tourner(mut m: Moteur, console: i64, rx: Receiver<Message>, courrier: SyncSender<()>) {
    let mut dernier_tic = 0;
    loop {
        let mut messages: Vec<Message> = vec![];
        match rx.recv_timeout(Duration::from_millis(2_500)) {
            Ok(x) => messages.push(x),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
        while messages.len() < LOTS_PAR_ECRITURE {
            match rx.try_recv() {
                Ok(x) => messages.push(x),
                Err(_) => break,
            }
        }
        let maintenant = maintenant_ms();
        let faire_tic = maintenant - dernier_tic >= TIC;
        if messages.is_empty() && !faire_tic {
            continue;
        }

        let mut lots: Vec<(oneshot::Sender<Result<ReponseLot, EchecLot>>, Result<ReponseLot, EchecLot>)> = vec![];
        let mut faits: Vec<oneshot::Sender<()>> = vec![];
        let mut arret = None;
        let r = (|| -> rusqlite::Result<()> {
            m.base.execute_batch("BEGIN IMMEDIATE")?;
            for x in messages.drain(..) {
                match x {
                    Message::Lot { agent, ip, corps, rep } => match un_lot(&mut m, agent, &ip, &corps, maintenant) {
                        Ok(r) => lots.push((rep, Ok(r))),
                        Err(Lecture::Illisible(e)) => lots.push((rep, Err(EchecLot::Illisible(e)))),
                        Err(Lecture::Base(e)) => {
                            lots.push((rep, Err(EchecLot::Temporaire)));
                            return Err(e);
                        }
                    },
                    Message::Interne { origine, champs } => m.evenement(console, evenement_interne(origine, champs), maintenant)?,
                    Message::Recharger(rep) => {
                        m.vider_ajouts()?;
                        m.recharger(maintenant)?;
                        faits.extend(rep);
                    }
                    Message::Confirmer(id, rep) => {
                        m.confirmer_habitudes(id)?;
                        faits.push(rep);
                    }
                    Message::Arret(rep) => arret = Some(rep),
                }
            }
            if faire_tic || arret.is_some() {
                m.tic(maintenant)?;
                dernier_tic = maintenant;
            }
            m.base.execute_batch("COMMIT")
        })();

        match r {
            Ok(()) => {
                for (rep, r) in lots {
                    let _ = rep.send(r);
                }
            }
            Err(e) => {
                eprintln!("<3>écriture impossible : {e}");
                let _ = m.base.execute_batch("ROLLBACK");
                for (rep, _) in lots {
                    let _ = rep.send(Err(EchecLot::Temporaire));
                }
                // La mémoire du moteur a pris de l'avance sur la base : la relire.
                if let Err(e) = m.reprendre(maintenant) {
                    eprintln!("<3>relecture impossible : {e}");
                }
                std::thread::sleep(Duration::from_secs(1));
            }
        }
        for f in faits {
            let _ = f.send(());
        }
        if std::mem::take(&mut m.courrier) {
            let _ = courrier.try_send(());
        }
        if let Some(a) = arret {
            let _ = m.base.execute_batch("PRAGMA optimize; PRAGMA wal_checkpoint(TRUNCATE);");
            let _ = a.send(());
            break;
        }
    }
}

enum Lecture {
    Illisible(String),
    Base(rusqlite::Error),
}

fn un_lot(m: &mut Moteur, agent: i64, ip: &str, corps: &[u8], maintenant: i64) -> Result<ReponseLot, Lecture> {
    let texte = decompresser(corps, LOT_DECOMPRESSE_MAX).map_err(Lecture::Illisible)?;
    let lot: Lot = serde_json::from_slice(&texte).map_err(|e| Lecture::Illisible(format!("lot mal formé : {e}")))?;
    if lot.v != PROTOCOLE {
        return Err(Lecture::Illisible(format!("version de protocole {} non prise en charge", lot.v)));
    }
    m.traiter(agent, ip, lot, maintenant).map_err(Lecture::Base)
}
