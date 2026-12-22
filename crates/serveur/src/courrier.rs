//! Envoi des courriels : une question simple pour l'entreprise, un dossier
//! prêt à traiter pour le prestataire.

use crate::base::{ecrire_reglage, lire_reglage, ouvrir, Usage};
use crate::etat::Etat;
use crate::horloge;
use crate::moteur::regles::Paquet;
use crate::traduction::de;
use crate::web::alertes::{dossier, paquet, Dossier};
use crate::web::fichier_integre;
use crate::web::reglages::nombre;
use crate::web::reponse::{creer_lien, html, texte_html};
use lettre::message::header::ContentType;
use lettre::message::{Attachment, Mailbox, MultiPart, SinglePart};
use lettre::transport::smtp::authentication::Credentials;
use lettre::transport::smtp::client::{Tls, TlsParameters};
use lettre::{Message, SmtpTransport, Transport};
use nexlog_commun::maintenant_ms;
use rusqlite::{params, Connection};
use std::sync::mpsc::Receiver;
use std::sync::Arc;
use std::time::Duration;

const MINUTE: i64 = 60_000;
const JOUR: i64 = 86_400_000;
/// Au-delà, les alertes suivantes sont regroupées dans un seul message.
const PAR_HEURE: i64 = 12;

pub fn tourner(e: Arc<Etat>, rx: Receiver<()>) {
    let Ok(c) = ouvrir(&e.config.base(), Usage::Lecture) else { return };
    loop {
        match rx.recv_timeout(Duration::from_secs(20)) {
            Ok(()) | Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(_) => return,
        }
        while rx.try_recv().is_ok() {}
        if let Err(x) = relever(&c, &paquet(&e), &e) {
            eprintln!("<4>courriels : {x}");
        }
    }
}

fn relever(c: &Connection, p: &Paquet, e: &Etat) -> rusqlite::Result<()> {
    let t = maintenant_ms();
    // Un message vieux de deux jours n'aide plus personne.
    c.execute("UPDATE courriels SET essais=99, erreur='abandonné : trop ancien' WHERE envoye IS NULL AND essais<99 AND cree<?1", [t - 2 * JOUR])?;
    if lire_reglage(c, "smtp_serveur").unwrap_or_default().is_empty() {
        return Ok(());
    }
    let mut r = c.prepare("SELECT id,alerte,genre,destinataire,essais FROM courriels WHERE envoye IS NULL AND pas_avant<=?1 AND essais<8 ORDER BY id LIMIT 30")?;
    let l: Vec<(i64, Option<i64>, String, String, i64)> = r.query_map([t], |l| Ok((l.get(0)?, l.get(1)?, l.get(2)?, l.get(3)?, l.get(4)?)))?.collect::<Result<_, _>>()?;
    drop(r);
    for (id, alerte, genre, dest, essais) in l {
        let recents: i64 = c.query_row("SELECT COUNT(*) FROM courriels WHERE destinataire=?1 AND envoye>?2 AND genre<>'regroupe'", params![dest, t - 60 * MINUTE], |l| l.get(0))?;
        if recents >= PAR_HEURE && genre != "resume" {
            c.execute("UPDATE courriels SET envoye=?2, genre='regroupe' WHERE id=?1", [id, t])?;
            let deja: i64 = c.query_row("SELECT COUNT(*) FROM courriels WHERE destinataire=?1 AND genre='trop_plein' AND cree>?2", params![dest, t - 60 * MINUTE], |l| l.get(0))?;
            if deja == 0 {
                let m = composer_trop_plein(c, e, &dest);
                let r = m.and_then(|m| envoyer(c, m));
                c.execute(
                    "INSERT INTO courriels(genre,destinataire,pas_avant,cree,envoye,sujet,erreur) VALUES('trop_plein',?1,?2,?2,?2,'Plusieurs alertes regroupées',?3)",
                    params![dest, t, r.err().unwrap_or_default()],
                )?;
            }
            continue;
        }
        let compose = match (genre.as_str(), alerte) {
            ("resume", _) => composer_resume(c, e, &dest),
            (_, Some(a)) => match dossier(c, p, a) {
                Ok(mut d) => {
                    let close = matches!(d.alerte["statut"].as_str(), Some("resolue") | Some("faux_positif"));
                    if close && genre != "dossier" {
                        c.execute("DELETE FROM courriels WHERE id=?1", [id])?;
                        continue;
                    }
                    desamorcer(&mut d);
                    composer_alerte(c, e, &d, a, &genre, &dest)
                }
                Err(_) => {
                    c.execute("DELETE FROM courriels WHERE id=?1", [id])?;
                    continue;
                }
            },
            _ => Err("message inconnu".into()),
        };
        match compose.and_then(|m| envoyer(c, m)) {
            Ok(()) => {
                c.execute("UPDATE courriels SET envoye=?2, essais=essais+1, erreur='' WHERE id=?1", [id, maintenant_ms()])?;
            }
            Err(m) => {
                // 1, 3, 9, 27 minutes… : laisser le temps à une panne de passer.
                let attente = MINUTE * 3i64.pow(essais.min(5) as u32);
                c.execute("UPDATE courriels SET essais=essais+1, erreur=?2, pas_avant=?3 WHERE id=?1", params![id, m, t + attente])?;
            }
        }
    }
    Ok(())
}

// ───────────────────────────── Transport ─────────────────────────────

fn envoyer(c: &Connection, m: Message) -> Result<(), String> {
    let r = |cle: &str| lire_reglage(c, cle).unwrap_or_default();
    let serveur = r("smtp_serveur");
    if serveur.is_empty() {
        return Err("aucun serveur d'envoi n'est réglé".into());
    }
    let port = nombre(c, "smtp_port") as u16;
    let mut t = SmtpTransport::builder_dangerous(&serveur).port(port).timeout(Some(Duration::from_secs(20)));
    let securite = r("smtp_securite");
    if securite != "aucune" {
        let p = TlsParameters::new(serveur.clone()).map_err(|e| lisible(&e.to_string()))?;
        t = t.tls(if securite == "tls" { Tls::Wrapper(p) } else { Tls::Required(p) });
    }
    let (id, mdp) = (r("smtp_identifiant"), r("smtp_mdp"));
    if !id.is_empty() {
        t = t.credentials(Credentials::new(id, mdp));
    }
    t.build().send(&m).map(|_| ()).map_err(|e| {
        use std::error::Error;
        let mut s = e.to_string();
        if let Some(x) = e.source() {
            s = format!("{s} : {x}");
        }
        lisible(&s)
    })
}

/// Traduit les erreurs d'envoi les plus courantes.
fn lisible(e: &str) -> String {
    let b = e.to_lowercase();
    let aide = if b.contains("535") || b.contains("authentication") || b.contains("credentials") {
        "le serveur refuse l'identifiant ou le mot de passe. Beaucoup de messageries demandent un « mot de passe d'application »."
    } else if b.contains("connection refused") {
        "le serveur refuse la connexion : vérifiez son nom et le port."
    } else if b.contains("lookup") || b.contains("name or service") || b.contains("resolve") {
        "ce nom de serveur est introuvable."
    } else if b.contains("timed out") || b.contains("timeout") {
        "le serveur ne répond pas : port bloqué ou mauvais nom."
    } else if b.contains("certificate") || b.contains("tls") || b.contains("unknownissuer") {
        "la connexion chiffrée a échoué : essayez l'autre réglage de sécurité (STARTTLS ou TLS)."
    } else {
        ""
    };
    let e: String = e.chars().filter(|c| !c.is_control()).take(300).collect();
    if aide.is_empty() {
        e
    } else {
        format!("{aide} (détail : {e})")
    }
}

fn adresse_console(c: &Connection, e: &Etat) -> String {
    let a = lire_reglage(c, "adresse_publique").unwrap_or_default();
    if !a.is_empty() {
        let a = a.trim_end_matches('/').to_string();
        return if a.starts_with("http") { a } else { format!("https://{a}") };
    }
    let h = crate::systeme::adresses_locales().first().map(|a| a.to_string()).unwrap_or_else(crate::systeme::nom_machine);
    match e.config.port_web() {
        443 => format!("https://{h}"),
        p => format!("https://{h}:{p}"),
    }
}

// ───────────────────────────── Mise en page ─────────────────────────────

const VERT: &str = "#16A34A";
const ORANGE: &str = "#F59E0B";
const ROUGE: &str = "#DC2626";
const NUIT: &str = "#0F1B3D";
const VIF: &str = "#1E63D6";
const ARDOISE: &str = "#475569";

/// Cadre commun : bandeau de couleur d'état, contenu, pied de page. Tableaux et
/// styles en ligne : c'est ce que les messageries affichent le mieux.
fn cadre(couleur: &str, etiquette: &str, corps: &str, pied: &str) -> String {
    // L'orange n'offre pas assez de contraste avec du texte blanc (charte, p. 17).
    let encre = if couleur == ORANGE { NUIT } else { "#FFFFFF" };
    format!(
        r#"<!doctype html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"></head>
<body style="margin:0;background:#F5F7FB;font-family:Inter,Arial,sans-serif;color:{NUIT};font-size:16px;line-height:1.55">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#F5F7FB"><tr><td align="center" style="padding:24px 12px">
<table role="presentation" width="600" cellpadding="0" cellspacing="0" style="max-width:600px;width:100%;background:#FFFFFF;border:1px solid #E2E8F0;border-radius:16px">
<tr><td style="padding:22px 28px 18px"><img src="cid:logo" width="150" alt="Nexlog" style="display:block;border:0"></td></tr>
<tr><td style="background:{couleur};color:{encre};padding:10px 28px;font-weight:600;font-size:15px">{etiquette}</td></tr>
<tr><td style="padding:26px 28px 10px">{corps}</td></tr>
<tr><td style="padding:16px 28px 24px;border-top:1px solid #E2E8F0;color:{ARDOISE};font-size:13px">{pied}</td></tr>
</table></td></tr></table></body></html>"#
    )
    // Une messagerie ne lit que les styles posés sur place.
    .replace(r#"class="entier""#, r#"style="white-space:nowrap""#)
}

fn bouton(lien: &str, texte: &str, fond: &str) -> String {
    format!(r#"<a href="{}" style="display:inline-block;background:{fond};color:#FFFFFF;text-decoration:none;font-weight:600;padding:13px 22px;border-radius:12px;margin:0 8px 10px 0">{}</a>"#, html(lien), texte_html(texte))
}

fn titre(t: &str) -> String {
    format!(r#"<h1 style="font-family:'Plus Jakarta Sans',Inter,Arial,sans-serif;font-size:23px;line-height:1.3;font-weight:800;margin:0 0 14px">{}</h1>"#, texte_html(t))
}
fn sous_titre(t: &str) -> String {
    format!(r#"<h2 style="font-family:'Plus Jakarta Sans',Inter,Arial,sans-serif;font-size:16px;font-weight:800;margin:22px 0 6px">{}</h2>"#, texte_html(t))
}
fn para(t: &str) -> String {
    format!(r#"<p style="margin:0 0 12px">{}</p>"#, texte_html(t))
}

fn assembler(c: &Connection, dest: &str, sujet: &str, texte: String, page: String, nox: Option<&str>) -> Result<Message, String> {
    let exp = lire_reglage(c, "smtp_expediteur").filter(|s| !s.is_empty()).or_else(|| lire_reglage(c, "smtp_identifiant").filter(|s| s.contains('@'))).ok_or("aucune adresse d'expédition n'est réglée")?;
    let de = Mailbox::new(Some("Nexlog".into()), exp.parse().map_err(|_| "adresse d'expédition invalide")?);
    let a = Mailbox::new(None, dest.parse().map_err(|_| "adresse du destinataire invalide")?);
    let mut lie = MultiPart::related().singlepart(SinglePart::html(page));
    let png = ContentType::parse("image/png").map_err(|e| e.to_string())?;
    if let Some(o) = fichier_integre("images/courriel-logo.png") {
        lie = lie.singlepart(Attachment::new_inline("logo".into()).body(o, png.clone()));
    }
    if let Some(o) = nox.and_then(|n| fichier_integre(&format!("images/courriel-nox-{n}.png"))) {
        lie = lie.singlepart(Attachment::new_inline("nox".into()).body(o, png));
    }
    Message::builder()
        .from(de)
        .to(a)
        .subject(sujet)
        .multipart(MultiPart::alternative().singlepart(SinglePart::plain(texte)).multipart(lie))
        .map_err(|e| e.to_string())
}

/// Nox, une seule fois par message (charte, p. 14). L'image jointe dépend de l'état.
fn mascotte() -> String {
    r#"<img src="cid:nox" width="92" height="92" alt="" style="display:block;border:0;margin:0 0 12px">"#.into()
}

// ───────────────────────────── Contenus ─────────────────────────────

/// Une messagerie rend cliquable toute adresse, même celle du pirate citée dans une
/// commande. « http[:]//… » se lit encore, mais ne s'ouvre plus d'un clic.
fn desamorcer(d: &mut Dossier) {
    let f = |s: &mut String| {
        if s.contains("://") {
            *s = s.replace("://", "[:]//");
        }
    };
    let (fiche, t) = (&mut d.fiche, &mut d.technique);
    [&mut fiche.titre, &mut fiche.question, &mut fiche.passe, &mut fiche.pourquoi, &mut fiche.expert, &mut t.resume].into_iter().for_each(f);
    fiche.gestes.iter_mut().chain(&mut t.verifications).chain(&mut d.aussi).for_each(f);
    for x in &mut d.evenements {
        for cle in ["phrase", "brut"] {
            match &mut x[cle] {
                serde_json::Value::String(s) => f(s),
                serde_json::Value::Object(o) => o.values_mut().for_each(|v| {
                    if let serde_json::Value::String(s) = v {
                        f(s)
                    }
                }),
                _ => {}
            }
        }
    }
}

fn composer_alerte(c: &Connection, e: &Etat, d: &Dossier, id: i64, genre: &str, dest: &str) -> Result<Message, String> {
    let niveau = d.alerte["niveau"].as_i64().unwrap_or(1);
    let base = adresse_console(c, e);
    let ent = lire_reglage(c, "entreprise").filter(|s| !s.is_empty()).unwrap_or("votre entreprise".into());
    let f = &d.fiche;
    if genre == "dossier" {
        return composer_dossier(c, d, id, &base, &ent, dest);
    }
    let lien = creer_lien(c, id).map_err(|e| e.to_string())?;
    let lien = format!("{base}/r/{lien}");
    let nom = lire_reglage(c, "prestataire_nom").unwrap_or_default();
    let tel = lire_reglage(c, "prestataire_telephone").unwrap_or_default();
    let contact = match (nom.is_empty(), tel.is_empty()) {
        (_, true) => String::new(),
        (true, false) => format!("Votre prestataire : {tel}"),
        (false, false) => format!("{nom} : {tel}"),
    };
    let gestes: String = f.gestes.iter().map(|g| format!(r#"<li style="margin:0 0 8px">{}</li>"#, texte_html(g))).collect();
    let pied = texte_html(&format!("Nexlog surveille les ordinateurs {} et vous écrit seulement quand c'est utile.", de(&ent))) + "<br>" + &texte_html(&contact);
    if niveau >= 2 {
        let (prevenu, bandeau) = if d.joignable {
            ("Votre prestataire vient d'être prévenu. En l'attendant, voici les gestes utiles.", "Urgent · votre prestataire est prévenu")
        } else {
            ("Appelez tout de suite la personne qui s'occupe de votre informatique et montrez-lui ce message.", "Urgent · appelez votre prestataire")
        };
        let corps = format!(
            "{}{}{}{}<ol style=\"margin:0 0 14px;padding-left:22px\">{gestes}</ol>{}{}{}",
            mascotte(),
            titre(&f.titre),
            para(prevenu),
            sous_titre("Que faire maintenant ?"),
            sous_titre("Que s'est-il passé ?"),
            para(&f.passe),
            para(&f.pourquoi)
        ) + &if contact.is_empty() { String::new() } else { format!("{}{}", sous_titre("Besoin de parler à quelqu'un ?"), para(&contact)) }
            + &bouton(&lien, "Voir le détail", NUIT);
        let texte = format!("{}\n\n{prevenu}\n\nQue faire maintenant ?\n{}\n\nQue s'est-il passé ?\n{}\n\n{}\n\n{contact}\nDétail : {lien}\n", f.titre, numerotes(&f.gestes), f.passe, f.pourquoi);
        assembler(c, dest, &format!("Urgent : {}", f.titre), texte, cadre(ROUGE, bandeau, &corps, &pied), Some("alerte"))
    } else {
        let question = if f.question.is_empty() { "Ce comportement est-il normal ?" } else { &f.question };
        // Répondre « Oui » vaut pour tout ce que l'alerte réunit : tout est donc dit.
        let (aussi, aussi_texte) = if d.aussi.is_empty() {
            Default::default()
        } else {
            let l: String = d.aussi.iter().map(|t| format!(r#"<li style="margin:0 0 6px">{}</li>"#, texte_html(t))).collect();
            let (debut, fin) = ("Au même moment, Nexlog a aussi relevé :", "Répondez « Oui » seulement si tout cela vient de vous.");
            (
                format!("{}<ul style=\"margin:0 0 12px;padding-left:22px\">{l}</ul>{}", para(debut), para(fin)),
                format!("\n\n{debut}\n- {}\n{fin}", d.aussi.join("\n- ")),
            )
        };
        let suite = if d.joignable { "\u{a0}: votre prestataire vérifiera." } else { ", puis parlez-en à la personne qui s’occupe de votre informatique." };
        let corps = format!(
            "{}{}{}{aussi}<p style=\"margin:4px 0 6px\">{}{}</p><p style=\"margin:0 0 18px;color:{ARDOISE};font-size:14px\">Un clic ouvre une page de confirmation. Dans le doute, choisissez « Non / Je ne sais pas »{suite}</p>{}{}<ol style=\"margin:0 0 14px;padding-left:22px\">{gestes}</ol>",
            mascotte(),
            titre(question),
            para(&f.passe),
            bouton(&lien, "Oui, c'est nous", NUIT),
            bouton(&lien, "Non / Je ne sais pas", VIF),
            format!("{}{}", sous_titre("Pourquoi cette question ?"), para(&f.pourquoi)),
            sous_titre("Que faire maintenant ?"),
        );
        let texte = format!("{question}\n\n{}{aussi_texte}\n\nRépondre : {lien}\n\nPourquoi cette question ?\n{}\n\nQue faire maintenant ?\n{}\n\n{contact}\n", f.passe, f.pourquoi, numerotes(&f.gestes));
        assembler(c, dest, &f.titre, texte, cadre(ORANGE, "À vérifier · une question pour vous", &corps, &pied), Some("question"))
    }
}

fn numerotes(l: &[String]) -> String {
    l.iter().enumerate().map(|(i, g)| format!("{}. {g}", i + 1)).collect::<Vec<_>>().join("\n")
}

fn composer_dossier(c: &Connection, d: &Dossier, id: i64, base: &str, ent: &str, dest: &str) -> Result<Message, String> {
    let niveau = d.alerte["niveau"].as_i64().unwrap_or(1);
    let liste = |cle: &str| d.alerte[cle].as_array().map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(", ")).unwrap_or_default();
    let ts = |cle: &str| horloge::precise(d.alerte[cle].as_i64().unwrap_or(0));
    let raison = match (niveau, d.alerte["reponse"].as_str().unwrap_or("")) {
        (2, _) => "Alerte rouge : transmise immédiatement.",
        (_, "non") => "L'entreprise a répondu « Non / Je ne sais pas ».",
        _ => "L'entreprise n'a pas répondu dans le délai prévu.",
    };
    let mut lignes = vec![("Client", ent.to_string()), ("Machine", liste("machines")), ("Compte", liste("comptes")), ("Adresse", liste("ips")), ("Début", ts("premier")), ("Dernier fait", ts("dernier")), ("Gravité", format!("{} / 100", d.alerte["score"])), ("Étapes", liste("etapes")), ("Transmission", raison.to_string())];
    lignes.retain(|l| !l.1.is_empty());
    let tableau: String = lignes
        .iter()
        .map(|(a, b)| format!(r#"<tr><td style="padding:7px 12px 7px 0;color:{ARDOISE};white-space:nowrap;vertical-align:top">{}</td><td style="padding:7px 0;font-weight:600">{}</td></tr>"#, html(a), html(b)))
        .collect();
    let mono = "font-family:Consolas,Menlo,monospace;font-size:13px";
    let signaux: String = d
        .signaux
        .iter()
        .map(|s| {
            let fa: String = s["facteurs"].as_array().map(|a| a.iter().map(|f| format!("{} ({:+})", f["texte"].as_str().unwrap_or("").trim_end_matches('.'), f["points"].as_i64().unwrap_or(0))).collect::<Vec<_>>().join(" ; ")).unwrap_or_default();
            format!(
                r#"<li style="margin:0 0 10px"><strong>{}</strong> <span style="color:{ARDOISE}">{} · {} fois · {}</span>{}</li>"#,
                html(s["nom_technique"].as_str().unwrap_or("")),
                html(s["regle"].as_str().unwrap_or("")),
                s["nombre"],
                html(&s["mitre"].as_array().map(|m| m.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(", ")).unwrap_or_default()),
                if fa.is_empty() { String::new() } else { format!(r#"<br><span style="color:{ARDOISE};font-size:14px">{}</span>"#, html(&fa)) }
            )
        })
        .collect();
    // Seulement ce qui sert à traiter l'alerte (RGPD, article 28).
    let n = d.evenements.len();
    let choisis: Vec<_> = if n > 25 { d.evenements[..5].iter().chain(&d.evenements[n - 20..]).collect() } else { d.evenements.iter().collect() };
    let brut = |x: &serde_json::Value| match &x["brut"] {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Object(o) => o.iter().filter(|(_, v)| v.as_str().map(|s| !s.is_empty() && s != "-").unwrap_or(false)).map(|(k, v)| format!("{k}={}", v.as_str().unwrap_or(""))).collect::<Vec<_>>().join(" "),
        _ => String::new(),
    };
    let chrono: String = choisis
        .iter()
        .map(|x| {
            format!(
                r#"<tr><td style="padding:8px 10px 8px 0;white-space:nowrap;vertical-align:top;color:{ARDOISE};{mono}">{}</td><td style="padding:8px 0;border-bottom:1px solid #E2E8F0">{}<br><span style="color:{ARDOISE};{mono};word-break:break-all">{}</span></td></tr>"#,
                horloge::precise(x["ts"].as_i64().unwrap_or(0)),
                texte_html(x["phrase"].as_str().unwrap_or("")),
                html(&brut(x).chars().take(400).collect::<String>())
            )
        })
        .collect();
    let verifs: String = d.technique.verifications.iter().map(|v| format!(r#"<li style="margin:0 0 8px">{}</li>"#, texte_html(v))).collect();
    let lien = format!("{base}/alertes/{id}");
    let corps = format!(
        "{}{}<table role=\"presentation\" cellpadding=\"0\" cellspacing=\"0\" style=\"margin:0 0 6px\">{tableau}</table>{}{}{}<ul style=\"margin:0;padding-left:20px\">{verifs}</ul>{}<ul style=\"margin:0;padding-left:20px\">{signaux}</ul>{}<table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\">{chrono}</table>{}",
        titre(&d.fiche.titre),
        para(&d.technique.resume),
        bouton(&lien, "Ouvrir l'alerte", VIF),
        para(&d.fiche.passe),
        sous_titre("Vérifications conseillées"),
        sous_titre("Ce qui a déclenché l'alerte"),
        sous_titre("Chronologie"),
        if n > 25 { para(&format!("{} événements en tout ; seuls les plus utiles figurent ici.", n)) } else { String::new() }
    );
    let texte = format!(
        "{}\n{}\n\n{}\n\nVérifications conseillées\n{}\n\nChronologie\n{}\n\nOuvrir l'alerte : {lien}\n",
        d.fiche.titre,
        d.technique.resume,
        lignes.iter().map(|(a, b)| format!("{a} : {b}")).collect::<Vec<_>>().join("\n"),
        numerotes(&d.technique.verifications),
        choisis.iter().map(|x| format!("{}  {}", horloge::precise(x["ts"].as_i64().unwrap_or(0)), x["phrase"].as_str().unwrap_or(""))).collect::<Vec<_>>().join("\n")
    );
    let (couleur, etiquette) = if niveau >= 2 { (ROUGE, "Urgent · dossier technique") } else { (ORANGE, "À vérifier · dossier technique") };
    let pied = texte_html(&format!("Dossier transmis par Nexlog pour {ent}. Il ne contient que les données nécessaires au traitement de l'alerte."));
    assembler(c, dest, &format!("[{ent}] {}{}", if niveau >= 2 { "URGENT – " } else { "" }, d.fiche.titre), texte, cadre(couleur, etiquette, &corps, &pied), None)
}

fn composer_trop_plein(c: &Connection, e: &Etat, dest: &str) -> Result<Message, String> {
    let base = adresse_console(c, e);
    let n: i64 = c.query_row("SELECT COUNT(*) FROM alertes WHERE statut IN ('nouvelle','en_cours')", [], |l| l.get(0)).unwrap_or(0);
    let corps = format!(
        "{}{}{}",
        titre("Beaucoup d'alertes en même temps"),
        para(&format!("{n} alertes attendent d'être traitées. Pour ne pas remplir votre boîte, Nexlog cesse de vous écrire à chaque nouvelle alerte pendant une heure.")),
        bouton(&format!("{base}/alertes"), "Voir toutes les alertes", VIF)
    );
    let texte = format!("{n} alertes attendent d'être traitées.\nVoir toutes les alertes : {base}/alertes\n");
    assembler(c, dest, "Plusieurs alertes Nexlog à traiter", texte, cadre(ROUGE, "Plusieurs alertes regroupées", &corps, "Nexlog"), None)
}

fn composer_resume(c: &Connection, e: &Etat, dest: &str) -> Result<Message, String> {
    let t = maintenant_ms();
    let ent = lire_reglage(c, "entreprise").filter(|s| !s.is_empty()).unwrap_or("votre entreprise".into());
    let somme = |col: &str| -> i64 { c.query_row(&format!("SELECT COALESCE(SUM({col}),0) FROM stats WHERE heure>=?1"), [(t - 7 * JOUR) / 3_600_000], |l| l.get(0)).unwrap_or(0) };
    let compte = |sql: &str| -> i64 { c.query_row(sql, [t - 7 * JOUR], |l| l.get(0)).unwrap_or(0) };
    let (recus, ecartes) = (somme("recus"), somme("ecartes"));
    let nouvelles = compte("SELECT COUNT(*) FROM alertes WHERE niveau>0 AND cree>?1");
    let ouvertes = compte("SELECT COUNT(*) FROM alertes WHERE niveau>0 AND statut IN ('nouvelle','en_cours') AND cree>0 AND ?1>0");
    let machines: i64 = c.query_row("SELECT COUNT(*) FROM agents WHERE retire=0 AND machine<>?1", [crate::etat::MACHINE_CONSOLE], |l| l.get(0)).unwrap_or(0);
    let base = adresse_console(c, e);
    let calme = ouvertes == 0;
    let accroche = if calme && nouvelles == 0 { "Rien à signaler cette semaine" } else if calme { "Tout est réglé" } else { "Il reste quelque chose à regarder" };
    let phrase = match (nouvelles, ouvertes) {
        (0, 0) => "Aucune alerte n'a demandé votre attention.".to_string(),
        (1, 0) => "Une alerte cette semaine, déjà traitée.".to_string(),
        (n, 0) => format!("{n} alertes cette semaine, toutes traitées."),
        // Une alerte encore ouverte peut dater d'avant cette semaine.
        (0, 1) => "Aucune nouvelle alerte cette semaine, mais une plus ancienne attend d'être traitée.".to_string(),
        (0, o) => format!("Aucune nouvelle alerte cette semaine, mais {o} plus anciennes attendent d'être traitées."),
        (n, 1) => format!("{n} nouvelle{0} alerte{0} cette semaine. Une alerte reste à traiter.", s(n)),
        (n, o) => format!("{n} nouvelle{0} alerte{0} cette semaine. {o} alertes restent à traiter.", s(n)),
    };
    let chaine: String = c.query_row("SELECT chaine FROM archives ORDER BY ordre DESC LIMIT 1", [], |l| l.get(0)).unwrap_or_default();
    let preuve = if chaine.is_empty() { String::new() } else { format!("Empreinte des archives à ce jour : {chaine}. Gardez ce message : il prouve que les journaux n'ont pas été modifiés depuis.") };
    let faits = format!("{} événements analysés sur {machines} machine{}, {ecartes} fausse{} alerte{} écartée{} automatiquement.", milliers(recus), s(machines), s(ecartes), s(ecartes), s(ecartes));
    let corps = format!("{}{}{}{}{}", mascotte(), titre(accroche), para(&phrase), para(&faits), bouton(&base, "Ouvrir Nexlog", VIF));
    let texte = format!("{accroche}\n\n{phrase}\n{faits}\n\nOuvrir Nexlog : {base}\n\n{preuve}\n");
    let (couleur, etiquette) = if calme { (VERT, "Tout va bien · résumé de la semaine") } else { (ORANGE, "À vérifier · résumé de la semaine") };
    assembler(c, dest, &format!("{ent} : {}", accroche.to_lowercase()), texte, cadre(couleur, etiquette, &corps, &texte_html(&preuve)), Some("veille"))
}

fn s(n: i64) -> &'static str {
    if n > 1 {
        "s"
    } else {
        ""
    }
}

pub fn milliers(n: i64) -> String {
    let t = n.abs().to_string();
    let mut r = String::new();
    for (i, c) in t.chars().enumerate() {
        if i > 0 && (t.len() - i) % 3 == 0 {
            r.push('\u{202f}');
        }
        r.push(c);
    }
    if n < 0 {
        format!("-{r}")
    } else {
        r
    }
}

pub fn envoyer_test(c: &Connection, dest: &str) -> Result<(), String> {
    let corps = format!("{}{}{}", mascotte(), titre("L'envoi d'e-mails fonctionne"), para("Nexlog pourra vous écrire en cas de besoin. Si ce message est arrivé dans les indésirables, déclarez-le comme « normal »."));
    let texte = "L'envoi d'e-mails fonctionne.\nNexlog pourra vous écrire en cas de besoin.\n".to_string();
    let m = assembler(c, dest, "Test d'envoi Nexlog", texte, cadre(VERT, "Tout va bien · message de test", &corps, "Message envoyé depuis la page Réglages de Nexlog."), Some("veille"))?;
    envoyer(c, m)
}

/// Chaque lundi matin, un résumé pour l'entreprise.
pub fn prevoir_resume(c: &Connection) -> rusqlite::Result<()> {
    let t = maintenant_ms();
    let (jour, minutes) = horloge::dans_la_semaine(t);
    let dest = lire_reglage(c, "courriel_entreprise").unwrap_or_default();
    if jour != 0 || minutes < 8 * 60 || dest.is_empty() || lire_reglage(c, "resume_hebdo").as_deref() == Some("non") {
        return Ok(());
    }
    let auj = horloge::jour(t);
    if lire_reglage(c, "dernier_resume").as_deref() == Some(auj.as_str()) {
        return Ok(());
    }
    ecrire_reglage(c, "dernier_resume", &auj)?;
    c.execute("INSERT INTO courriels(genre,destinataire,pas_avant,cree) VALUES('resume',?1,?2,?2)", params![dest, t])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn nombres_lisibles() {
        assert_eq!(milliers(1234567), "1\u{202f}234\u{202f}567");
        assert_eq!(milliers(999), "999");
        assert_eq!(milliers(-1000), "-1\u{202f}000");
    }
}
