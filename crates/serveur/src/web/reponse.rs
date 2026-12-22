//! Page ouverte depuis un courriel : une question, deux boutons, sans compte ni
//! mot de passe. Le lien est personnel, limité dans le temps et à une alerte.

use super::alertes::{dossier, enregistrer_reponse, paquet, retenir_habitude};
use crate::base::lire_reglage;
use crate::etat::{Echec, Etat};
use axum::extract::{Form, Path, Query, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use nexlog_commun::{hexa, maintenant_ms, sha256};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::Arc;

/// Texte français vers HTML : échappé, avec ses espaces insécables, ses apostrophes
/// et ses noms de machines d'un seul tenant (« PC-ACCUEIL » ne se coupe pas).
pub fn texte_html(s: &str) -> String {
    let c: Vec<char> = s.chars().collect();
    let entre_lettres = |i: usize| i > 0 && c[i - 1].is_alphabetic() && c.get(i + 1).is_some_and(|x| x.is_alphabetic());
    let mut r = html(&c.iter().enumerate().map(|(i, &x)| if x == '\'' && entre_lettres(i) { '\u{2019}' } else { x }).collect::<String>());
    for (a, b) in [(" :", "\u{a0}:"), (" ;", "\u{a0};"), (" ?", "\u{a0}?"), (" !", "\u{a0}!"), (" »", "\u{a0}»"), ("« ", "«\u{a0}"), (" h ", "\u{a0}h\u{a0}"), ("n° ", "n°\u{a0}")] {
        r = r.replace(a, b);
    }
    let du_mot = |x: char| x.is_alphanumeric() || x == '-' || x == '_';
    let d_un_bloc = |m: &str| {
        m.contains('-') && m.split('-').all(|p| !p.is_empty() && p.chars().all(|x| x.is_ascii_uppercase() || x.is_ascii_digit() || x == '_'))
    };
    let mut v = String::with_capacity(r.len() + 64);
    let mut reste = r.as_str();
    while !reste.is_empty() {
        let n = reste.find(|x| !du_mot(x)).unwrap_or(reste.len());
        let (mot, suite) = reste.split_at(n);
        if d_un_bloc(mot) {
            v.push_str(r#"<span class="entier">"#);
            v.push_str(mot);
            v.push_str("</span>");
        } else {
            v.push_str(mot);
        }
        let n = suite.find(du_mot).unwrap_or(suite.len());
        v.push_str(&suite[..n]);
        reste = &suite[n..];
    }
    v
}

/// Neutralise un texte avant de l'insérer dans une page.
pub fn html(s: &str) -> String {
    let mut r = String::with_capacity(s.len() + 16);
    for c in s.chars() {
        match c {
            '&' => r.push_str("&amp;"),
            '<' => r.push_str("&lt;"),
            '>' => r.push_str("&gt;"),
            '"' => r.push_str("&quot;"),
            '\'' => r.push_str("&#39;"),
            c => r.push(c),
        }
    }
    r
}

pub fn creer_lien(c: &Connection, alerte: i64) -> rusqlite::Result<String> {
    let mut o = [0u8; 24];
    let _ = ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut o);
    let j = hexa(&o);
    let t = maintenant_ms();
    c.execute("DELETE FROM liens WHERE expire<?1", [t])?;
    c.execute("INSERT INTO liens(empreinte,alerte,expire) VALUES(?1,?2,?3)", params![hexa(&sha256(j.as_bytes())), alerte, t + 14 * 86_400_000])?;
    Ok(j)
}

fn alerte_du_lien(c: &Connection, jeton: &str) -> Result<i64, Echec> {
    c.query_row("SELECT alerte FROM liens WHERE empreinte=?1 AND expire>?2", params![hexa(&sha256(jeton.as_bytes())), maintenant_ms()], |l| l.get(0))
        .optional()?
        .ok_or_else(|| Echec(StatusCode::NOT_FOUND, "Ce lien n'est plus valable. Ouvrez la console Nexlog, ou appelez votre prestataire.".into()))
}

fn gabarit(titre: &str, corps: &str) -> Response {
    let t = format!(
        r#"<!doctype html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>{} – Nexlog</title><link rel="icon" href="/images/favicon.svg" type="image/svg+xml"><link rel="stylesheet" href="/style.css"></head><body class="page-simple"><main class="reponse"><img class="reponse-logo" src="/images/logo.svg" alt="Nexlog" width="156" height="44">{corps}</main></body></html>"#,
        html(titre)
    );
    ([(header::CONTENT_TYPE, "text/html; charset=utf-8"), (header::CACHE_CONTROL, "no-store")], t).into_response()
}

fn message(titre: &str, texte: &str, nox: &str) -> Response {
    gabarit(
        titre,
        &format!(
            r#"<section class="carte reponse-carte"><img class="reponse-nox" src="/images/nox-{nox}.svg" alt="" width="120" height="120"><h1>{}</h1><p class="grand">{}</p></section>"#,
            texte_html(titre),
            texte_html(texte)
        ),
    )
}

/// Ce que la question recouvre aussi : à lire avant de répondre « Oui ».
pub fn aussi_html(l: &[String]) -> String {
    if l.is_empty() {
        return String::new();
    }
    let lignes: String = l.iter().map(|t| format!("<li>{}</li>", texte_html(t))).collect();
    format!("<p>Au même moment, Nexlog a aussi relevé\u{a0}:</p><ul>{lignes}</ul><p>Répondez «\u{a0}Oui\u{a0}» seulement si tout cela vient de vous.</p>")
}

pub async fn page(State(e): State<Arc<Etat>>, Path(jeton): Path<String>, Query(nouveau): Query<HashMap<String, String>>) -> Response {
    let p = paquet(&e);
    let r = e
        .base(move |c| {
            let id = alerte_du_lien(c, &jeton)?;
            let d = dossier(c, &p, id)?;
            let tel = lire_reglage(c, "prestataire_telephone").unwrap_or_default();
            let nom = lire_reglage(c, "prestataire_nom").unwrap_or_default();
            Ok((d, tel, nom, jeton))
        })
        .await;
    let (d, tel, nom, jeton) = match r {
        Ok(x) => x,
        Err(x) => return message("Lien expiré", &x.1, "veille"),
    };
    let niveau = d.alerte["niveau"].as_i64().unwrap_or(1);
    let statut = d.alerte["statut"].as_str().unwrap_or("");
    let (classe, etiquette) = match niveau {
        2 => ("rouge", "Urgent"),
        1 => ("orange", "À vérifier"),
        _ => ("vert", "Tout va bien"),
    };
    let close = matches!(statut, "resolue" | "faux_positif");
    let deja = d.alerte["reponse"].as_str().unwrap_or("");
    let action = if close {
        r#"<p class="reponse-etat">Cette alerte est classée. Vous n’avez plus rien à faire.</p>"#.to_string()
    } else if niveau >= 2 {
        format!(r#"<p class="reponse-etat">{}</p>"#, if d.joignable { "Votre prestataire est prévenu. Suivez les gestes ci-dessous en l’attendant." } else { "Appelez votre prestataire informatique, puis suivez les gestes ci-dessous." })
    } else if deja == "non" {
        format!(r#"<p class="reponse-etat">Votre réponse est enregistrée. {}</p>"#, if d.joignable { "Votre prestataire est prévenu." } else { "Parlez-en à votre prestataire informatique." })
    } else {
        format!(
            r#"<form method="post" action="/r/{}" class="reponse-choix"><input type="hidden" name="vus" value="{}"><button class="bouton nuit" name="reponse" value="oui">Oui, c’est nous</button><button class="bouton vif" name="reponse" value="non">Non / Je ne sais pas</button></form>"#,
            html(&jeton),
            d.vus
        )
    };
    let question = if niveau == 1 && !close && !d.fiche.question.is_empty() { format!(r#"<p class="reponse-question">{}</p>"#, texte_html(&d.fiche.question)) } else { String::new() };
    let nouveau = if nouveau.contains_key("nouveau") && !question.is_empty() { r#"<p class="reponse-etat">Nexlog a relevé autre chose depuis : relisez avant de répondre.</p>"# } else { "" };
    let question = if question.is_empty() { question } else { format!("{nouveau}{question}{}", aussi_html(&d.aussi)) };
    let gestes: String = d.fiche.gestes.iter().map(|g| format!("<li>{}</li>", texte_html(g))).collect();
    let contact = if tel.is_empty() { String::new() } else { format!(r#"<p>Votre prestataire{} : <a href="tel:{}"><strong>{}</strong></a></p>"#, si(&nom), html(&tel.replace(' ', "")), html(&tel)) };
    gabarit(
        &d.fiche.titre,
        &format!(
            r#"<section class="carte reponse-carte niveau-{classe}"><p class="etiquette {classe}"><span class="pastille"></span>{etiquette}</p><h1>{}</h1>{question}{action}
<h2>Que s’est-il passé ?</h2><p>{}</p><h2>Pourquoi c’est important ?</h2><p>{}</p><h2>Que faire maintenant ?</h2><ol>{gestes}</ol><h2>Quand appeler un expert ?</h2><p>{}</p>{contact}</section>"#,
            texte_html(&d.fiche.titre),
            texte_html(&d.fiche.passe),
            texte_html(&d.fiche.pourquoi),
            texte_html(&d.fiche.expert)
        ),
    )
}

fn si(nom: &str) -> String {
    if nom.is_empty() {
        String::new()
    } else {
        format!(", {}", html(nom))
    }
}

#[derive(Deserialize)]
pub struct Choix {
    reponse: String,
    vus: Option<i64>,
}

pub async fn repondre(State(e): State<Arc<Etat>>, Path(jeton): Path<String>, Form(d): Form<Choix>) -> Response {
    let oui = d.reponse == "oui";
    let p = paquet(&e);
    let retour = format!("/r/{jeton}");
    let r = e
        .base(move |c| {
            let id = alerte_du_lien(c, &jeton)?;
            let ent = lire_reglage(c, "entreprise").filter(|s| !s.is_empty()).unwrap_or("L'entreprise".into());
            let joignable = crate::web::alertes::prestataire_joignable(c);
            Ok((id, joignable, enregistrer_reponse(c, &p, id, oui, d.vus, &format!("{ent} (par e-mail)"), maintenant_ms())?))
        })
        .await;
    match r {
        Ok((id, joignable, retenir)) => {
            if retenir {
                retenir_habitude(&e, id).await;
            }
            e.recharger().await;
            let _ = e.courrier.try_send(());
            if oui {
                message("Merci, c'est noté", "L'alerte est classée. Nexlog s'en souviendra et ne vous reposera pas la même question.", "veille")
            } else if !joignable {
                message("Merci, c'est noté", "Nexlog n'a pas l'adresse de votre prestataire : appelez-le et montrez-lui cette alerte. En attendant, ne modifiez rien sur la machine concernée.", "question")
            } else {
                message("Merci, votre prestataire est prévenu", "Il vient de recevoir un dossier complet. En attendant, ne modifiez rien sur la machine concernée.", "question")
            }
        }
        // Du nouveau entre-temps : montrer la page à jour plutôt qu'une erreur.
        Err(x) if x.0 == StatusCode::CONFLICT => Redirect::to(&format!("{retour}?nouveau=1")).into_response(),
        Err(x) => message("Réponse non enregistrée", &x.1, "question"),
    }
}

#[cfg(test)]
mod tests {
    use super::{html, texte_html};
    #[test]
    fn typographie_sans_faille() {
        assert_eq!(texte_html("L'accès à PC-ACCUEIL ?"), "L\u{2019}accès à <span class=\"entier\">PC-ACCUEIL</span>\u{a0}?");
        assert_eq!(texte_html("a-t-il ouvert C:\\X-1 ?"), "a-t-il ouvert C:\\<span class=\"entier\">X-1</span>\u{a0}?");
        assert_eq!(texte_html("<b>'x' & \"y\""), "&lt;b&gt;&#39;x&#39; &amp; &quot;y&quot;");
        assert_eq!(html("<L'A-1>"), "&lt;L&#39;A-1&gt;");
        assert_eq!(texte_html(""), "");
    }
    #[test]
    fn echappement() {
        assert_eq!(html("<b onclick='x'>&\""), "&lt;b onclick=&#39;x&#39;&gt;&amp;&quot;");
    }
}
