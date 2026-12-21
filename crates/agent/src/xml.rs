//! Lecture du XML des événements Windows. Leur forme est connue et stable : un
//! petit lecteur dédié est bien plus léger qu'une bibliothèque générale.
//! Compilé partout pour être testé avec de vrais échantillons.

#[derive(Debug, Default, PartialEq)]
pub struct EvenementWindows {
    pub fournisseur: String,
    pub code: u32,
    pub niveau: u8,
    pub ts: i64,
    pub numero: u64,
    pub canal: String,
    /// Identifiant (SID) du compte à l'origine de l'événement, s'il est donné.
    pub sid: String,
    pub champs: Vec<(String, String)>,
}

impl EvenementWindows {
    pub fn champ(&self, nom: &str) -> &str {
        self.champs.iter().find(|(c, _)| c == nom).map(|(_, v)| v.as_str()).unwrap_or("")
    }
    pub fn retirer(&mut self, nom: &str) -> String {
        match self.champs.iter().position(|(c, _)| c == nom) {
            Some(i) => self.champs.remove(i).1,
            None => String::new(),
        }
    }
}

fn entre<'a>(t: &'a str, a: &str, b: &str) -> Option<&'a str> {
    let i = t.find(a)? + a.len();
    Some(&t[i..i + t[i..].find(b)?])
}

/// Valeur d'un attribut, entre apostrophes (EvtRender) ou guillemets.
fn attribut<'a>(balise: &'a str, nom: &str) -> Option<&'a str> {
    for (g, debut) in [('\'', format!("{nom}='")), ('"', format!("{nom}=\""))] {
        if let Some(i) = balise.find(&debut) {
            let r = &balise[i + debut.len()..];
            return Some(&r[..r.find(g)?]);
        }
    }
    None
}

pub fn decoder(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let mut r = String::with_capacity(s.len());
    let mut reste = s;
    while let Some(i) = reste.find('&') {
        r.push_str(&reste[..i]);
        reste = &reste[i..];
        let Some(j) = reste[..reste.len().min(12)].find(';') else {
            r.push('&');
            reste = &reste[1..];
            continue;
        };
        let e = &reste[1..j];
        let c = match e {
            "lt" => Some('<'),
            "gt" => Some('>'),
            "amp" => Some('&'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ => e
                .strip_prefix("#x")
                .and_then(|h| u32::from_str_radix(h, 16).ok())
                .or_else(|| e.strip_prefix('#').and_then(|d| d.parse().ok()))
                .and_then(char::from_u32),
        };
        match c {
            Some(c) => {
                r.push(c);
                reste = &reste[j + 1..];
            }
            None => {
                r.push('&');
                reste = &reste[1..];
            }
        }
    }
    r.push_str(reste);
    r
}

/// « 2026-12-21T22:54:29.6176663Z » en millisecondes depuis 1970.
pub fn date_iso(s: &str) -> Option<i64> {
    let n = |a: usize, b: usize| s.get(a..b)?.parse::<i64>().ok();
    let (an, mois, jour, h, m, sec) = (n(0, 4)?, n(5, 7)?, n(8, 10)?, n(11, 13)?, n(14, 16)?, n(17, 19)?);
    let ms = match s.get(19..20) {
        Some(".") => {
            let f: String = s[20..].chars().take_while(|c| c.is_ascii_digit()).chain("000".chars()).take(3).collect();
            f.parse().unwrap_or(0)
        }
        _ => 0,
    };
    // Décalage horaire éventuel : « +01:00 » (fichiers journaux Linux).
    let fin = s[19..].find(['+', '-', 'Z']).map(|i| &s[19 + i..]).unwrap_or("Z");
    let decalage = if fin.len() >= 5 && !fin.starts_with('Z') {
        let signe = if fin.starts_with('-') { -1 } else { 1 };
        let c: String = fin[1..].chars().filter(|c| c.is_ascii_digit()).collect();
        signe * (c.get(..2)?.parse::<i64>().ok()? * 60 + c.get(2..4)?.parse::<i64>().ok()?)
    } else {
        0
    };
    // Nombre de jours depuis 1970 (algorithme de H. Hinnant).
    let a = if mois <= 2 { an - 1 } else { an };
    let era = a.div_euclid(400);
    let yoe = a.rem_euclid(400);
    let doy = (153 * (mois + if mois > 2 { -3 } else { 9 }) + 2) / 5 + jour - 1;
    let jours = era * 146_097 + (yoe * 365 + yoe / 4 - yoe / 100 + doy) - 719_468;
    Some(((jours * 86_400 + h * 3600 + m * 60 + sec) - decalage * 60) * 1000 + ms)
}

pub fn lire(x: &str) -> Option<EvenementWindows> {
    let systeme = entre(x, "<System>", "</System>")?;
    let mut e = EvenementWindows {
        fournisseur: decoder(attribut(entre(systeme, "<Provider", ">")?, "Name").unwrap_or("")),
        // « <EventID Qualifiers='16384'>7045</EventID> »
        code: entre(systeme, "<EventID", "</EventID>")?.split_once('>')?.1.trim().parse().ok()?,
        niveau: entre(systeme, "<Level>", "<").and_then(|n| n.parse().ok()).unwrap_or(0),
        ts: date_iso(attribut(entre(systeme, "<TimeCreated", ">")?, "SystemTime")?)?,
        numero: entre(systeme, "<EventRecordID>", "<")?.parse().ok()?,
        canal: decoder(entre(systeme, "<Channel>", "<").unwrap_or("")),
        sid: entre(systeme, "<Security", ">").and_then(|b| attribut(b, "UserID")).unwrap_or("").to_string(),
        champs: vec![],
    };
    if let Some(d) = entre(x, "<EventData", "</EventData>") {
        // Champs nommés, ou anonymes (« param1 », « param2 »… pour les vieux programmes).
        let mut reste = d;
        let mut rang = 0;
        while let Some(i) = reste.find("<Data") {
            reste = &reste[i + 5..];
            let Some(j) = reste.find('>') else { break };
            let balise = &reste[..j];
            rang += 1;
            let nom = attribut(balise, "Name").map(decoder).unwrap_or_else(|| format!("param{rang}"));
            if balise.ends_with('/') {
                reste = &reste[j + 1..];
                continue;
            }
            let Some(k) = reste.find("</Data>") else { break };
            e.champs.push((nom, decoder(reste[j + 1..k].trim_matches(['\r', '\n']))));
            reste = &reste[k + 7..];
        }
    } else if let Some(d) = entre(x, "<UserData>", "</UserData>") {
        // « <LogFileCleared …><SubjectUserName>paul</SubjectUserName>… »
        let interieur = d.split_once('>').map(|(_, r)| r).unwrap_or("");
        let mut reste = interieur;
        while let Some(i) = reste.find('<') {
            reste = &reste[i + 1..];
            if reste.starts_with('/') {
                break;
            }
            let Some(j) = reste.find('>') else { break };
            let nom = reste[..j].split(' ').next().unwrap_or("").trim_end_matches('/').to_string();
            if reste[..j].ends_with('/') {
                reste = &reste[j + 1..];
                continue;
            }
            let ferme = format!("</{nom}>");
            let Some(k) = reste.find(&ferme) else { break };
            let v = &reste[j + 1..k];
            if !v.contains('<') {
                e.champs.push((nom, decoder(v)));
            }
            reste = &reste[k + ferme.len()..];
        }
    }
    Some(e)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        assert_eq!(date_iso("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(date_iso("2026-12-21T22:54:29.6176663Z"), Some(1797893669617));
        assert_eq!(date_iso("2026-12-21T23:54:29.617+01:00"), Some(1797893669617));
        assert_eq!(date_iso("2024-02-29T12:00:00Z"), Some(1709208000000));
        assert_eq!(date_iso("n'importe quoi"), None);
    }

    #[test]
    fn entites() {
        assert_eq!(decoder("a &lt;b&gt; &amp;&#x41;&#66; &inconnue; & seul"), "a <b> &AB &inconnue; & seul");
    }

    // Événements réels, relevés sur Windows Server 2025.
    const REUSSI: &str = include_str!("../echantillons/4625.xml");
    const EFFACE: &str = include_str!("../echantillons/1102.xml");
    const SERVICE: &str = include_str!("../echantillons/7045.xml");
    const TACHE: &str = include_str!("../echantillons/4698.xml");

    #[test]
    fn echantillons_reels() {
        let e = lire(REUSSI).unwrap();
        assert_eq!((e.code, e.canal.as_str(), e.fournisseur.as_str()), (4625, "Security", "Microsoft-Windows-Security-Auditing"));
        assert_eq!((e.champ("TargetUserName"), e.champ("Status"), e.champ("LogonType")), ("nx_essai", "0xc0000234", "3"));
        assert!(e.ts > 1_797_000_000_000 && e.numero > 0);
        let e = lire(EFFACE).unwrap();
        assert_eq!((e.code, e.champ("SubjectUserName")), (1102, "runneradmin"));
        let e = lire(SERVICE).unwrap();
        assert_eq!((e.code, e.champ("ImagePath")), (7045, "cmd.exe /c echo nexlog > C:\\Windows\\Temp\\nx.txt"));
        assert!(e.sid.starts_with("S-1-5-21-"), "{}", e.sid);
        let e = lire(TACHE).unwrap();
        assert!(e.champ("TaskContent").contains("<Command>powershell.exe</Command>"));
    }

    #[test]
    fn entrees_abimees() {
        for x in ["", "<Event>", "<System><Provider Name='a'/><EventID>x</EventID></System>", &REUSSI[..REUSSI.len() / 2], &REUSSI[..400]] {
            let _ = lire(x); // ne doit jamais paniquer
        }
    }
}
