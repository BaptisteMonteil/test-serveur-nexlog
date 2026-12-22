//! Dates et heures locales, écrites comme on les dit.

use jiff::civil::Date;
use jiff::tz::TimeZone;
use jiff::{Timestamp, Zoned};

fn local(ts: i64) -> Zoned {
    Timestamp::from_millisecond(ts).unwrap_or(Timestamp::UNIX_EPOCH).to_zoned(TimeZone::system())
}

const JOURS: [&str; 7] = ["lundi", "mardi", "mercredi", "jeudi", "vendredi", "samedi", "dimanche"];
const MOIS: [&str; 12] = [
    "janvier", "février", "mars", "avril", "mai", "juin", "juillet", "août", "septembre", "octobre", "novembre", "décembre",
];

/// « 3 h 12 »
pub fn heure(ts: i64) -> String {
    let d = local(ts);
    format!("{} h {:02}", d.hour(), d.minute())
}
/// « lundi 21 décembre à 3 h 12 »
pub fn date_heure(ts: i64) -> String {
    let d = local(ts);
    format!("{} {} {} à {}", JOURS[d.weekday().to_monday_zero_offset() as usize], jour_du_mois(d.day()), MOIS[d.month() as usize - 1], heure(ts))
}
fn jour_du_mois(j: i8) -> String {
    if j == 1 {
        "1er".into()
    } else {
        j.to_string()
    }
}
/// « 21/12/2026 03:12:45 », pour les dossiers techniques.
pub fn precise(ts: i64) -> String {
    local(ts).strftime("%d/%m/%Y %H:%M:%S").to_string()
}
/// « 2026-12-21T03:12:45.123+01:00 », pour les archives.
pub fn iso(ts: i64) -> String {
    local(ts).strftime("%Y-%m-%dT%H:%M:%S%.3f%:z").to_string()
}
/// « 2026-12-21 »
pub fn jour(ts: i64) -> String {
    local(ts).date().to_string()
}
/// Numéro du jour local depuis 1970, pour compter des jours distincts.
pub fn numero_jour(ts: i64) -> i32 {
    (ts.div_euclid(1000) + local(ts).offset().seconds() as i64).div_euclid(86_400) as i32
}
/// (jour de la semaine, 0 = lundi ; minutes depuis minuit)
pub fn dans_la_semaine(ts: i64) -> (usize, u32) {
    let d = local(ts);
    (d.weekday().to_monday_zero_offset() as usize, d.hour() as u32 * 60 + d.minute() as u32)
}
/// Premier instant du jour local « AAAA-MM-JJ ».
pub fn debut_jour(jour: &str) -> Option<i64> {
    // Un changement d'heure peut faire disparaître minuit : `start_of_day` prend la suite.
    let d = jour.parse::<Date>().ok()?.to_zoned(TimeZone::system()).ok()?;
    Some(d.start_of_day().ok()?.timestamp().as_millisecond())
}
pub fn jour_suivant(jour: &str) -> Option<String> {
    Some(jour.parse::<Date>().ok()?.tomorrow().ok()?.to_string())
}
/// « décembre 2026 » à partir de « 2026-12 ».
pub fn mois(m: &str) -> Option<String> {
    let (a, n) = m.split_once('-')?;
    let n: usize = n.parse().ok()?;
    a.parse::<i32>().ok()?;
    Some(format!("{} {a}", MOIS.get(n.checked_sub(1)?)?))
}

/// « 45 secondes », « 12 minutes », « 3 heures », « 2 jours »
pub fn duree(ms: i64) -> String {
    let s = (ms / 1000).max(0);
    let p = |n: i64, u: &str| if n > 1 { format!("{n} {u}s") } else { format!("{n} {u}") };
    match s {
        0..=1 => "une seconde".into(),
        2..=89 => p(s, "seconde"),
        90..=5399 => p((s + 30) / 60, "minute"),
        5400..=129_599 => p((s + 1800) / 3600, "heure"),
        _ => p((s + 43_200) / 86_400, "jour"),
    }
}

/// Horaires de travail de l'entreprise.
#[derive(Clone, Debug, PartialEq)]
pub struct Horaires {
    pub debut: u32,
    pub fin: u32,
    pub jours: [bool; 7],
}
impl Default for Horaires {
    fn default() -> Self {
        Horaires { debut: 7 * 60, fin: 20 * 60, jours: [true, true, true, true, true, false, false] }
    }
}
impl Horaires {
    pub fn ouvert(&self, ts: i64) -> bool {
        let (j, m) = dans_la_semaine(ts);
        if self.debut <= self.fin {
            self.jours[j] && m >= self.debut && m < self.fin
        } else {
            // Travail de nuit : la plage passe minuit et appartient au jour où elle commence.
            (self.jours[j] && m >= self.debut) || (self.jours[(j + 6) % 7] && m < self.fin)
        }
    }
    /// « 07:30 » → minutes
    pub fn lire_heure(s: &str) -> Option<u32> {
        let (h, m) = s.split_once(':')?;
        let (h, m): (u32, u32) = (h.parse().ok()?, m.parse().ok()?);
        (h < 24 && m < 60 || h == 24 && m == 0).then_some(h * 60 + m)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn durees() {
        assert_eq!(duree(500), "une seconde");
        assert_eq!(duree(45_000), "45 secondes");
        assert_eq!(duree(12 * 60_000), "12 minutes");
        assert_eq!(duree(3 * 3_600_000), "3 heures");
        assert_eq!(duree(3 * 86_400_000), "3 jours");
    }
    #[test]
    fn horaires_de_nuit() {
        let h = Horaires { debut: 22 * 60, fin: 6 * 60, jours: [true, true, true, true, true, false, false] };
        let l = |j: &str, heure: i8| {
            j.parse::<Date>().unwrap().at(heure, 30, 0, 0).to_zoned(TimeZone::system()).unwrap().timestamp().as_millisecond()
        };
        assert!(h.ouvert(l("2026-12-21", 23))); // lundi soir
        assert!(h.ouvert(l("2026-12-26", 3))); // samedi 3 h : fin de la nuit de vendredi
        assert!(!h.ouvert(l("2026-12-26", 23))); // samedi soir
        assert!(!h.ouvert(l("2026-12-21", 3))); // lundi 3 h : nuit de dimanche
    }
    #[test]
    fn calendrier() {
        // Quel que soit le fuseau de la machine qui lance l'essai.
        let t = debut_jour("2026-12-01").unwrap();
        assert_eq!((heure(t).as_str(), jour(t).as_str()), ("0 h 00", "2026-12-01"));
        assert_eq!(date_heure(t + 3 * 3_600_000 + 720_000), "mardi 1er décembre à 3 h 12");
        assert_eq!(precise(t + 1000), "01/12/2026 00:00:01");
        let i = iso(t + 1234);
        assert!(i.starts_with("2026-12-01T00:00:01.234") && i.len() == 29, "{i}");
        assert_eq!(dans_la_semaine(t + 60_000), (1, 1));
        assert_eq!(numero_jour(t) - numero_jour(t - 1), 1);
        assert_eq!(jour_suivant("2026-12-31").unwrap(), "2027-01-01");
        assert!(debut_jour("2026-02-30").is_none() && jour_suivant("hier").is_none());
    }
    #[test]
    fn mois_en_clair() {
        assert_eq!(mois("2026-08").unwrap(), "août 2026");
        assert!(mois("2026-13").is_none());
        assert!(mois("2026-00").is_none());
    }
}
