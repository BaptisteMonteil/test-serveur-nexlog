//! Ce que l'agent, le serveur et le simulateur partagent :
//! le format des échanges, la compression et les empreintes.

use serde::de::{MapAccess, Visitor};
use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::borrow::Cow;
use std::fmt;
use std::io::{Read, Write};

/// Version du protocole agent ↔ serveur. À augmenter si un champ change de sens.
pub const PROTOCOLE: u32 = 1;

/// Nom présenté dans tous les certificats de serveur Nexlog. L'agent vérifie
/// toujours ce nom, quelle que soit l'adresse IP utilisée pour joindre le
/// serveur : une adresse peut changer, l'autorité de certification non.
pub const NOM_TLS: &str = "nexlog.interne";

/// Nombre d'événements au plus dans un lot.
pub const EVENEMENTS_MAX: usize = 1000;
/// Taille au plus d'un lot, compressé puis décompressé (protection mémoire).
pub const LOT_COMPRESSE_MAX: usize = 2 * 1024 * 1024;
pub const LOT_DECOMPRESSE_MAX: usize = 16 * 1024 * 1024;

/// D'où vient un événement.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Hash)]
#[serde(rename_all = "lowercase")]
#[repr(u8)]
pub enum Source {
    /// Journal système Linux (journald).
    Journal = 1,
    /// Fichier texte Linux (ex. /var/log/auth.log).
    Fichier = 2,
    /// Journal d'événements Windows.
    Windows = 3,
    /// Contrôle d'intégrité (fichiers sensibles, programmes au démarrage).
    Integrite = 4,
    /// L'agent lui-même (démarrage, arrêt).
    Agent = 5,
    /// Le serveur Nexlog lui-même (connexions à la console).
    Serveur = 6,
}

impl Source {
    pub fn depuis(n: i64) -> Source {
        match n {
            1 => Source::Journal,
            2 => Source::Fichier,
            3 => Source::Windows,
            4 => Source::Integrite,
            5 => Source::Agent,
            _ => Source::Serveur,
        }
    }
}

/// Champs nommés d'un événement. Conservés dans l'ordre, sans table de hachage :
/// il y en a rarement plus de quinze, un parcours est plus rapide et plus léger.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Champs<'a>(pub Vec<(Cow<'a, str>, Cow<'a, str>)>);

impl<'a> Champs<'a> {
    pub fn get(&self, nom: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(c, _)| c.eq_ignore_ascii_case(nom))
            .map(|(_, v)| v.as_ref())
            .filter(|v| !v.is_empty() && *v != "-")
    }
    pub fn mettre(&mut self, nom: impl Into<Cow<'a, str>>, valeur: impl Into<Cow<'a, str>>) {
        self.0.push((nom.into(), valeur.into()));
    }
    pub fn est_vide(&self) -> bool {
        self.0.is_empty()
    }
}

impl Serialize for Champs<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut m = s.serialize_map(Some(self.0.len()))?;
        for (c, v) in &self.0 {
            m.serialize_entry(c, v)?;
        }
        m.end()
    }
}

impl<'de: 'a, 'a> Deserialize<'de> for Champs<'a> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        // `Cow` emprunte le texte reçu quand il ne contient pas d'échappement :
        // la plupart des champs sont lus sans aucune copie.
        #[derive(Deserialize)]
        struct T<'a>(#[serde(borrow)] Cow<'a, str>);
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Champs<'de>;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("un objet de champs texte")
            }
            fn visit_map<M: MapAccess<'de>>(self, mut m: M) -> Result<Self::Value, M::Error> {
                let mut v = Vec::with_capacity(m.size_hint().unwrap_or(8).min(64));
                while let Some((c, x)) = m.next_entry::<T<'de>, T<'de>>()? {
                    if v.len() < 64 {
                        v.push((c.0, x.0));
                    }
                }
                Ok(Champs(v))
            }
        }
        d.deserialize_map(V)
    }
}

/// Un événement tel que l'agent l'a lu, avant toute interprétation.
/// Les noms de champs sont courts pour limiter le volume transmis.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct EvenementBrut<'a> {
    #[serde(rename = "s")]
    pub source: Source,
    /// Identifie la « bobine » lue : journal, fichier ou canal Windows. Avec
    /// `position`, permet au serveur d'écarter un événement déjà reçu.
    #[serde(rename = "e", borrow, default, skip_serializing_if = "est_vide")]
    pub epoque: Cow<'a, str>,
    #[serde(rename = "p", default)]
    pub position: u64,
    /// Date de l'événement, en millisecondes depuis 1970 (UTC).
    #[serde(rename = "t")]
    pub ts: i64,
    /// Numéro d'événement Windows, 0 sinon.
    #[serde(rename = "c", default, skip_serializing_if = "est_zero")]
    pub code: u32,
    /// Programme (Linux) ou canal (Windows) qui a écrit l'événement.
    #[serde(rename = "o", borrow, default, skip_serializing_if = "est_vide")]
    pub origine: Cow<'a, str>,
    #[serde(rename = "m", borrow, default, skip_serializing_if = "est_vide")]
    pub message: Cow<'a, str>,
    #[serde(rename = "d", borrow, default, skip_serializing_if = "Champs::est_vide")]
    pub donnees: Champs<'a>,
}

fn est_vide(s: &Cow<str>) -> bool {
    s.is_empty()
}
fn est_zero(n: &u32) -> bool {
    *n == 0
}

impl<'a> EvenementBrut<'a> {
    pub fn nouveau(source: Source, ts: i64) -> Self {
        EvenementBrut {
            source,
            epoque: Cow::Borrowed(""),
            position: 0,
            ts,
            code: 0,
            origine: Cow::Borrowed(""),
            message: Cow::Borrowed(""),
            donnees: Champs::default(),
        }
    }
    pub fn origine(mut self, o: impl Into<Cow<'a, str>>) -> Self {
        self.origine = o.into();
        self
    }
    pub fn message(mut self, m: impl Into<Cow<'a, str>>) -> Self {
        self.message = m.into();
        self
    }
    pub fn code(mut self, c: u32) -> Self {
        self.code = c;
        self
    }
    pub fn champ(mut self, n: impl Into<Cow<'a, str>>, v: impl Into<Cow<'a, str>>) -> Self {
        self.donnees.mettre(n, v);
        self
    }
    pub fn position(mut self, epoque: impl Into<Cow<'a, str>>, p: u64) -> Self {
        self.epoque = epoque.into();
        self.position = p;
        self
    }
}

/// État d'une source lue par l'agent, affiché dans la page « Machines ».
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct EtatSource {
    pub nom: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
}

/// Description de la machine, jointe régulièrement aux lots.
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct EtatAgent {
    pub nom: String,
    pub version: String,
    pub os: String,
    pub systeme: String,
    pub arch: String,
    /// « serveur » ou « poste ».
    pub role: String,
    pub demarre: i64,
    #[serde(default)]
    pub memoire_ko: u64,
    /// Temps processeur consommé depuis le démarrage de l'agent.
    #[serde(default)]
    pub cpu_ms: u64,
    #[serde(default)]
    pub sources: Vec<EtatSource>,
    /// Comptes administrateurs de la machine : un même échec est plus grave
    /// quand il vise l'un d'eux.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub admins: Vec<String>,
    /// Rempli quand l'agent s'arrête : « machine » (extinction) ou « service ».
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arret: Option<String>,
}

/// Ce que l'agent envoie. Un lot sans événement sert de battement de cœur.
#[derive(Serialize, Deserialize, Debug)]
pub struct Lot<'a> {
    pub v: u32,
    /// Heure de la machine au moment de l'envoi, pour mesurer la dérive.
    pub envoye: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etat: Option<EtatAgent>,
    #[serde(borrow, default)]
    pub ev: Vec<EvenementBrut<'a>>,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct ReponseLot {
    pub acceptes: u32,
    pub doublons: u32,
    /// Le certificat de l'agent expire bientôt : il doit en demander un autre.
    #[serde(default)]
    pub renouveler: bool,
    /// Secondes entre deux battements de cœur.
    #[serde(default)]
    pub battement: u32,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct DemandeEnrolement {
    pub jeton: String,
    /// Demande de certificat (PEM). La clé privée ne quitte jamais la machine.
    pub csr: String,
    pub etat: EtatAgent,
    /// Empreinte stable de la machine, pour reconnaître une réinstallation.
    pub machine: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct ReponseEnrolement {
    pub agent: i64,
    pub certificat: String,
    pub autorite: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct DemandeRenouvellement {
    pub csr: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Erreur {
    pub erreur: String,
}

pub fn maintenant_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

pub fn hexa(octets: &[u8]) -> String {
    const C: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(octets.len() * 2);
    for o in octets {
        s.push(C[(o >> 4) as usize] as char);
        s.push(C[(o & 15) as usize] as char);
    }
    s
}

pub fn depuis_hexa(s: &str) -> Option<Vec<u8>> {
    let s: Vec<u8> = s.bytes().filter(|c| *c != b':' && !c.is_ascii_whitespace()).collect();
    if s.len() % 2 != 0 {
        return None;
    }
    s.chunks(2)
        .map(|p| Some(((p[0] as char).to_digit(16)? * 16 + (p[1] as char).to_digit(16)?) as u8))
        .collect()
}

pub fn sha256(donnees: &[u8]) -> [u8; 32] {
    let d = ring::digest::digest(&ring::digest::SHA256, donnees);
    let mut r = [0u8; 32];
    r.copy_from_slice(d.as_ref());
    r
}

pub fn compresser(donnees: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(
        Vec::with_capacity(donnees.len() / 6 + 64),
        flate2::Compression::new(5),
    );
    // L'écriture dans un Vec ne peut pas échouer.
    let _ = e.write_all(donnees);
    e.finish().unwrap_or_default()
}

/// Décompresse en refusant tout contenu plus grand que `max` octets
/// (un petit fichier peut se décompresser en plusieurs gigaoctets).
pub fn decompresser(donnees: &[u8], max: usize) -> Result<Vec<u8>, String> {
    let mut r = Vec::with_capacity((donnees.len() * 8).min(max));
    flate2::read::GzDecoder::new(donnees)
        .take(max as u64 + 1)
        .read_to_end(&mut r)
        .map_err(|e| format!("lot illisible : {e}"))?;
    if r.len() > max {
        return Err("lot trop volumineux".into());
    }
    Ok(r)
}

/// Hachage rapide et stable d'un enregistrement à l'autre (FNV-1a 64 bits),
/// pour les clés de comptage et les habitudes. Sans usage cryptographique.
#[derive(Clone, Copy)]
pub struct Hache(u64);
impl Default for Hache {
    fn default() -> Self {
        Hache(0xcbf29ce484222325)
    }
}
impl Hache {
    pub fn ajouter(mut self, s: &str) -> Self {
        for o in s.bytes() {
            self.0 = (self.0 ^ o.to_ascii_lowercase() as u64).wrapping_mul(0x100000001b3);
        }
        // Séparateur : « ab » + « c » ne doit pas valoir « a » + « bc ».
        self.0 = (self.0 ^ 0xff).wrapping_mul(0x100000001b3);
        self
    }
    pub fn nombre(mut self, n: i64) -> Self {
        for o in n.to_le_bytes() {
            self.0 = (self.0 ^ o as u64).wrapping_mul(0x100000001b3);
        }
        self
    }
    pub fn fin(self) -> u64 {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aller_retour_sans_copie() {
        let e = EvenementBrut::nouveau(Source::Windows, 42)
            .origine("Security")
            .code(4625)
            .position("Security", 7)
            .champ("TargetUserName", "compta")
            .champ("Chemin", "C:\\Windows");
        let lot = Lot { v: PROTOCOLE, envoye: 1, etat: None, ev: vec![e] };
        let j = serde_json::to_vec(&lot).unwrap();
        let z = compresser(&j);
        let d = decompresser(&z, 1 << 20).unwrap();
        let l: Lot = serde_json::from_slice(&d).unwrap();
        assert_eq!(l.ev[0].donnees.get("targetusername"), Some("compta"));
        assert_eq!(l.ev[0].donnees.get("Chemin"), Some("C:\\Windows"));
        assert!(matches!(l.ev[0].donnees.0[0].1, Cow::Borrowed(_)));
        assert!(matches!(l.ev[0].origine, Cow::Borrowed(_)));
    }

    #[test]
    fn bombe_de_decompression_refusee() {
        let z = compresser(&vec![0u8; 5_000_000]);
        assert!(z.len() < 50_000);
        assert!(decompresser(&z, 1_000_000).is_err());
    }

    #[test]
    fn hexadecimal() {
        assert_eq!(depuis_hexa("0A:ff").unwrap(), vec![10, 255]);
        assert_eq!(hexa(&[10, 255]), "0aff");
        assert!(depuis_hexa("xyz").is_none());
    }

    #[test]
    fn hachage_separe_les_champs() {
        let a = Hache::default().ajouter("ab").ajouter("c").fin();
        let b = Hache::default().ajouter("a").ajouter("bc").fin();
        assert_ne!(a, b);
        assert_eq!(Hache::default().ajouter("Bob").fin(), Hache::default().ajouter("bob").fin());
    }
}
