//! Intègre au programme les règles de `regles/` et les fichiers de `web/`
//! (compressés), pour que le serveur tienne en un seul fichier à installer.
use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::{env, fs};

fn parcourir(d: &Path, v: &mut Vec<PathBuf>) {
    let Ok(l) = fs::read_dir(d) else { return };
    for f in l.flatten() {
        let p = f.path();
        if p.is_dir() {
            parcourir(&p, v);
        } else {
            v.push(p);
        }
    }
}

fn main() {
    let racine = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap()).join("../..");
    let sortie = PathBuf::from(env::var("OUT_DIR").unwrap());

    let regles = racine.join("regles");
    println!("cargo:rerun-if-changed={}", regles.display());
    let mut v = vec![];
    parcourir(&regles, &mut v);
    v.retain(|p| p.extension().map(|e| e == "yml").unwrap_or(false));
    v.sort();
    let mut code = String::from("pub const REGLES_LIVREES: &[(&str, &str)] = &[\n");
    for p in &v {
        println!("cargo:rerun-if-changed={}", p.display());
        let _ = writeln!(code, "({:?}, include_str!({:?})),", p.file_name().unwrap().to_string_lossy(), p.canonicalize().unwrap());
    }
    code.push_str("];\n");
    fs::write(sortie.join("regles_livrees.rs"), code).unwrap();

    let mut code = String::from("pub const FICHIERS: &[(&str, &[u8], u64)] = &[\n");
    for (dossier, prefixe) in [("web", ""), ("installation", "installation/")] {
        let web = racine.join(dossier);
        println!("cargo:rerun-if-changed={}", web.display());
        let mut v = vec![];
        parcourir(&web, &mut v);
        v.sort();
        for (i, p) in v.iter().enumerate() {
            println!("cargo:rerun-if-changed={}", p.display());
            let nom = format!("{prefixe}{}", p.strip_prefix(&web).unwrap().to_string_lossy().replace('\\', "/"));
            let contenu = fs::read(p).unwrap();
            // Empreinte simple du contenu, pour le cache du navigateur.
            let h = contenu.iter().fold(0xcbf29ce484222325u64, |h, o| (h ^ *o as u64).wrapping_mul(0x100000001b3));
            let mut e = flate2::write::GzEncoder::new(vec![], flate2::Compression::best());
            e.write_all(&contenu).unwrap();
            let gz = sortie.join(format!("{dossier}{i}.gz"));
            fs::write(&gz, e.finish().unwrap()).unwrap();
            let _ = writeln!(code, "({nom:?}, include_bytes!({:?}), {h}),", gz.canonicalize().unwrap());
        }
    }
    code.push_str("];\n");
    fs::write(sortie.join("fichiers_web.rs"), code).unwrap();
}
