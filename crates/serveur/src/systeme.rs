//! Tout ce qui dépend du système d'exploitation. Le serveur est prévu pour
//! Linux ; sous Windows, il ne sert qu'aux essais (et aux tests automatiques).

use std::path::Path;

pub fn nom_machine() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname").map(|s| s.trim().to_string()).or_else(|_| std::env::var("COMPUTERNAME")).unwrap_or_else(|_| "nexlog".into())
}

pub fn memoire_ko() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|t| t.lines().find(|l| l.starts_with("VmRSS:")).and_then(|l| l.split_whitespace().nth(1)?.parse().ok()))
        .unwrap_or(0)
}

/// Ouvre un fichier lisible par le seul compte du serveur.
pub fn creer_prive(chemin: &Path) -> std::io::Result<std::fs::File> {
    let mut o = std::fs::OpenOptions::new();
    o.create(true).write(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o.open(chemin)
}

#[cfg(unix)]
mod propre {
    use std::net::IpAddr;
    use std::path::Path;

    /// Fichiers créés lisibles par le seul compte du service.
    pub fn fichiers_prives() {
        // SAFETY : appel sans pointeur, avant la création de tout autre fil.
        unsafe { libc::umask(0o077) };
    }

    /// Lancé par root (sudo nexlog-serveur code) : prendre l'identité du compte de
    /// service, pour ne pas laisser de fichiers que le service ne pourrait plus lire.
    pub fn prendre_identite(donnees: &Path) {
        use std::os::unix::fs::MetadataExt;
        let Ok(m) = std::fs::metadata(donnees) else { return };
        // SAFETY : appels système sans pointeur, avant la création de tout autre fil.
        unsafe {
            if libc::geteuid() == 0 && m.uid() != 0 {
                libc::setgroups(0, std::ptr::null());
                libc::setgid(m.gid());
                libc::setuid(m.uid());
            }
        }
    }

    /// Adresses IP de la machine, sans la boucle locale.
    pub fn adresses_locales() -> Vec<IpAddr> {
        let mut v: Vec<IpAddr> = vec![];
        // SAFETY : getifaddrs remplit une liste chaînée valide jusqu'à freeifaddrs.
        unsafe {
            let mut liste: *mut libc::ifaddrs = std::ptr::null_mut();
            if libc::getifaddrs(&mut liste) != 0 {
                return v;
            }
            let mut p = liste;
            while !p.is_null() {
                let a = (*p).ifa_addr;
                if !a.is_null() {
                    match (*a).sa_family as i32 {
                        libc::AF_INET => {
                            let s = &*(a as *const libc::sockaddr_in);
                            v.push(IpAddr::V4(u32::from_be(s.sin_addr.s_addr).into()));
                        }
                        libc::AF_INET6 => {
                            let s = &*(a as *const libc::sockaddr_in6);
                            v.push(IpAddr::V6(s.sin6_addr.s6_addr.into()));
                        }
                        _ => {}
                    }
                }
                p = (*p).ifa_next;
            }
            libc::freeifaddrs(liste);
        }
        v
    }

    /// Espace libre et total du disque des données, en octets.
    pub fn disque(chemin: &Path) -> Option<(u64, u64)> {
        use std::os::unix::ffi::OsStrExt;
        let c = std::ffi::CString::new(chemin.as_os_str().as_bytes()).ok()?;
        // SAFETY : `s` est initialisée par statvfs, dont on vérifie le retour.
        unsafe {
            let mut s: libc::statvfs = std::mem::zeroed();
            (libc::statvfs(c.as_ptr(), &mut s) == 0).then(|| (s.f_bavail as u64 * s.f_frsize as u64, s.f_blocks as u64 * s.f_frsize as u64))
        }
    }

    pub async fn attendre_arret() {
        use tokio::signal::unix::{signal, SignalKind};
        let (Ok(mut t), Ok(mut i)) = (signal(SignalKind::terminate()), signal(SignalKind::interrupt())) else {
            std::future::pending::<()>().await;
            return;
        };
        tokio::select! { _ = t.recv() => {}, _ = i.recv() => {} }
    }

    /// Prévient systemd que le service est prêt (Type=notify).
    pub fn pret() {
        let Ok(s) = std::env::var("NOTIFY_SOCKET") else { return };
        let Ok(f) = std::os::unix::net::UnixDatagram::unbound() else { return };
        if let Some(nom) = s.strip_prefix('@') {
            use std::os::linux::net::SocketAddrExt;
            if let Ok(a) = std::os::unix::net::SocketAddr::from_abstract_name(nom) {
                let _ = f.send_to_addr(b"READY=1", &a);
            }
        } else {
            let _ = f.send_to(b"READY=1", Path::new(&s));
        }
    }
}

#[cfg(not(unix))]
mod propre {
    use std::net::IpAddr;
    use std::path::Path;

    pub fn fichiers_prives() {}
    pub fn prendre_identite(_: &Path) {}
    pub fn pret() {}
    pub fn disque(_: &Path) -> Option<(u64, u64)> {
        None
    }
    pub fn adresses_locales() -> Vec<IpAddr> {
        // Aucun paquet n'est envoyé : le système choisit seulement l'interface.
        let s = std::net::UdpSocket::bind("0.0.0.0:0").and_then(|s| s.connect("192.0.2.1:9").map(|_| s)).and_then(|s| s.local_addr());
        s.map(|a| vec![a.ip()]).unwrap_or_default()
    }
    pub async fn attendre_arret() {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// La glibc garde la mémoire libérée pour la prochaine fois. Vérifier un mot de passe
/// en demande 19 Mo : mieux vaut les rendre au système aussitôt.
pub fn regler_memoire() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    // SAFETY : appels sans pointeur, avant la création de tout autre fil.
    unsafe {
        libc::mallopt(libc::M_ARENA_MAX, 2);
        libc::mallopt(libc::M_MMAP_THRESHOLD, 256 * 1024);
        libc::mallopt(libc::M_TRIM_THRESHOLD, 256 * 1024);
    }
}

pub use propre::{attendre_arret, disque, fichiers_prives, prendre_identite, pret};

pub fn adresses_locales() -> Vec<std::net::IpAddr> {
    use std::net::IpAddr;
    let mut v = propre::adresses_locales();
    v.retain(|a| match a {
        IpAddr::V4(a) => !a.is_loopback() && !a.is_link_local(),
        IpAddr::V6(a) => !a.is_loopback() && (a.segments()[0] & 0xffc0) != 0xfe80,
    });
    // IPv4 d'abord, et les adresses de ponts virtuels (Docker) en dernier.
    v.sort_by_key(|a| match a {
        IpAddr::V4(x) if x.octets()[0] == 172 && x.octets()[1] == 17 => 1,
        IpAddr::V4(_) => 0,
        IpAddr::V6(_) => 2,
    });
    v.dedup();
    v
}
