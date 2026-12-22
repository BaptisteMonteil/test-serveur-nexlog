//! Lecture des journaux sous Linux.

pub mod fichiers;
pub mod guet;
pub mod journal;

/// Programmes suivis dans le journal système.
pub const PROGRAMMES: &[&str] = &[
    // OpenSSH 9.8 et suivants (Debian 13) écrivent sous « sshd-session ».
    "sshd", "sshd-session", "sshd-auth", "sudo", "sudo-rs", "su", "su-l", "login", "gdm-password]", "gdm-password", "lightdm", "sddm", "xrdp-sesman", "cockpit-session",
    "useradd", "usermod", "userdel", "groupadd", "groupmod", "groupdel", "gpasswd", "passwd", "chpasswd", "newusers", "crontab", "pkexec", "clamd", "clamonacc",
    "unattended-upgrade", "vsftpd", "proftpd",
];

/// Services dont l'arrêt ou le passage nous renseigne.
pub const SERVICES: &[&str] = &[
    "ufw", "nftables", "firewalld", "fail2ban", "crowdsec", "auditd", "rsyslog", "syslog-ng", "clamav-daemon", "apparmor", "apt-daily-upgrade", "dnf-automatic",
    "dnf-automatic-install", "packagekit",
];

/// Assemble les lignes du noyau qui décrivent un même branchement USB.
#[derive(Default)]
pub struct Usb {
    ports: Vec<(String, String, String, String)>,
}

impl Usb {
    /// Renvoie (fabricant, produit, série) quand un support de stockage apparaît.
    pub fn ligne(&mut self, m: &str) -> Option<(String, String, String)> {
        // « usb 1-2: Product: Cruzer Blade » … « usb-storage 1-2:1.0: USB Mass Storage device detected »
        if let Some(r) = m.strip_prefix("usb ") {
            let (port, reste) = r.split_once(": ")?;
            if reste.starts_with("New USB device found") {
                self.ports.retain(|p| p.0 != port);
                if self.ports.len() > 16 {
                    self.ports.remove(0);
                }
                self.ports.push((port.into(), String::new(), String::new(), String::new()));
            } else if let Some(p) = self.ports.iter_mut().find(|p| p.0 == port) {
                if let Some(v) = reste.strip_prefix("Manufacturer: ") {
                    p.1 = v.trim().into();
                } else if let Some(v) = reste.strip_prefix("Product: ") {
                    p.2 = v.trim().into();
                } else if let Some(v) = reste.strip_prefix("SerialNumber: ") {
                    p.3 = v.trim().into();
                }
            }
            return None;
        }
        let r = m.strip_prefix("usb-storage ").or_else(|| m.strip_prefix("uas "))?;
        if !(r.contains("USB Mass Storage device detected") || m.starts_with("uas ")) {
            return None;
        }
        let port = r.split(':').next()?;
        let i = self.ports.iter().position(|p| p.0 == port)?;
        let p = self.ports.remove(i);
        Some((p.1, p.2, p.3))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cle_usb() {
        let mut u = Usb::default();
        for l in [
            "usb 1-2: new high-speed USB device number 5 using xhci_hcd",
            "usb 1-2: New USB device found, idVendor=0781, idProduct=5567, bcdDevice= 1.00",
            "usb 1-2: New USB device strings: Mfr=1, Product=2, SerialNumber=3",
            "usb 1-2: Product: Cruzer Blade",
            "usb 1-2: Manufacturer: SanDisk",
            "usb 1-2: SerialNumber: 4C53000",
        ] {
            assert!(u.ligne(l).is_none());
        }
        assert_eq!(u.ligne("usb-storage 1-2:1.0: USB Mass Storage device detected"), Some(("SanDisk".into(), "Cruzer Blade".into(), "4C53000".into())));
        assert!(u.ligne("usb-storage 1-2:1.0: USB Mass Storage device detected").is_none(), "un seul événement par branchement");
        // Un clavier n'est pas un support de stockage.
        assert!(u.ligne("usb 1-3: New USB device found, idVendor=046d, idProduct=c31c").is_none());
        assert!(u.ligne("input: Logitech USB Keyboard as /devices/x").is_none());
    }
}
