//! Android: lo que cambia en el teléfono o la tableta.
//! Sin root, una app de Android no puede leer las tablas de red del sistema (/proc/net),
//! capturar paquetes ni buscar redes Wi-Fi por su cuenta: se queda con lo que funciona
//! sin permisos especiales (ping, conexiones TCP, DNS, HTTP, TLS...).
//! Con root, esas lecturas se hacen con `su -c` y se activan las funciones extra.
//! En los demás sistemas todo esto devuelve «no» y no cambia nada.
use crate::wifi::{freq_to_channel, Ap, Link, ScanResult};
use std::sync::OnceLock;

pub const ANDROID: bool = cfg!(target_os = "android");

/// Interfaz táctil (Android; o REDVISION_MOBILE=1 para probarla en el escritorio).
pub fn mobile() -> bool {
    static M: OnceLock<bool> = OnceLock::new();
    *M.get_or_init(|| ANDROID || std::env::var_os("REDVISION_MOBILE").is_some())
}

/// Lo pone el arranque de Android: espacio (en píxeles) que ocupan arriba la barra de estado
/// y abajo la barra de navegación del sistema.
pub static INSETS: OnceLock<fn() -> (f32, f32)> = OnceLock::new();

/// Márgenes en puntos para no dibujar debajo de las barras del sistema (arriba, abajo).
pub fn safe_insets(pixels_per_point: f32) -> (f32, f32) {
    if !mobile() {
        return (0.0, 0.0);
    }
    let (t, b) = INSETS.get().map(|f| f()).unwrap_or((0.0, 0.0));
    let ppp = pixels_per_point.max(0.5);
    // Si el sistema no lo dice, lo típico: barra de estado y barra de 3 botones
    let top = if t > 0.0 { (t / ppp).min(34.0) } else { 28.0 };
    let bottom = if b > 0.0 { (b / ppp).min(48.0) } else { 44.0 };
    (top, bottom)
}

/// Lo pone el arranque de Android: enseña (true) u oculta (false) el teclado del teléfono.
pub static KEYBOARD: OnceLock<fn(bool)> = OnceLock::new();

/// Abre o cierra el teclado en pantalla cuando cambia si hay un campo de texto activo.
pub fn keyboard(wanted: bool) {
    use std::sync::atomic::{AtomicBool, Ordering};
    static SHOWN: AtomicBool = AtomicBool::new(false);
    if let Some(f) = KEYBOARD.get() {
        if SHOWN.swap(wanted, Ordering::Relaxed) != wanted {
            f(wanted);
        }
    }
}

/// Ejecuta una orden como root con `su -c`. Devuelve su salida si terminó bien.
pub fn su(cmdline: &str) -> Option<String> {
    let out = crate::util::command("su").args(["-c", cmdline]).output().ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).to_string())
}

/// ¿El teléfono tiene root y nos lo deja usar? Se pregunta una vez (Magisk/KernelSU
/// enseñan su propio aviso la primera vez).
pub fn is_root() -> bool {
    static ROOT: OnceLock<bool> = OnceLock::new();
    if !ANDROID {
        return false;
    }
    *ROOT.get_or_init(|| su("id").map(|o| o.contains("uid=0")).unwrap_or(false))
}

/// Lee un archivo del sistema; si la app no puede y hay root, lo lee con `su`.
pub fn read_sys(path: &str) -> Option<String> {
    match std::fs::read_to_string(path) {
        Ok(t) if !t.trim().is_empty() => Some(t),
        _ if is_root() => su(&format!("cat {}", path)).filter(|t| !t.trim().is_empty()),
        _ => None,
    }
}

/// Ejecuta un programa; en Android, si no da nada sin permisos, lo repite como root.
pub fn run_sys(program: &str, args: &[&str]) -> Option<String> {
    let plain = crate::util::command(program).args(args).output().ok().filter(|o| o.status.success()).map(|o| String::from_utf8_lossy(&o.stdout).to_string());
    if plain.as_ref().map(|t| !t.trim().is_empty()).unwrap_or(false) {
        return plain;
    }
    if is_root() {
        let line = std::iter::once(program).chain(args.iter().copied()).collect::<Vec<_>>().join(" ");
        return su(&line);
    }
    None
}

/// Carpeta donde dejar lo que se exporta (informes, CSV, capturas).
/// En Android, la carpeta Descargas para que se vea desde el gestor de archivos.
pub fn export_dir() -> std::path::PathBuf {
    let home = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")).unwrap_or_else(|_| ".".into());
    if ANDROID {
        let dl = std::path::PathBuf::from("/storage/emulated/0/Download/RedVision");
        if std::fs::create_dir_all(&dl).is_ok() && std::fs::write(dl.join(".probe"), b"").is_ok() {
            let _ = std::fs::remove_file(dl.join(".probe"));
            return dl;
        }
    }
    std::path::PathBuf::from(home)
}

/// Servidores DNS que usa el teléfono (solo se pueden leer con root).
pub fn dns_servers() -> Vec<std::net::IpAddr> {
    let mut v = Vec::new();
    for i in 1..=4 {
        if let Some(o) = crate::util::run("getprop", &[&format!("net.dns{}", i)]) {
            if let Ok(ip) = o.trim().parse() {
                v.push(ip);
            }
        }
    }
    if v.is_empty() && is_root() {
        if let Some(out) = su("dumpsys connectivity") {
            v = parse_dumpsys_dns(&out);
        }
    }
    v.dedup();
    v
}

fn parse_dumpsys_dns(out: &str) -> Vec<std::net::IpAddr> {
    let mut v = Vec::new();
    for l in out.lines() {
        if let Some(rest) = l.split("DnsAddresses: [").nth(1) {
            for t in rest.split(']').next().unwrap_or("").split(',') {
                if let Ok(ip) = t.trim().trim_start_matches('/').parse() {
                    if !v.contains(&ip) {
                        v.push(ip);
                    }
                }
            }
        }
    }
    v
}

/// Puerta de enlace con `ip route` (con root).
pub fn gateway() -> Option<std::net::Ipv4Addr> {
    let out = run_sys("ip", &["route", "show", "table", "all"])?;
    for l in out.lines() {
        let t: Vec<&str> = l.split_whitespace().collect();
        if t.first() == Some(&"default") {
            if let Some(i) = t.iter().position(|x| *x == "via") {
                if let Some(Ok(ip)) = t.get(i + 1).map(|s| s.parse()) {
                    return Some(ip);
                }
            }
        }
    }
    None
}

/// Redes Wi-Fi cercanas con el servicio Wi-Fi de Android (necesita root).
pub fn scan_wifi(rescan: bool) -> ScanResult {
    let mut r = ScanResult { source: "Android (cmd wifi)".into(), ..Default::default() };
    if !is_root() {
        r.error = Some(crate::i18n::tr("En Android, buscar redes Wi-Fi necesita root. Sin root solo se puede ver la red a la que estás conectado desde los ajustes del teléfono.").into());
        return r;
    }
    if rescan {
        let _ = su("cmd wifi start-scan");
        std::thread::sleep(std::time::Duration::from_secs(4));
    }
    r.current = su("cmd wifi status").and_then(|s| parse_status(&s));
    if let Some(out) = su("cmd wifi list-scan-results") {
        r.aps = parse_scan(&out);
    }
    if let Some(c) = &r.current {
        for ap in r.aps.iter_mut() {
            if ap.bssid.eq_ignore_ascii_case(&c.bssid) {
                ap.in_use = true;
            }
        }
        r.ifaces = vec![c.iface.clone()];
    }
    if r.aps.is_empty() && r.error.is_none() {
        r.error = Some(crate::i18n::tr("El teléfono no devolvió redes Wi-Fi. Comprueba que el Wi-Fi y la ubicación estén activados.").into());
    }
    r
}

fn parse_status(s: &str) -> Option<Link> {
    let line = s.lines().find(|l| l.contains("SSID:") && l.contains("BSSID:"))?;
    let field = |name: &str| -> Option<String> {
        let rest = line.split(&format!("{}: ", name)).nth(1)?;
        Some(rest.split(", ").next()?.trim().trim_matches('"').to_string())
    };
    let ssid = field("SSID")?;
    let freq = field("Frequency").and_then(|f| f.trim_end_matches("MHz").parse::<u32>().ok()).unwrap_or(0);
    let (channel, band) = freq_to_channel(freq);
    Some(Link {
        iface: "wlan0".into(),
        ssid,
        bssid: field("BSSID").unwrap_or_default(),
        channel,
        band,
        dbm: field("RSSI").and_then(|v| v.parse().ok()),
        rate: field("Link speed").unwrap_or_default(),
    })
}

/// Filas como «aa:bb:cc:dd:ee:ff 2412 -45(0:-47/1:-46) 2.345 MiRed [WPA2-PSK-CCMP][ESS]».
fn parse_scan(out: &str) -> Vec<Ap> {
    let mut v = Vec::new();
    for l in out.lines() {
        let t: Vec<&str> = l.split_whitespace().collect();
        if t.len() < 4 || crate::util::normalize_mac(t[0]).is_none() {
            continue;
        }
        let Ok(freq) = t[1].parse::<u32>() else { continue };
        let dbm = t[2].split('(').next().and_then(|d| d.parse::<i32>().ok()).unwrap_or(-100);
        let (flags, ssid_toks): (Vec<&str>, Vec<&str>) = t[4.min(t.len())..].iter().partition(|x| x.starts_with('['));
        let flags = flags.join("");
        let security = if flags.contains("WPA3") || flags.contains("SAE") {
            "WPA3"
        } else if flags.contains("RSN") || flags.contains("WPA2") {
            "WPA2"
        } else if flags.contains("WPA") {
            "WPA"
        } else if flags.contains("WEP") {
            "WEP"
        } else {
            ""
        };
        let (channel, band) = freq_to_channel(freq);
        v.push(Ap { ssid: ssid_toks.join(" "), bssid: t[0].to_uppercase(), channel, band, dbm, security: security.into(), rate: String::new(), in_use: false });
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_android_wifi_and_dns() {
        let scan = "    BSSID              Frequency      RSSI           Age(sec)     SSID                                 Flags\n  aa:bb:cc:dd:ee:ff       2437        -45(0:-47/1:-46)   2.345      Casa Pepe                  [WPA2-PSK-CCMP][RSN-PSK-CCMP][ESS]\n  11:22:33:44:55:66       5180        -70   1.000      Libre  [ESS]\n";
        let aps = parse_scan(scan);
        assert_eq!(aps.len(), 2);
        assert_eq!(aps[0].ssid, "Casa Pepe");
        assert_eq!(aps[0].channel, 6);
        assert_eq!(aps[0].dbm, -45);
        assert_eq!(aps[0].security, "WPA2");
        assert!(aps[1].open());
        let st = "Wifi is connected to \"Casa\"\nWifiInfo: SSID: \"Casa\", BSSID: aa:bb:cc:dd:ee:ff, MAC: 02:00:00:00:00:00, Security type: 2, Supplicant state: COMPLETED, Wi-Fi standard: 11ac, RSSI: -52, Link speed: 433Mbps, Tx Link speed: 433Mbps, Frequency: 5180MHz, Net ID: 0\n";
        let l = parse_status(st).unwrap();
        assert_eq!(l.ssid, "Casa");
        assert_eq!(l.dbm, Some(-52));
        assert_eq!(l.channel, 36);
        let d = parse_dumpsys_dns("  LinkProperties: {InterfaceName: wlan0 LinkAddresses: [ fe80::1/64,192.168.1.40/24 ] DnsAddresses: [ /192.168.1.1,/8.8.8.8 ] Domains: home}");
        assert_eq!(d.len(), 2);
    }
}
