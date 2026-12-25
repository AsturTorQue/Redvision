//! Prueba de estabilidad: durante varios minutos hace ping cada segundo a cada salto de la ruta
//! hacia Internet (tu router, la red del proveedor y el destino, como MTR), mide el ancho de banda
//! de forma sostenida, la latencia con la línea cargada (bufferbloat) y la señal Wi-Fi, y
//! diagnostica dónde empiezan los cortes, las pérdidas y los cuellos de botella.
use crate::egui;
use crate::i18n::{tf, tr};
use crate::ids::Sev;
use crate::lanaudit::LanFinding;
use crate::ping;
use crate::util::*;
use std::collections::HashSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, PartialEq)]
pub enum BwMode {
    Off,
    Periodic,
    Continuous,
}

#[derive(Clone)]
pub struct HopData {
    pub n: u32,
    pub ip: Option<Ipv4Addr>,
    pub is_target: bool,
    /// (segundo desde el inicio, latencia o None si se perdió)
    pub samples: Vec<(u32, Option<f64>)>,
}

#[derive(Clone, Default)]
pub struct HopSummary {
    pub n: u32,
    pub ip: String,
    pub role: &'static str,
    pub sent: usize,
    pub loss: f64,
    pub avg: f64,
    pub min: f64,
    pub max: f64,
    pub jitter: f64,
    pub recent: Vec<Option<f64>>,
}

#[derive(Clone, Copy, PartialEq)]
pub enum Place {
    Local,
    Provider,
    Internet,
}

impl Place {
    pub fn label(&self) -> &'static str {
        match self {
            Place::Local => tr("tu red o tu router"),
            Place::Provider => tr("la línea del proveedor"),
            Place::Internet => tr("Internet, más allá de tu proveedor"),
        }
    }
}

#[derive(Clone)]
pub struct Outage {
    pub start: u32,
    pub len: u32,
    pub place: Place,
}

#[derive(Clone, Default)]
pub struct Analysis {
    pub score: i32,
    pub hops: Vec<HopSummary>,
    pub outages: Vec<Outage>,
    pub findings: Vec<LanFinding>,
    pub target_loss: f64,
    pub target_avg: f64,
    pub target_jitter: f64,
    pub bw_median: Option<f64>,
    pub bw_min: Option<f64>,
    pub idle_ms: Option<f64>,
    pub load_ms: Option<f64>,
    pub wifi_dbm: Option<(i32, i32)>,
}

#[derive(Default)]
pub struct StabState {
    pub running: bool,
    pub phase: String,
    pub started: Option<Instant>,
    pub elapsed: u32,
    pub duration: u32,
    pub target: String,
    pub gateway: Option<Ipv4Addr>,
    pub hops: Vec<HopData>,
    /// (segundo, bytes por segundo)
    pub bw: Vec<(u32, f64)>,
    pub loaded: HashSet<u32>,
    pub bw_error: Option<String>,
    pub wifi: Vec<(u32, i32)>,
    pub contracted_mbps: Option<f64>,
    pub analysis: Option<Analysis>,
    pub error: Option<String>,
}

fn median(v: &mut [f64]) -> Option<f64> {
    if v.is_empty() {
        return None;
    }
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    Some(v[v.len() / 2])
}

/// Saltos de la ruta hasta `target` con el traceroute del sistema.
fn route(target: &str, stop: &AtomicBool) -> Vec<(u32, Option<Ipv4Addr>)> {
    let candidates: Vec<(&str, Vec<&str>)> = if cfg!(windows) {
        vec![("tracert", vec!["-d", "-w", "800", "-h", "20", target])]
    } else {
        vec![("traceroute", vec!["-n", "-q", "1", "-w", "1", "-m", "20", target]), ("tracepath", vec!["-n", "-m", "20", target])]
    };
    let mut hops: Vec<(u32, Option<Ipv4Addr>)> = Vec::new();
    let mut started = false;
    for (prog, args) in candidates {
        let Ok(mut child) = command(prog).args(&args).stdout(Stdio::piped()).stderr(Stdio::null()).spawn() else { continue };
        started = true;
        let t0 = Instant::now();
        if let Some(out) = child.stdout.take() {
            for line in BufReader::new(out).lines().map_while(Result::ok) {
                if let Some(h) = ping::parse_hop(&line) {
                    match hops.iter_mut().find(|x| x.0 == h.n) {
                        Some(x) => {
                            if x.1.is_none() {
                                x.1 = h.ip;
                            }
                        }
                        None => hops.push((h.n, h.ip)),
                    }
                    if h.ip.map(|i| i.to_string()) == Some(target.to_string()) {
                        break;
                    }
                }
                if stop.load(Ordering::Relaxed) || t0.elapsed() > Duration::from_secs(60) {
                    break;
                }
            }
        }
        let _ = child.kill();
        let _ = child.wait();
        break;
    }
    if !started {
        // Sin traceroute (Android): la ruta se averigua con ping
        ping::trace_with_ping(target, 20, stop, |h| hops.push((h.n, h.ip)));
        hops.retain(|h| h.1.map(|i| i.to_string()) != Some(target.to_string()));
    }
    hops.sort_by_key(|h| h.0);
    // Quita los saltos sin respuesta del final (el destino se añade aparte)
    while hops.last().map(|h| h.1.is_none()).unwrap_or(false) {
        hops.pop();
    }
    hops
}

/// Descarga durante `secs` segundos (o hasta `stop`) e informa cada segundo de los bytes recibidos.
/// `each_second(bps, warm)`: `warm` es false en el primer segundo de cada conexión (TCP aún acelera).
fn download_for(url: &str, secs: f64, stop: &AtomicBool, mut each_second: impl FnMut(f64, bool)) -> Result<(), String> {
    let (host, port, path) = crate::qoe::parse_url(url).ok_or_else(|| tr("La dirección debe empezar por http://").to_string())?;
    let addr: SocketAddr = (host.as_str(), port).to_socket_addrs().map_err(|e| e.to_string())?.next().ok_or_else(|| tr("Sin dirección").to_string())?;
    let deadline = Instant::now() + Duration::from_secs_f64(secs);
    let mut buf = vec![0u8; 65536];
    while Instant::now() < deadline && !stop.load(Ordering::Relaxed) {
        let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).map_err(|e| tf("No conecta: {}", &[&e]))?;
        s.set_read_timeout(Some(Duration::from_secs(3))).ok();
        s.write_all(format!("GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: RedVision\r\nConnection: close\r\n\r\n", path, host).as_bytes()).map_err(|e| e.to_string())?;
        let mut header = true;
        let mut tick = Instant::now();
        let mut bytes = 0u64;
        let mut warm = false;
        loop {
            if Instant::now() >= deadline || stop.load(Ordering::Relaxed) {
                break;
            }
            let n = match s.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(_) => {
                    // Un parón de 3 s sin datos cuenta como un segundo a cero
                    each_second(0.0, true);
                    break;
                }
            };
            if header {
                if !buf.starts_with(b"HTTP/1.1 200") && !buf.starts_with(b"HTTP/1.0 200") {
                    return Err(tf("El servidor respondió: {}", &[&printable(&buf[..n.min(40)], 40)]));
                }
                header = false;
                tick = Instant::now();
                continue;
            }
            bytes += n as u64;
            let el = tick.elapsed().as_secs_f64();
            if el >= 1.0 {
                each_second(bytes as f64 / el, warm);
                warm = true;
                bytes = 0;
                tick = Instant::now();
            }
        }
    }
    Ok(())
}

pub struct Params {
    pub target: String,
    pub duration_secs: u32,
    pub bw_mode: BwMode,
    pub url: String,
    pub contracted_mbps: Option<f64>,
    pub gateway: Option<Ipv4Addr>,
}

pub fn start(state: Shared<StabState>, stop: Arc<AtomicBool>, p: Params, ctx: egui::Context) {
    stop.store(false, Ordering::Relaxed);
    *lock(&state) = StabState {
        running: true,
        phase: tr("Buscando la ruta hasta el destino…").into(),
        duration: p.duration_secs,
        target: p.target.clone(),
        gateway: p.gateway,
        contracted_mbps: p.contracted_mbps,
        ..Default::default()
    };
    ctx.request_repaint();
    thread::spawn(move || {
        let ip = match ping::resolve(&p.target) {
            Some(IpAddr::V4(ip)) => ip,
            _ => {
                let mut s = lock(&state);
                s.error = Some(tf("No se pudo resolver «{}»", &[&p.target]));
                s.running = false;
                ctx.request_repaint();
                return;
            }
        };
        // 1. Ruta
        let mut hops: Vec<HopData> = route(&ip.to_string(), &stop)
            .into_iter()
            .filter(|h| h.1 != Some(ip))
            .map(|(n, ip)| HopData { n, ip, is_target: false, samples: Vec::new() })
            .collect();
        if hops.is_empty() {
            if let Some(gw) = p.gateway {
                hops.push(HopData { n: 1, ip: Some(gw), is_target: false, samples: Vec::new() });
            }
        }
        let last_n = hops.last().map(|h| h.n).unwrap_or(0);
        hops.push(HopData { n: last_n + 1, ip: Some(ip), is_target: true, samples: Vec::new() });
        let t0 = Instant::now();
        {
            let mut s = lock(&state);
            s.hops = hops.clone();
            s.started = Some(t0);
            s.phase = tr("Midiendo…").into();
        }
        ctx.request_repaint();
        let dur = p.duration_secs as f64;
        let done = Arc::new(AtomicBool::new(false));
        let mut handles = Vec::new();
        // 2. Un hilo por salto: un ping por segundo
        for (i, h) in hops.iter().enumerate() {
            let Some(hip) = h.ip else { continue };
            let (state, stop, done, ctx) = (state.clone(), stop.clone(), done.clone(), ctx.clone());
            handles.push(thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) && !done.load(Ordering::Relaxed) {
                    let next = t0 + Duration::from_secs(t0.elapsed().as_secs() + 1);
                    let rtt = ping::ping_once(&hip.to_string(), 900);
                    let sec = t0.elapsed().as_secs() as u32;
                    lock(&state).hops[i].samples.push((sec, rtt));
                    if i == 0 {
                        ctx.request_repaint();
                    }
                    let now = Instant::now();
                    if next > now {
                        thread::sleep(next - now);
                    }
                }
            }));
        }
        // 3. Ancho de banda
        if p.bw_mode != BwMode::Off {
            let (state, stop, done) = (state.clone(), stop.clone(), done.clone());
            let (url, mode) = (p.url.clone(), p.bw_mode);
            handles.push(thread::spawn(move || {
                // 10 s de reposo para medir la latencia sin carga
                sleep_while(10_000, &stop);
                let mut next_burst = t0.elapsed().as_secs_f64();
                while !stop.load(Ordering::Relaxed) && !done.load(Ordering::Relaxed) {
                    let now = t0.elapsed().as_secs_f64();
                    if now < next_burst {
                        thread::sleep(Duration::from_millis(250));
                        continue;
                    }
                    let secs = if mode == BwMode::Continuous { (dur - now).max(1.0) } else { 5.0 };
                    let r = download_for(&url, secs, &done, |bps, warm| {
                        let sec = t0.elapsed().as_secs() as u32;
                        let mut s = lock(&state);
                        s.loaded.insert(sec);
                        s.loaded.insert(sec.saturating_sub(1));
                        if !warm {
                            return;
                        }
                        s.bw.push((sec, bps));
                    });
                    {
                        let mut s = lock(&state);
                        if let Err(e) = r {
                            s.bw_error = Some(e);
                        }
                    }
                    if stop.load(Ordering::Relaxed) || done.load(Ordering::Relaxed) {
                        break;
                    }
                    next_burst = if mode == BwMode::Continuous { t0.elapsed().as_secs_f64() + 5.0 } else { next_burst + 60.0 };
                }
            }));
        }
        // 4. Señal Wi-Fi cada 15 s y análisis cada 2 s
        let mut last_wifi = -100.0;
        let mut wifi_ok = true;
        loop {
            let el = t0.elapsed().as_secs_f64();
            if stop.load(Ordering::Relaxed) || el >= dur {
                break;
            }
            if wifi_ok && el - last_wifi >= 15.0 {
                last_wifi = el;
                let w = crate::wifi::scan(false);
                match w.current.and_then(|c| c.dbm) {
                    Some(d) => lock(&state).wifi.push((el as u32, d)),
                    None => wifi_ok = false,
                }
            }
            {
                let mut s = lock(&state);
                s.elapsed = el as u32;
                let a = analyze(&s);
                s.analysis = Some(a);
            }
            ctx.request_repaint();
            sleep_while(2000, &stop);
        }
        done.store(true, Ordering::Relaxed);
        {
            lock(&state).phase = tr("Terminando…").into();
        }
        for h in handles {
            let _ = h.join();
        }
        let mut s = lock(&state);
        s.elapsed = (t0.elapsed().as_secs() as u32).min(s.duration);
        let a = analyze(&s);
        s.analysis = Some(a);
        s.running = false;
        s.phase = String::new();
        ctx.request_repaint();
    });
}

fn values(h: &HopData) -> Vec<Option<f64>> {
    h.samples.iter().map(|s| s.1).collect()
}

/// Dónde está un salto: el primero (o el router) es tu red; los 3 siguientes o los de direcciones
/// privadas o CGNAT, el proveedor; el resto, Internet.
fn place_of(idx: usize, ip: Option<Ipv4Addr>, gateway: Option<Ipv4Addr>, gw_idx: usize) -> Place {
    if ip.is_some() && ip == gateway || idx <= gw_idx {
        return Place::Local;
    }
    if let Some(ip) = ip {
        let o = ip.octets();
        if ip.is_private() || (o[0] == 100 && (64..128).contains(&o[1])) {
            return Place::Provider;
        }
    }
    if idx <= gw_idx + 3 {
        Place::Provider
    } else {
        Place::Internet
    }
}

fn push(f: &mut Vec<LanFinding>, sev: Sev, title: String, detail: String, fix: &str) {
    f.push(LanFinding { sev, title, detail, fix: tr(fix).to_string() });
}

/// Posición del router en la ruta: el salto con la IP de la puerta de enlace o, si no aparece
/// (routers con varias IP), el primero.
pub fn gateway_index(s: &StabState) -> Option<usize> {
    s.hops.iter().position(|h| h.ip.is_some() && h.ip == s.gateway).or_else(|| s.hops.first().filter(|h| !h.is_target && h.ip.is_some()).map(|_| 0))
}

pub fn analyze(s: &StabState) -> Analysis {
    let mut a = Analysis::default();
    let mut f: Vec<LanFinding> = Vec::new();
    let gw_idx = gateway_index(s).unwrap_or(0);
    for (i, h) in s.hops.iter().enumerate() {
        let v = values(h);
        let st = ping::stats(&v);
        let role = if h.is_target {
            tr("Destino")
        } else if i == gw_idx {
            tr("Tu router")
        } else {
            place_of(i, h.ip, s.gateway, gw_idx).label()
        };
        a.hops.push(HopSummary {
            n: h.n,
            ip: h.ip.map(|i| i.to_string()).unwrap_or_else(|| "*".into()),
            role,
            sent: st.sent,
            loss: st.loss,
            avg: st.avg,
            min: st.min,
            max: st.max,
            jitter: st.jitter,
            recent: v[v.len().saturating_sub(60)..].to_vec(),
        });
    }
    let Some(target) = s.hops.iter().find(|h| h.is_target) else { return a };
    let ts = ping::stats(&values(target));
    a.target_loss = ts.loss;
    a.target_avg = ts.avg;
    a.target_jitter = ts.jitter;
    if ts.sent < 5 {
        a.score = 100;
        return a;
    }
    let gw = s.hops.get(gw_idx).filter(|h| h.ip.is_some() && !h.is_target);
    let lost_near = |h: &HopData, from: u32, to: u32| -> (usize, usize) {
        let w: Vec<&(u32, Option<f64>)> = h.samples.iter().filter(|x| x.0 + 1 >= from && x.0 <= to + 1).collect();
        (w.iter().filter(|x| x.1.is_none()).count(), w.len())
    };

    // Cortes: 2 o más segundos seguidos sin respuesta del destino
    let mut run_start: Option<u32> = None;
    let mut run_len = 0u32;
    let mut outs: Vec<(u32, u32)> = Vec::new();
    for (sec, v) in &target.samples {
        if v.is_none() {
            if run_start.is_none() {
                run_start = Some(*sec);
            }
            run_len += 1;
        } else {
            if run_len >= 2 {
                outs.push((run_start.unwrap(), run_len));
            }
            run_start = None;
            run_len = 0;
        }
    }
    if run_len >= 2 {
        outs.push((run_start.unwrap(), run_len));
    }
    for (start, len) in outs {
        let end = start + len;
        let mut place = Place::Internet;
        if let Some(g) = gw {
            let (l, n) = lost_near(g, start, end);
            if n > 0 && l * 2 >= n {
                place = Place::Local;
            }
        }
        if place != Place::Local {
            for (i, h) in s.hops.iter().enumerate().skip(gw_idx + 1) {
                if h.is_target || h.ip.is_none() || place_of(i, h.ip, s.gateway, gw_idx) != Place::Provider {
                    continue;
                }
                let (l, n) = lost_near(h, start, end);
                if n > 0 && l * 2 >= n {
                    place = Place::Provider;
                    break;
                }
            }
        }
        a.outages.push(Outage { start, len, place });
    }
    if !a.outages.is_empty() {
        let local = a.outages.iter().filter(|o| o.place == Place::Local).count();
        let isp = a.outages.iter().filter(|o| o.place == Place::Provider).count();
        let longest = a.outages.iter().map(|o| o.len).max().unwrap_or(0);
        let (fix, where_) = if local * 2 >= a.outages.len() {
            ("Revisa el Wi-Fi (acércate al router o usa cable), el cable de red y reinicia el router. Si sigue, prueba con otro equipo para saber si es este ordenador.", tr("En la mayoría también se perdía tu router, así que el corte está en tu red local (Wi-Fi, cable o el propio router)."))
        } else if isp * 2 >= a.outages.len() {
            ("Llama a tu proveedor con este informe: indica la hora de los cortes y el salto donde empiezan.", tr("Tu router respondía, pero la red del proveedor no: el corte está en la línea o en el proveedor."))
        } else {
            ("Si solo pasa con este destino, prueba otro (8.8.8.8, 9.9.9.9). Si pasa con todos, avisa a tu proveedor.", tr("Tu router y tu proveedor respondían: el corte está más lejos, en Internet o en el propio destino."))
        };
        push(&mut f, 
            if a.outages.len() >= 3 || longest >= 10 { Sev::High } else { Sev::Medium },
            tf("{} cortes de conexión (el más largo, {} s)", &[&a.outages.len(), &longest]),
            where_.to_string(),
            fix,
        );
    }

    // ¿Dónde empieza la pérdida? (como MTR: la que sigue hasta el destino)
    if ts.loss >= 1.0 {
        let mut origin: Option<usize> = None;
        for i in 0..s.hops.len() {
            let ok = a.hops[i..].iter().zip(&s.hops[i..]).filter(|(_, h)| h.ip.is_some() && !h.samples.is_empty()).all(|(x, _)| x.loss >= (ts.loss * 0.5).max(0.8));
            if ok && s.hops[i].ip.is_some() && !s.hops[i].samples.is_empty() {
                origin = Some(i);
                break;
            }
        }
        if let Some(i) = origin {
            let h = &a.hops[i];
            let place = if s.hops[i].is_target { Place::Internet } else { place_of(i, s.hops[i].ip, s.gateway, gw_idx) };
            let fix = match place {
                Place::Local => "Prueba con cable en vez de Wi-Fi, cambia el canal Wi-Fi o reinicia el router. Si con cable también pierde, revisa el cable y el router.",
                Place::Provider => "Llama a tu proveedor: la pérdida empieza en su red. Dales la hora y la dirección del salto.",
                Place::Internet => "No depende de ti ni de tu proveedor directo. Si te afecta, prueba otro destino o espera; si dura días, coméntalo a tu proveedor.",
            };
            push(&mut f, 
                if ts.loss >= 5.0 { Sev::High } else { Sev::Medium },
                tf("Se pierde el {:.1}% de los paquetes desde el salto {} ({})", &[&ts.loss, &h.n, &h.ip]),
                tf("La pérdida empieza ahí y sigue hasta el destino: el problema está en {}.", &[&place.label()]),
                fix,
            );
        }
    }
    // Saltos que no responden a todos los pings pero los siguientes sí: normal
    let quiet: Vec<String> = a.hops.iter().enumerate().filter(|(i, x)| x.sent >= 10 && x.loss >= 20.0 && !s.hops[*i].is_target && x.loss > ts.loss * 3.0 + 5.0).map(|(_, x)| x.n.to_string()).collect();
    if !quiet.is_empty() {
        push(&mut f, 
            Sev::Info,
            tf("Los saltos {} no contestan a todos los pings", &[&quiet.join(", ")]),
            tr("Como los siguientes saltos sí responden, no es un problema: muchos routers de Internet dan poca prioridad a los pings.").into(),
            "",
        );
    }
    // Red local lenta o inestable
    if let Some(g) = gw {
        let gs = ping::stats(&values(g));
        if gs.sent >= 10 && (gs.avg > 15.0 || gs.jitter > 10.0 || gs.p95 > 100.0) {
            push(&mut f, 
                Sev::Medium,
                tf("La conexión hasta tu router es irregular (media {:.1} ms, jitter {:.1} ms)", &[&gs.avg, &gs.jitter]),
                tr("Con cable debería estar por debajo de 2 ms y estable. Suele ser Wi-Fi con interferencias, señal débil o un router saturado.").into(),
                "Prueba con cable; si mejora, cambia el canal o la banda del Wi-Fi (5 GHz) o acerca el router.",
            );
        }
    }
    // Retardo que se dispara dentro del proveedor
    let mut prev: Option<f64> = None;
    for (i, h) in a.hops.iter().enumerate() {
        if h.sent < 10 || h.loss > 50.0 {
            continue;
        }
        if let Some(p) = prev {
            let place = if s.hops[i].is_target { Place::Internet } else { place_of(i, s.hops[i].ip, s.gateway, gw_idx) };
            if place == Place::Provider && h.avg - p > 40.0 && ts.avg > h.avg * 0.8 {
                push(&mut f, 
                    Sev::Low,
                    tf("El retardo sube {:.0} ms en el salto {} ({})", &[&(h.avg - p), &h.n, &h.ip]),
                    tr("Es dentro de la red de tu proveedor y se arrastra hasta el destino: ese tramo va lento o saturado.").into(),
                    "Si se repite a la misma hora (por la noche), es saturación del proveedor; coméntaselo.",
                );
                break;
            }
        }
        prev = Some(h.avg);
    }
    // Jitter alto hacia Internet
    if ts.jitter > 30.0 {
        push(&mut f, 
            Sev::Medium,
            tf("La latencia varía mucho ({:.0} ms de jitter)", &[&ts.jitter]),
            tr("Las videollamadas y los juegos se cortan o van a saltos aunque la velocidad sea buena.").into(),
            "Mira en la tabla de saltos dónde empieza a subir el jitter: si es en tu router, es tu red; si es después, el proveedor.",
        );
    }
    // Bufferbloat: latencia con la línea cargada frente a en reposo
    let split = |h: &HopData| -> (Vec<f64>, Vec<f64>) {
        let mut idle = Vec::new();
        let mut load = Vec::new();
        for (sec, v) in &h.samples {
            if let Some(v) = v {
                if s.loaded.contains(sec) {
                    load.push(*v);
                } else {
                    idle.push(*v);
                }
            }
        }
        (idle, load)
    };
    let (mut idle, mut load) = split(target);
    if idle.len() >= 5 && load.len() >= 3 {
        let (i, l) = (median(&mut idle).unwrap(), median(&mut load).unwrap());
        a.idle_ms = Some(i);
        a.load_ms = Some(l);
        let delta = l - i;
        if delta > 30.0 {
            let local = gw
                .map(|g| {
                    let (mut gi, mut gl) = split(g);
                    match (median(&mut gi), median(&mut gl)) {
                        (Some(a), Some(b)) => b - a > delta * 0.6,
                        _ => false,
                    }
                })
                .unwrap_or(false);
            push(&mut f, 
                if delta > 100.0 { Sev::High } else { Sev::Medium },
                tf("Al descargar, la latencia sube de {:.0} a {:.0} ms (bufferbloat)", &[&i, &l]),
                if local { tr("También sube hasta tu router: el Wi-Fi o el router se atascan con la carga.").to_string() } else { tr("La línea se satura: mientras alguien descarga, todo lo demás (llamadas, juegos, web) va lento.").to_string() },
                "Activa SQM/QoS (o «Smart Queue») en el router y limita un poco la velocidad; si el router no lo tiene, uno que lo tenga lo arregla.",
            );
        }
    }
    // Ancho de banda
    let mut bws: Vec<f64> = s.bw.iter().map(|b| b.1).filter(|v| *v > 0.0).collect();
    if !bws.is_empty() {
        let med = median(&mut bws).unwrap();
        let min = s.bw.iter().map(|b| b.1).fold(f64::MAX, f64::min);
        a.bw_median = Some(med);
        a.bw_min = Some(min);
        let dips: Vec<String> = s.bw.iter().filter(|b| b.1 < med * 0.5).take(6).map(|b| fmt_secs(b.0)).collect();
        if s.bw.len() >= 3 && !dips.is_empty() {
            push(&mut f, 
                Sev::Medium,
                tf("El ancho de banda cae a ratos: de {} a {}", &[&fmt_bps(med), &fmt_bps(min)]),
                tf("Caídas a menos de la mitad en: {}. Compara con la gráfica de latencia: si coinciden con pérdidas en tu router, es la red local.", &[&dips.join(", ")]),
                "Repite la prueba con cable. Si con cable es estable, el cuello de botella es el Wi-Fi; si no, el router o la línea.",
            );
        }
        if let Some(c) = s.contracted_mbps {
            let pct = med * 8.0 / 1e6 / c * 100.0;
            if pct < 70.0 {
                push(&mut f, 
                    if pct < 40.0 { Sev::High } else { Sev::Medium },
                    tf("Recibes el {:.0}% de lo contratado ({} de {:.0} Mbps)", &[&pct, &fmt_bps(med), &c]),
                    if s.wifi.is_empty() { tr("Con cable, la diferencia es de la línea, del router o del servidor de prueba.").to_string() } else { tr("Estás por Wi-Fi, que a menudo es el cuello de botella: prueba con cable para saber si es la línea.").to_string() },
                    "Prueba a otra hora y con cable. Si con cable sigue bajo, reclama a tu proveedor con estos datos.",
                );
            }
        }
    }
    // Señal Wi-Fi
    if !s.wifi.is_empty() {
        let mn = s.wifi.iter().map(|w| w.1).min().unwrap();
        let mx = s.wifi.iter().map(|w| w.1).max().unwrap();
        a.wifi_dbm = Some((mn, mx));
        if mn < -70 {
            push(&mut f, Sev::Medium, tf("Señal Wi-Fi débil ({} dBm)", &[&mn]), tr("Por debajo de -70 dBm hay cortes, reintentos y menos velocidad.").into(), "Acércate al router, quita obstáculos o pon un repetidor o un sistema mesh.");
        } else if mx - mn >= 15 {
            push(&mut f, Sev::Low, tf("La señal Wi-Fi varía mucho (de {} a {} dBm)", &[&mn, &mx]), tr("Algo se interpone a ratos (puertas, personas, microondas) o el equipo cambia de punto de acceso.").into(), "Prueba en otra posición o con cable.");
        }
    }
    if f.iter().all(|x| x.sev == Sev::Info) {
        push(&mut f, Sev::Info, tr("La conexión ha sido estable").into(), tr("Sin cortes, sin pérdidas importantes y con la latencia estable en toda la ruta.").into(), "");
    }
    f.sort_by(|x, y| y.sev.cmp(&x.sev));
    // Puntuación
    let mut score = 100.0;
    score -= (ts.loss * 4.0).min(40.0);
    score -= (a.outages.len() as f64 * 10.0).min(40.0);
    score -= if ts.jitter > 30.0 { 10.0 } else if ts.jitter > 15.0 { 4.0 } else { 0.0 };
    for x in &f {
        score -= match x.sev {
            Sev::Critical | Sev::High => 6.0,
            Sev::Medium => 3.0,
            _ => 0.0,
        };
    }
    a.score = score.clamp(0.0, 100.0) as i32;
    a.findings = f;
    a
}

pub fn fmt_secs(s: u32) -> String {
    format!("{}:{:02}", s / 60, s % 60)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn hop(n: u32, ip: [u8; 4], target: bool, loss_every: Option<u32>, ms: f64) -> HopData {
        let samples = (0..120).map(|i| (i, if loss_every.map(|e| i % e == 0).unwrap_or(false) { None } else { Some(ms) })).collect();
        HopData { n, ip: Some(Ipv4Addr::from(ip)), is_target: target, samples }
    }
    #[test]
    fn finds_where_loss_starts() {
        let mut s = StabState { gateway: Some(Ipv4Addr::new(192, 168, 1, 1)), ..Default::default() };
        s.hops = vec![
            hop(1, [192, 168, 1, 1], false, None, 1.0),
            hop(2, [80, 58, 0, 1], false, Some(10), 8.0),
            hop(3, [80, 58, 0, 9], false, Some(10), 9.0),
            hop(4, [1, 1, 1, 1], true, Some(10), 12.0),
        ];
        let a = analyze(&s);
        assert!((a.target_loss - 10.0).abs() < 0.1);
        assert!(a.findings.iter().any(|f| f.title.contains(" 2 ") && f.detail.contains(Place::Provider.label())), "{:?}", a.findings.iter().map(|f| f.title.clone()).collect::<Vec<_>>());
    }
    #[test]
    fn outage_blamed_on_local_network() {
        let mut s = StabState { gateway: Some(Ipv4Addr::new(192, 168, 1, 1)), ..Default::default() };
        let mut g = hop(1, [192, 168, 1, 1], false, None, 1.0);
        let mut t = hop(2, [1, 1, 1, 1], true, None, 12.0);
        for i in 50..56 {
            g.samples[i].1 = None;
            t.samples[i].1 = None;
        }
        s.hops = vec![g, t];
        let a = analyze(&s);
        assert_eq!(a.outages.len(), 1);
        assert!(a.outages[0].place == Place::Local && a.outages[0].len == 6);
    }
    /// Prueba real de 20 s: `cargo test -- --ignored --nocapture stability_live`
    #[test]
    #[ignore]
    fn stability_live() {
        let state = shared(StabState::default());
        let stop = Arc::new(AtomicBool::new(false));
        let info = crate::util::detect();
        start(state.clone(), stop, Params { target: "1.1.1.1".into(), duration_secs: 25, bw_mode: BwMode::Continuous, url: crate::qoe::DEFAULT_DOWN.into(), contracted_mbps: None, gateway: info.gateway }, egui::Context::default());
        while lock(&state).running {
            std::thread::sleep(Duration::from_millis(500));
        }
        let s = lock(&state);
        let a = s.analysis.clone().unwrap();
        for h in &a.hops {
            println!("{:>2} {:<16} {:<30} loss {:>5.1}% avg {:>6.1} jit {:>5.1} n={}", h.n, h.ip, h.role, h.loss, h.avg, h.jitter, h.sent);
        }
        println!("bw {:?} med {:?} idle {:?} load {:?} err {:?}", s.bw.len(), a.bw_median.map(fmt_bps), a.idle_ms, a.load_ms, s.bw_error);
        for f in &a.findings {
            println!("[{:?}] {} — {}", f.sev, f.title, f.detail);
        }
    }
}
