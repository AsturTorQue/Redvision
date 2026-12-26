//! Página «Estabilidad de la conexión».
use crate::app::NetApp;
use crate::i18n::{tf, tr};
use crate::stability::{self, BwMode, Place};
use crate::util::*;
use crate::widgets::*;
use eframe::egui::{self, RichText, Sense, Ui, Vec2};
use std::sync::atomic::Ordering;

/// Reduce una serie a `max` puntos; un hueco con alguna pérdida queda como pérdida.
fn downsample(v: &[Option<f64>], max: usize) -> Vec<Option<f64>> {
    if v.len() <= max {
        return v.to_vec();
    }
    let b = v.len().div_ceil(max);
    v.chunks(b)
        .map(|c| if c.iter().any(|x| x.is_none()) { None } else { c.iter().flatten().cloned().fold(None, |m: Option<f64>, x| Some(m.map_or(x, |m| m.max(x)))) })
        .collect()
}

/// Los últimos 60 segundos de un salto: un cuadrito por ping (rojo = perdido).
fn strip(ui: &mut Ui, recent: &[Option<f64>], avg: f64) {
    let w = 3.0;
    let (rect, _) = ui.allocate_exact_size(Vec2::new(60.0 * w + 2.0, 14.0), Sense::hover());
    let p = ui.painter_at(rect);
    let off = 60 - recent.len().min(60);
    for (i, v) in recent.iter().enumerate() {
        let x = rect.left() + (off + i) as f32 * w;
        let r = egui::Rect::from_min_size(egui::pos2(x, rect.top() + 1.0), Vec2::new(w - 0.8, 12.0));
        let c = match v {
            None => RED(),
            Some(ms) if *ms > avg * 3.0 && *ms > avg + 30.0 => ORANGE(),
            Some(_) => GREEN(),
        };
        p.rect_filled(r, 1.0, c);
    }
}

impl NetApp {
    pub(crate) fn page_stability(&mut self, ui: &mut Ui) {
        page_title(
            ui,
            tr("Estabilidad de la conexión"),
            tr("Vigila durante unos minutos cada salto hasta Internet y el ancho de banda, para encontrar cortes y cuellos de botella"),
        );
        let running = lock(&self.stab).running;
        if std::env::var("REDVISION_STABILITY").is_ok() && !running && lock(&self.stab).started.is_none() && lock(&self.stab).error.is_none() {
            self.stab_minutes = 1;
            self.start_stability(ui.ctx());
        }
        card(ui, "", |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(tr("Destino:"));
                ui.add_enabled(!running, egui::TextEdit::singleline(&mut self.stab_target).hint_text("1.1.1.1").desired_width(150.0));
                ui.add_space(10.0);
                ui.label(tr("Duración:"));
                for m in [1u32, 5, 15, 30, 60] {
                    if ui.add_enabled(!running, egui::SelectableLabel::new(self.stab_minutes == m, format!("{} min", m))).clicked() {
                        self.stab_minutes = m;
                    }
                }
            });
            ui.horizontal_wrapped(|ui| {
                ui.label(tr("Ancho de banda:"));
                for (mode, label) in [(BwMode::Off, "No medir"), (BwMode::Periodic, "5 s cada minuto"), (BwMode::Continuous, "Continuo")] {
                    if ui.add_enabled(!running, egui::SelectableLabel::new(self.stab_bw == mode, tr(label))).clicked() {
                        self.stab_bw = mode;
                    }
                }
                ui.add_space(10.0);
                ui.label(tr("Velocidad contratada (Mbps):"));
                ui.add_enabled(!running, egui::TextEdit::singleline(&mut self.stab_contracted).hint_text(tr("opcional")).desired_width(80.0));
            });
            if self.stab_bw == BwMode::Continuous {
                muted(ui, tr("El modo continuo descarga sin parar: en fibra rápida puede gastar varios GB por minuto. Úsalo si no tienes límite de datos."));
            }
            crate::widgets::row(ui, |ui| {
                if running {
                    if ui.button(RichText::new(tr("Detener")).strong()).clicked() {
                        self.stab_stop.store(true, Ordering::Relaxed);
                    }
                    ui.spinner();
                } else {
                    let btn = egui::Button::new(RichText::new(tr("Empezar la prueba")).strong().color(ON_ACCENT())).fill(ACCENT());
                    if ui.add(btn).clicked() {
                        self.start_stability(ui.ctx());
                    }
                }
                let s = lock(&self.stab);
                if s.started.is_some() || running {
                    let frac = if s.duration > 0 { s.elapsed as f32 / s.duration as f32 } else { 0.0 };
                    ui.add(egui::ProgressBar::new(frac.clamp(0.0, 1.0)).desired_width(220.0).text(format!("{} / {}", stability::fmt_secs(s.elapsed), stability::fmt_secs(s.duration))));
                    if !s.phase.is_empty() {
                        muted(ui, &s.phase);
                    }
                }
            });
            muted(ui, tr("Consejo: haz una prueba con cable y otra por Wi-Fi. Si con cable va bien, el problema es el Wi-Fi."));
        });
        let s = lock(&self.stab);
        if let Some(e) = &s.error {
            notice(ui, e, RED());
        }
        let Some(a) = s.analysis.clone() else {
            drop(s);
            if running {
                ui.add_space(8.0);
                notice(ui, tr("Buscando la ruta hasta el destino…"), ACCENT());
            }
            return;
        };
        ui.add_space(8.0);
        // Resumen
        crate::widgets::columns(ui, 5, |c| {
            let sc = a.score;
            stat(&mut c[0], tr("Estabilidad"), &format!("{}/100", sc), if sc >= 80 { GREEN() } else if sc >= 50 { ORANGE() } else { RED() }, if running { tr("en curso…") } else { tr("resultado final") });
            stat(&mut c[1], tr("Cortes"), &a.outages.len().to_string(), if a.outages.is_empty() { GREEN() } else { RED() }, &a.outages.iter().map(|o| o.len).max().map(|m| tf("el más largo {} s", &[&m])).unwrap_or_else(|| tr("ninguno").into()));
            stat(&mut c[2], tr("Pérdida al destino"), &format!("{:.1}%", a.target_loss), if a.target_loss < 1.0 { GREEN() } else if a.target_loss < 5.0 { ORANGE() } else { RED() }, &s.target);
            stat(&mut c[3], tr("Latencia al destino"), &format!("{:.1} ms", a.target_avg), ACCENT(), &tf("jitter {:.1} ms", &[&a.target_jitter]));
            let bw_sub = match (a.bw_min, &s.bw_error) {
                (Some(m), _) => tf("mínimo {}", &[&fmt_bps(m)]),
                (None, Some(e)) => e.clone(),
                (None, None) => if self.stab_bw == BwMode::Off { tr("no se mide").into() } else { tr("esperando…").into() },
            };
            stat(&mut c[4], tr("Ancho de banda"), &a.bw_median.map(fmt_bps).unwrap_or_else(|| "—".into()), VIOLET(), &bw_sub);
        });
        ui.add_space(8.0);
        // Gráficas
        let gw_idx = stability::gateway_index(&s);
        let target_v: Vec<Option<f64>> = s.hops.iter().find(|h| h.is_target).map(|h| h.samples.iter().map(|x| x.1).collect()).unwrap_or_default();
        let gw_v: Vec<Option<f64>> = gw_idx.map(|i| s.hops[i].samples.iter().map(|x| x.1).collect()).unwrap_or_default();
        let bw_v: Vec<Option<f64>> = s.bw.iter().map(|b| Some(b.1 * 8.0)).collect();
        crate::widgets::columns(ui, 2, |c| {
            card(&mut c[0], tr("Latencia en el tiempo"), |ui| {
                crate::widgets::row(ui, |ui| {
                    ui.label(RichText::new(tr("— destino")).color(ACCENT()));
                    ui.label(RichText::new(tr("— tu router")).color(GREEN()));
                    muted(ui, tr("rojo abajo = paquete perdido"));
                });
                let t = downsample(&target_v, 600);
                let g = downsample(&gw_v, 600);
                line_chart(ui, 190.0, &[Series { values: &t, color: ACCENT(), fill: true }, Series { values: &g, color: GREEN(), fill: false }], &|v| format!("{:.0} ms", v), 10.0);
            });
            card(&mut c[1], tr("Ancho de banda en el tiempo"), |ui| {
                if let (Some(i), Some(l)) = (a.idle_ms, a.load_ms) {
                    ui.label(RichText::new(tf("Latencia en reposo {:.0} ms · descargando {:.0} ms", &[&i, &l])).color(if l - i > 30.0 { ORANGE() } else { GREEN() }));
                } else {
                    muted(ui, if self.stab_bw == BwMode::Off { tr("Elige «5 s cada minuto» o «Continuo» para medirlo.") } else { tr("Se empieza a medir a los 10 segundos.") });
                }
                let b = downsample(&bw_v, 600);
                line_chart(ui, 190.0, &[Series { values: &b, color: VIOLET(), fill: true }], &|v| format!("{:.0} Mbps", v / 1e6), 8e6);
            });
        });
        ui.add_space(8.0);
        // Diagnóstico
        card(ui, tr("Diagnóstico"), |ui| {
            for f in &a.findings {
                crate::widgets::row(ui, |ui| {
                    badge(ui, f.sev.label(), sev_color(f.sev));
                    ui.label(RichText::new(&f.title).strong());
                });
                ui.label(RichText::new(&f.detail).size(12.5).color(SUBTLE()));
                if !f.fix.is_empty() {
                    ui.label(RichText::new(tf("Cómo arreglarlo: {}", &[&f.fix])).color(GREEN()).size(12.5));
                }
                ui.add_space(3.0);
            }
        });
        ui.add_space(8.0);
        // Saltos
        card(ui, tr("Saltos de la ruta (cada uno recibe un ping por segundo)"), |ui| {
            if crate::android::mobile() && ui.available_width() < 700.0 {
                for h in &a.hops {
                    let silent = h.ip == "*" || (h.sent >= 5 && h.loss >= 100.0 && h.role != tr("Destino"));
                    egui::Frame::new().fill(STRIPE()).corner_radius(6.0).inner_margin(egui::Margin::symmetric(8, 6)).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new(format!("{}.", h.n)).color(MUTED()));
                            ui.label(RichText::new(&h.ip).monospace().strong());
                            ui.label(RichText::new(h.role).color(SUBTLE()));
                        });
                        if silent {
                            muted(ui, tr("no responde al ping"));
                        } else {
                            let lc = if h.loss < 1.0 { GREEN() } else if h.loss < 5.0 { ORANGE() } else { RED() };
                            ui.horizontal_wrapped(|ui| {
                                ui.label(RichText::new(format!("{} {:.1}%", tr("Pérdida"), h.loss)).color(lc).strong());
                                ui.label(format!("{} {:.1} ms", tr("Media"), h.avg));
                                ui.label(RichText::new(format!("{} {:.1}", tr("Jitter"), h.jitter)).color(MUTED()));
                            });
                            strip(ui, &h.recent, h.avg.max(1.0));
                        }
                    });
                    ui.add_space(4.0);
                }
            } else {
            egui::Grid::new("stabhops").num_columns(9).spacing([14.0, 4.0]).striped(true).show(ui, |ui| {
                for h in ["#", "IP", "Tramo", "Pérdida", "Media", "Mín", "Máx", "Jitter", "Últimos 60 s"] {
                    ui.label(RichText::new(tr(h)).color(MUTED()).strong());
                }
                ui.end_row();
                for h in &a.hops {
                    ui.label(h.n.to_string());
                    ui.label(RichText::new(&h.ip).monospace());
                    ui.label(RichText::new(h.role).color(SUBTLE()));
                    let silent = h.ip == "*" || (h.sent >= 5 && h.loss >= 100.0 && h.role != tr("Destino"));
                    if silent {
                        muted(ui, tr("no responde al ping"));
                        for _ in 0..5 {
                            ui.label("");
                        }
                    } else {
                        let lc = if h.loss < 1.0 { GREEN() } else if h.loss < 5.0 { ORANGE() } else { RED() };
                        ui.label(RichText::new(format!("{:.1}%", h.loss)).color(lc).strong());
                        ui.label(format!("{:.1} ms", h.avg));
                        ui.label(format!("{:.1}", h.min));
                        ui.label(format!("{:.1}", h.max));
                        ui.label(format!("{:.1}", h.jitter));
                        strip(ui, &h.recent, h.avg.max(1.0));
                    }
                    ui.end_row();
                }
            });
            }
            muted(ui, tr("Si un salto pierde paquetes pero los siguientes no, es normal (no responde a todos los pings). Lo importante es la pérdida que sigue hasta el destino."));
        });
        // Cortes
        if !a.outages.is_empty() {
            ui.add_space(8.0);
            card(ui, tr("Cortes detectados"), |ui| {
                for o in &a.outages {
                    crate::widgets::row(ui, |ui| {
                        badge(ui, &stability::fmt_secs(o.start), if o.place == Place::Local { ORANGE() } else { RED() });
                        ui.label(tf("{} s sin conexión · en {}", &[&o.len, &o.place.label()]));
                    });
                }
            });
        }
        let can_export = !running && !s.hops.is_empty();
        let rows: Vec<Vec<String>> = if can_export {
            let max_sec = s.hops.iter().flat_map(|h| h.samples.iter().map(|x| x.0)).max().unwrap_or(0);
            (0..=max_sec)
                .map(|sec| {
                    let mut r = vec![sec.to_string()];
                    for h in s.hops.iter().filter(|h| h.ip.is_some()) {
                        r.push(match h.samples.iter().find(|x| x.0 == sec) {
                            Some((_, Some(v))) => format!("{:.1}", v),
                            Some((_, None)) => tr("perdido").into(),
                            None => String::new(),
                        });
                    }
                    r.push(s.bw.iter().find(|b| b.0 == sec).map(|b| format!("{:.1}", b.1 * 8.0 / 1e6)).unwrap_or_default());
                    r
                })
                .collect()
        } else {
            Vec::new()
        };
        let mut header: Vec<String> = vec![tr("Segundo").into()];
        header.extend(s.hops.iter().filter(|h| h.ip.is_some()).map(|h| format!("{} {} (ms)", h.n, h.ip.unwrap())));
        header.push(tr("Ancho de banda (Mbps)").into());
        drop(s);
        if can_export {
            ui.add_space(8.0);
            crate::widgets::row(ui, |ui| {
                if ui.button(tr("Exportar CSV")).clicked() {
                    let h: Vec<&str> = header.iter().map(|x| x.as_str()).collect();
                    self.export("estabilidad", &h, rows);
                }
                self.export_notice(ui);
            });
        }
    }

    pub(crate) fn start_stability(&mut self, ctx: &egui::Context) {
        let gateway = lock(&self.info).gateway;
        let target = if self.stab_target.trim().is_empty() { "1.1.1.1".to_string() } else { self.stab_target.trim().to_string() };
        let url = if self.qoe_url.trim().is_empty() { crate::qoe::DEFAULT_DOWN.to_string() } else { self.qoe_url.trim().to_string() };
        let contracted = self.stab_contracted.trim().replace(',', ".").parse::<f64>().ok().filter(|v| *v > 0.0);
        self.export_msg = None;
        stability::start(
            self.stab.clone(),
            self.stab_stop.clone(),
            stability::Params { target, duration_secs: self.stab_minutes * 60, bw_mode: self.stab_bw, url, contracted_mbps: contracted, gateway },
            ctx.clone(),
        );
    }
}

/// Lo que la prueba de estabilidad aporta al informe completo (solo si ha terminado).
pub fn report_part(s: &stability::StabState) -> Option<(i32, Vec<(String, String)>, Vec<crate::lanaudit::LanFinding>)> {
    if s.running {
        return None;
    }
    let a = s.analysis.as_ref()?;
    let mut facts = vec![
        (tr("Destino").to_string(), s.target.clone()),
        (tr("Duración").to_string(), stability::fmt_secs(s.elapsed)),
        (tr("Cortes").to_string(), a.outages.len().to_string()),
        (tr("Pérdida al destino").to_string(), format!("{:.1}%", a.target_loss)),
        (tr("Latencia al destino").to_string(), format!("{:.1} ms · jitter {:.1} ms", a.target_avg, a.target_jitter)),
    ];
    if let Some(m) = a.bw_median {
        facts.push((tr("Ancho de banda").to_string(), format!("{} ({})", fmt_bps(m), tf("mínimo {}", &[&fmt_bps(a.bw_min.unwrap_or(m))]))));
    }
    if let (Some(i), Some(l)) = (a.idle_ms, a.load_ms) {
        facts.push((tr("Latencia al destino").to_string() + " (" + tr("descargando") + ")", format!("{:.0} → {:.0} ms", i, l).replace('→', "->")));
    }
    for h in &a.hops {
        facts.push((format!("{} {} · {}", tr("Salto"), h.n, h.role), if h.sent == 0 { h.ip.clone() } else { format!("{} · {} {:.1}% · {:.1} ms", h.ip, tr("Pérdida"), h.loss, h.avg) }));
    }
    Some((a.score, facts, a.findings.clone()))
}
