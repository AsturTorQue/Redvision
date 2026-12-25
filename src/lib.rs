//! RedVisión para Android: el mismo programa que en el escritorio, arrancado como app de
//! Android (NativeActivity). En los demás sistemas esta biblioteca está vacía.
#![cfg(target_os = "android")]
use eframe::egui;

mod android;
mod app;
mod capture;
mod config;
#[allow(dead_code)]
mod desktop;
mod dns;
mod elevate;
mod history;
mod hostcheck;
mod i18n;
mod i18n_de;
mod i18n_fr;
mod ids;
mod lanaudit;
mod monitor;
mod netdiscover;
mod netscan;
mod packet;
mod pages_extra;
mod pages_help;
mod pages_lan;
mod pages_wifi;
mod ping;
mod ports;
mod pwned;
mod report;
mod qoe;
mod security;
mod speedtest;
mod stability;
mod pages_stab;
mod tlscheck;
mod tools;
mod util;
mod widgets;
mod wifi;

use winit::platform::android::activity::AndroidApp;

static APP: std::sync::OnceLock<AndroidApp> = std::sync::OnceLock::new();

/// Enseña u oculta el teclado del teléfono cuando se escribe en un campo de texto.
fn soft_keyboard(show: bool) {
    if let Some(a) = APP.get() {
        if show {
            a.show_soft_input(true);
        } else {
            a.hide_soft_input(true);
        }
    }
}

/// Píxeles que tapan las barras del sistema: arriba (estado) y abajo (navegación).
fn insets() -> (f32, f32) {
    let Some(a) = APP.get() else { return (0.0, 0.0) };
    let r = a.content_rect();
    let h = a.native_window().map(|w| w.height()).unwrap_or(0);
    let top = r.top.max(0) as f32;
    let bottom = if h > 0 && r.bottom > 0 && r.bottom < h { (h - r.bottom) as f32 } else { 0.0 };
    (top, bottom)
}

fn log_error(msg: &str) {
    use std::io::Write;
    let _ = std::fs::create_dir_all(config::dir());
    let line = format!("[{}] {}\n", chrono::Local::now().format("%Y-%m-%d %H:%M:%S"), msg);
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(config::dir().join("error.log")) {
        let _ = f.write_all(line.as_bytes());
    }
}

#[no_mangle]
fn android_main(app: AndroidApp) {
    // Los ajustes y el registro de errores van a la carpeta privada de la app
    if let Some(p) = app.internal_data_path() {
        std::env::set_var("HOME", &p);
        std::env::set_var("XDG_CONFIG_HOME", p.join(".config"));
    }
    std::panic::set_hook(Box::new(|info| log_error(&format!("Error interno: {}", info))));
    let _ = APP.set(app.clone());
    let _ = android::KEYBOARD.set(soft_keyboard);
    let _ = android::INSETS.set(insets);
    // Preguntar por root al empezar, en segundo plano: así el aviso de Magisk/KernelSU sale
    // una sola vez y la interfaz no se queda esperando.
    std::thread::spawn(|| {
        let _ = android::is_root();
    });
    let options = eframe::NativeOptions { android_app: Some(app), ..Default::default() };
    if let Err(e) = eframe::run_native("RedVisión", options, Box::new(|cc| Ok(Box::new(app::NetApp::new(cc, None))))) {
        log_error(&format!("No se pudo abrir la ventana: {}", e));
    }
}
