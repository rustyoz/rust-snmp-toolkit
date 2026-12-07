//! snmp-browser: a desktop SNMP MIB browser, query tool and trap viewer built with egui.
//!
//! Usage: `snmp-browser [MIB file or directory ...]`. Directories in `MIBDIRS` are also loaded.
//! Set `SNMP_BROWSER_RENDERER=glow` to force the OpenGL renderer; otherwise wgpu is tried
//! first and OpenGL is used if wgpu can't start.

#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod app;
mod worker;

fn run(renderer: eframe::Renderer, paths: Vec<String>) -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        renderer,
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title("SNMP MIB Browser")
            .with_inner_size([1280.0, 800.0])
            .with_min_inner_size([800.0, 500.0]),
        ..Default::default()
    };
    eframe::run_native("SNMP MIB Browser", options, Box::new(move |cc| Ok(Box::new(app::BrowserApp::new(cc, paths)))))
}

fn main() -> eframe::Result<()> {
    let paths: Vec<String> = std::env::args().skip(1).collect();
    let force_glow = std::env::var("SNMP_BROWSER_RENDERER").is_ok_and(|v| v.eq_ignore_ascii_case("glow"));
    if force_glow {
        return run(eframe::Renderer::Glow, paths);
    }
    match run(eframe::Renderer::Wgpu, paths.clone()) {
        Err(e @ eframe::Error::Wgpu(_)) => {
            eprintln!("wgpu renderer unavailable ({e}); falling back to OpenGL");
            run(eframe::Renderer::Glow, paths)
        }
        r => r,
    }
}
