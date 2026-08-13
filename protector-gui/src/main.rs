//! Protector desktop GUI: thin entry point.

mod app;
mod capture_guard;
mod clipboard;
mod screens;

fn main() -> eframe::Result<()> {
    protector_core::panic_guard::install();
    // Before any secret is loaded: deny same-user processes the right to
    // read this one's memory. Best-effort, never fatal.
    let _ = protector_core::process_hardening::harden();
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_inner_size([980.0, 680.0])
            .with_min_inner_size([720.0, 480.0])
            .with_title("Protector"),
        ..Default::default()
    };
    eframe::run_native(
        "Protector",
        options,
        Box::new(|cc| Ok(Box::new(app::App::new(cc)))),
    )
}
