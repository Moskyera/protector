use eframe::egui;

use crate::app::{App, Screen};
use crate::screens::password_edit;

pub fn ui_change_password(app: &mut App, ui: &mut egui::Ui) {
    ui.horizontal(|ui| {
        if ui.button("← Back").clicked() {
            app.screen = Screen::Vault;
            app.clear_auth_fields(ui.ctx());
            app.touch();
        }
        ui.heading("Change master password");
    });
    ui.horizontal(|ui| {
        ui.label("Current:");
        password_edit(ui, "pw_change_current", &mut app.auth_password);
    });
    ui.horizontal(|ui| {
        ui.label("New:");
        password_edit(ui, "pw_change_new", &mut app.auth_password2);
    });
    ui.horizontal(|ui| {
        ui.label("Confirm new:");
        password_edit(ui, "pw_change_confirm", &mut app.change_confirm);
    });
    if ui.button("Change password").clicked() {
        do_change(app, ui.ctx());
    }
}

fn do_change(app: &mut App, ctx: &egui::Context) {
    app.error.clear();
    if app.auth_password2 != app.change_confirm {
        app.set_err("New passwords do not match");
        return;
    }
    if let Some(v) = app.vault.as_mut() {
        match v.change_password(&app.auth_password, &app.auth_password2) {
            Ok(()) => {
                app.clear_auth_fields(ctx);
                app.screen = Screen::Vault;
                app.touch();
                app.ok("Master password changed");
            }
            Err(e) => app.set_err(e),
        }
    }
}
