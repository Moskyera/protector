//! Recovery shares.
//!
//! This is the hardest screen to explain and the most valuable feature in the
//! app, which is a bad combination. It used to describe itself in terms of DEKs,
//! thresholds and rotation, so the people who most needed it (anyone who might
//! forget a master password) had no way to tell that it was for them.
//!
//! It also told users to copy codes it gave them no way to copy.

use eframe::egui::{self, Color32, RichText};
use protector_core::{Share, Vault, FILE_EXTENSION};

use crate::app::{App, Screen};
use crate::screens::{password_edit, secret_multiline};

pub fn ui_shamir_setup(app: &mut App, ui: &mut egui::Ui) {
    let has_shares = !app.shamir_shares_out.is_empty();

    ui.horizontal(|ui| {
        // Leaving is blocked while unsaved shares are on screen: they cannot be
        // shown again, and the previous version let one stray click lose them.
        if ui.button("← Back").clicked() {
            if has_shares && !app.confirm_destructive {
                app.set_err(
                    "Save or write down your shares first. They are not shown again. \
                     Tick the box below if you have them safe.",
                );
            } else {
                app.confirm_destructive = false;
                app.screen = Screen::Vault;
                app.clear_shamir_buffers();
                app.touch();
            }
        }
        ui.heading("Recovery shares");
    });

    if !has_shares {
        ui.label("A way back into your vault if you ever forget your master password.");
        ui.add_space(8.0);
        ui.label(
            "Protector splits a spare key into several pieces. You store them in \
             different places: with family, in a safe, at work. Bring back enough \
             of them and your vault opens, even with the password forgotten.",
        );
        ui.add_space(4.0);
        ui.label(
            RichText::new(
                "Any pieces fewer than the number you choose are worthless on their own. \
                 They reveal nothing at all, not even a hint.",
            )
            .weak(),
        );
        ui.add_space(12.0);

        ui.horizontal(|ui| {
            ui.label("Make");
            ui.add(egui::Slider::new(&mut app.shamir_n, 2..=16));
            ui.label("pieces in total,");
        });
        ui.horizontal(|ui| {
            ui.label("and require");
            ui.add(egui::Slider::new(&mut app.shamir_k, 2..=10));
            ui.label("of them to get back in.");
        });
        if app.shamir_n < app.shamir_k {
            app.shamir_n = app.shamir_k;
        }
        ui.add_space(4.0);
        ui.label(
            RichText::new(format!(
                "So: {} pieces to keep in {} different places, any {} of which open the vault. \
                 Losing up to {} of them is survivable.",
                app.shamir_n,
                app.shamir_n,
                app.shamir_k,
                app.shamir_n.saturating_sub(app.shamir_k),
            ))
            .color(Color32::from_rgb(140, 200, 255)),
        );

        ui.add_space(12.0);
        ui.colored_label(
            Color32::from_rgb(255, 200, 100),
            "Anyone who collects enough pieces can open your vault without your password. \
             Keep them apart.",
        );
        ui.add_space(8.0);
        // A share opens the vault with no password, so minting one costs the
        // master password. Without this, seconds at an unattended unlocked
        // machine buy permanent, password-independent access.
        ui.horizontal(|ui| {
            ui.label("Confirm your master password:");
            password_edit(ui, "pw_shamir_confirm", &mut app.auth_password);
        });
        ui.add_space(6.0);
        ui.add_enabled_ui(!app.auth_password.is_empty(), |ui| {
            if ui.button("Create my recovery shares").clicked() {
                do_shamir_setup(app, ui.ctx());
            }
        });
        if app.vault.as_ref().is_some_and(|v| v.shamir_info().0) {
            ui.add_space(8.0);
            ui.label(
                RichText::new(
                    "This vault already has recovery shares. Making new ones cancels \
                     the old set: the pieces you handed out will stop working.",
                )
                .weak(),
            );
        }
        return;
    }

    // --- shares exist and must be preserved before leaving ---
    ui.add_space(4.0);
    ui.colored_label(
        Color32::from_rgb(255, 200, 100),
        "Here they are. This is the only time they are shown.",
    );
    ui.label(format!(
        "Store each line somewhere different. Any {} of them will open your vault.",
        app.shamir_k
    ));
    ui.add_space(8.0);

    egui::ScrollArea::vertical()
        .max_height(220.0)
        .show(ui, |ui| {
            for (i, s) in app.shamir_shares_out.iter().enumerate() {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(format!("Piece {}", i + 1)).strong());
                    ui.label(RichText::new(s).monospace().small());
                });
            }
        });

    ui.add_space(10.0);
    let mut copy_all = false;
    let mut save_file = false;
    ui.horizontal(|ui| {
        if ui
            .button("Copy all")
            .on_hover_text("Clipboard clears itself shortly afterwards")
            .clicked()
        {
            copy_all = true;
        }
        if ui
            .button("Save to a file…")
            .on_hover_text("Plain text. Put it on a USB stick, not on this computer.")
            .clicked()
        {
            save_file = true;
        }
    });

    ui.add_space(10.0);
    ui.checkbox(
        &mut app.confirm_destructive,
        "I have written these down or saved them somewhere safe",
    );

    if copy_all {
        let joined = app.shamir_shares_out.join("\n");
        app.copy_secret(&joined, "recovery shares");
    }
    if save_file {
        do_save_shares(app);
    }
}

pub fn ui_shamir_recover(app: &mut App, ui: &mut egui::Ui) {
    ui.heading("Get back in with recovery shares");
    ui.label(
        "Use this if you have forgotten your master password but kept the pieces \
         you were given when you set up recovery shares.",
    );
    ui.add_space(12.0);

    ui.horizontal(|ui| {
        ui.label("Vault file:");
        ui.text_edit_singleline(&mut app.vault_path);
        if ui.button("Choose…").clicked() {
            if let Some(p) = rfd::FileDialog::new()
                .add_filter("Protector vault", &[FILE_EXTENSION])
                .pick_file()
            {
                app.vault_path = p.display().to_string();
            }
        }
    });

    ui.add_space(8.0);
    ui.label("Paste your pieces, one per line:");
    secret_multiline(ui, "shamir_recover_input", &mut app.shamir_recover_input);
    let pasted = app
        .shamir_recover_input
        .lines()
        .filter(|l| !l.trim().is_empty())
        .count();
    ui.label(
        RichText::new(match pasted {
            0 => "No pieces pasted yet.".to_string(),
            1 => "1 piece pasted.".to_string(),
            n => format!("{n} pieces pasted."),
        })
        .small()
        .weak(),
    );

    ui.add_space(12.0);
    ui.label(RichText::new("Choose a new master password").strong());
    ui.horizontal(|ui| {
        password_edit(ui, "pw_recover_new", &mut app.auth_password);
    });
    ui.horizontal(|ui| {
        ui.label("Type it again:");
        password_edit(ui, "pw_recover_confirm", &mut app.auth_password2);
    });

    ui.add_space(8.0);
    ui.colored_label(
        Color32::from_rgb(255, 200, 100),
        "Recovering replaces your old password and cancels the pieces you are using now. \
         Set up fresh recovery shares afterwards.",
    );

    ui.add_space(12.0);
    ui.horizontal(|ui| {
        if ui.button("Get back in").clicked() {
            do_recover(app, ui.ctx());
        }
        if ui.button("Back").clicked() {
            app.screen = Screen::Welcome;
            app.clear_auth_fields(ui.ctx());
            app.clear_shamir_buffers();
        }
    });
}

fn do_save_shares(app: &mut App) {
    let Some(dest) = rfd::FileDialog::new()
        .add_filter("Text file", &["txt"])
        .set_file_name("protector-recovery-shares.txt")
        .save_file()
    else {
        return;
    };

    let k = app.shamir_k;
    let body = format!(
        "Protector recovery shares\n\
         =========================\n\n\
         Any {k} of the pieces below will open the vault WITHOUT the master password.\n\
         Store them in separate places. Anyone who collects {k} of them has your vault.\n\n\
         {}\n",
        app.shamir_shares_out
            .iter()
            .enumerate()
            .map(|(i, s)| format!("Piece {}: {}", i + 1, s))
            .collect::<Vec<_>>()
            .join("\n")
    );

    // Not std::fs::write: that creates 0644 on Unix (world-readable) and inherits
    // the parent's ACL on Windows. This file holds every share in one place, so
    // it is worth more than the vault itself. write_new_private applies the same
    // owner-only permissions the vault gets, and refuses to clobber.
    match protector_core::atomic_fs::write_new_private(&dest, body.as_bytes()) {
        Ok(()) => {
            app.confirm_destructive = true;
            app.ok(format!(
                "Saved to {}. This file is NOT encrypted: move it to a USB stick or \
                 print it, then delete it from this computer.",
                dest.display()
            ));
        }
        Err(e) => app.set_err(e),
    }
}

fn do_shamir_setup(app: &mut App, ctx: &egui::Context) {
    app.error.clear();
    let k = app.shamir_k;
    let n = app.shamir_n;
    let password = std::mem::take(&mut app.auth_password);

    if let Some(v) = app.vault.as_mut() {
        // configure_shamir persists before returning: shares are only shown once
        // the rotation they belong to is committed to disk.
        match v.configure_shamir(&password, k, n) {
            Ok(shares) => {
                app.shamir_shares_out = shares.iter().map(Share::to_portable).collect();
                app.confirm_destructive = false;
                app.touch();
                app.ok(format!(
                    "Done. {n} pieces created, any {k} of them will open your vault."
                ));
            }
            Err(e) => app.set_err(e),
        }
    }
    app.clear_auth_fields(ctx);
}

fn do_recover(app: &mut App, ctx: &egui::Context) {
    app.error.clear();
    if app.auth_password != app.auth_password2 {
        app.set_err("The two passwords do not match. Check the second box.");
        return;
    }
    let shares: Result<Vec<Share>, _> = app
        .shamir_recover_input
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty())
        .map(Share::from_portable)
        .collect();
    let shares = match shares {
        Ok(s) => s,
        Err(e) => {
            app.set_err(format!(
                "One of the pieces could not be read. Check for a missing or \
                 mistyped character, and paste one piece per line. ({e})"
            ));
            return;
        }
    };
    let path = std::path::PathBuf::from(app.vault_path.trim());
    match Vault::recover_with_shares(&path, &shares, &app.auth_password) {
        Ok(v) => {
            app.on_vault_unlocked(v);
            app.clear_auth_fields(ctx);
            app.clear_shamir_buffers();
            app.screen = Screen::Vault;
            app.ok(
                "You are back in, with the new master password you just chose. \
                 The pieces you used no longer work, so set up new recovery shares.",
            );
        }
        Err(e) => app.set_err(e),
    }
}
