use eframe::egui::{self, Color32, RichText, Sense};
use protector_core::{generate_totp, EntryKind};
use uuid::Uuid;

use crate::app::{App, Screen};

pub fn ui_view(app: &mut App, ui: &mut egui::Ui) {
    let id = match app.selected {
        Some(id) => id,
        None => {
            app.screen = Screen::Vault;
            return;
        }
    };

    let entry = match app.vault.as_ref().and_then(|v| v.get_entry(&id)).cloned() {
        Some(e) => e,
        None => {
            app.set_err("Entry not found");
            app.screen = Screen::Vault;
            return;
        }
    };

    let mut go_back = false;
    let mut do_delete = false;
    let mut do_edit = false;
    let mut restore_revision: Option<usize> = None;
    let mut copy: Option<(String, String)> = None;

    ui.horizontal(|ui| {
        if ui.button("← Back").clicked() {
            go_back = true;
        }
        ui.heading(&entry.title);
        ui.label(format!("[{}]", entry.kind.display_name()));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui
                .button("Move to Deleted")
                .on_hover_text("You can get it back from Deleted for 30 days")
                .clicked()
            {
                do_delete = true;
            }
            if ui.button("Edit").clicked() {
                do_edit = true;
            }
        });
    });
    ui.horizontal(|ui| {
        ui.label(format!(
            "Created {} · Updated {}",
            entry.created_display(),
            entry.updated_display()
        ));
        if let Some(folder) = &entry.folder {
            ui.label(RichText::new(format!("· {folder}")).weak());
        }
        if !entry.tags.is_empty() {
            ui.label(RichText::new(format!("· {}", entry.tags.join(", "))).weak());
        }
    });
    ui.checkbox(&mut app.reveal_secrets, "Show the hidden values");
    ui.separator();

    match &entry.kind {
        EntryKind::Password {
            username,
            password,
            url,
            notes,
            totp,
        } => {
            row_copy(
                ui,
                &format!("Username: {username}"),
                username,
                "username",
                &mut copy,
            );
            let shown = if app.reveal_secrets {
                password.clone()
            } else {
                "••••••••".into()
            };
            row_copy(
                ui,
                &format!("Password: {shown}"),
                password,
                "password",
                &mut copy,
            );
            if !url.is_empty() {
                row_copy(ui, &format!("URL: {url}"), url, "url", &mut copy);
            }
            if !totp.is_empty() {
                ui.separator();
                live_totp(ui, totp, 30, 6, &mut copy);
            }
            if !notes.is_empty() {
                ui.label(format!("Notes: {notes}"));
            }
        }
        EntryKind::SecureNote { body } => {
            if app.reveal_secrets {
                ui.label(body);
                if ui.button("Copy note").clicked() {
                    copy = Some((body.clone(), "note".into()));
                }
            } else {
                ui.label("•••• (reveal to show)");
            }
        }
        EntryKind::ApiKey {
            service,
            key,
            notes,
        } => {
            ui.label(format!("Service: {service}"));
            let shown = if app.reveal_secrets {
                key.clone()
            } else {
                "••••••••".into()
            };
            row_copy(ui, &format!("Key: {shown}"), key, "API key", &mut copy);
            if !notes.is_empty() {
                ui.label(format!("Notes: {notes}"));
            }
        }
        EntryKind::Totp {
            secret,
            issuer,
            account,
            period,
            digits,
        } => {
            ui.label(format!("Issuer: {issuer}"));
            ui.label(format!("Account: {account}"));
            ui.label(format!("Period: {period}s · Digits: {digits}"));
            live_totp(ui, secret, *period, *digits, &mut copy);
            if app.reveal_secrets {
                row_copy(
                    ui,
                    &format!("Secret: {secret}"),
                    secret,
                    "TOTP secret",
                    &mut copy,
                );
            } else {
                ui.label("Secret: ••••••••");
            }
        }
        EntryKind::RecoveryCodes {
            service,
            codes,
            notes,
        } => {
            ui.label(format!("Service: {service}"));
            if app.reveal_secrets {
                for (i, c) in codes.iter().enumerate() {
                    row_copy(
                        ui,
                        &format!("  [{:02}] {c}", i + 1),
                        c,
                        "recovery code",
                        &mut copy,
                    );
                }
                if ui.button("Copy all").clicked() {
                    copy = Some((codes.join("\n"), "recovery codes".into()));
                }
            } else {
                ui.label(format!("•••• {} codes hidden", codes.len()));
            }
            if !notes.is_empty() {
                ui.label(format!("Notes: {notes}"));
            }
        }
        EntryKind::SeedPhrase {
            mnemonic,
            passphrase,
            network,
            notes,
        } => {
            ui.colored_label(
                Color32::from_rgb(255, 180, 80),
                "Seed phrase: treat as cash",
            );
            if !network.is_empty() {
                ui.label(format!("Network: {network}"));
            }
            if app.reveal_secrets {
                ui.label(format!("Mnemonic: {mnemonic}"));
                if ui.button("Copy mnemonic").clicked() {
                    copy = Some((mnemonic.clone(), "seed phrase".into()));
                }
                if !passphrase.is_empty() {
                    ui.label(format!("Passphrase: {passphrase}"));
                }
            } else {
                ui.label("•••• mnemonic hidden");
            }
            if !notes.is_empty() {
                ui.label(format!("Notes: {notes}"));
            }
        }
        EntryKind::Custom {
            label,
            value,
            notes,
        } => {
            ui.label(format!("Label: {label}"));
            let shown = if app.reveal_secrets {
                value.clone()
            } else {
                "••••••••".into()
            };
            row_copy(ui, &format!("Value: {shown}"), value, "value", &mut copy);
            if !notes.is_empty() {
                ui.label(format!("Notes: {notes}"));
            }
        }
    }

    // --- custom fields ---
    if !entry.fields.is_empty() {
        ui.separator();
        for field in &entry.fields {
            let shown = if field.secret && !app.reveal_secrets {
                "••••••••".to_string()
            } else {
                field.value.clone()
            };
            row_copy(
                ui,
                &format!("{}: {shown}", field.name),
                &field.value,
                &field.name,
                &mut copy,
            );
        }
    }

    // --- revision history ---
    if !entry.history.is_empty() {
        ui.separator();
        egui::CollapsingHeader::new(format!("Earlier versions ({})", entry.history.len())).show(
            ui,
            |ui| {
                for (i, rev) in entry.history.iter().enumerate() {
                    ui.horizontal(|ui| {
                        // "[0] replaced <date>" left it ambiguous whether 0 was
                        // the newest or the oldest, next to a button that
                        // overwrites whatever is current.
                        ui.label(if i == 0 {
                            format!("Previous version, replaced {}", rev.replaced_display())
                        } else {
                            format!(
                                "{} versions back, replaced {}",
                                i + 1,
                                rev.replaced_display()
                            )
                        });
                        ui.label(RichText::new(&rev.title).weak());
                        if ui
                            .small_button("Put this back")
                            .on_hover_text(
                                "Makes this the current version. What you have now is kept, so you can undo this too.",
                            )
                            .clicked()
                        {
                            restore_revision = Some(i);
                        }
                    });
                }
            },
        );
    }

    if go_back {
        app.screen = Screen::Vault;
        app.reveal_secrets = false;
        app.touch();
    }
    if do_edit {
        if let Some(e) = app.vault.as_ref().and_then(|v| v.get_entry(&id)) {
            app.draft = protector_core::EntryDraft::from_entry(e);
            app.screen = Screen::AddEntry;
            app.reveal_secrets = false;
            app.touch();
        }
    }
    if do_delete {
        delete_entry(app, id);
    }
    if let Some(index) = restore_revision {
        restore_entry_revision(app, id, index);
    }
    if let Some((text, label)) = copy {
        app.copy_secret(&text, &label);
    }

    let _ = ui.interact(ui.max_rect(), ui.id().with("view_touch"), Sense::hover());
    if ui.input(|i| i.pointer.any_down()) {
        app.touch();
    }
}

fn row_copy(
    ui: &mut egui::Ui,
    label: &str,
    value: &str,
    copy_label: &str,
    copy: &mut Option<(String, String)>,
) {
    ui.horizontal(|ui| {
        ui.label(label);
        if ui.small_button("Copy").clicked() {
            *copy = Some((value.to_string(), copy_label.into()));
        }
    });
}

/// Live TOTP code with its countdown, shared by standalone TOTP entries and
/// logins that carry a seed.
fn live_totp(
    ui: &mut egui::Ui,
    secret: &str,
    period: u32,
    digits: u32,
    copy: &mut Option<(String, String)>,
) {
    match generate_totp(secret, period, digits) {
        Ok(totp) => {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Live code:").strong());
                ui.label(
                    RichText::new(&totp.code)
                        .size(36.0)
                        .color(Color32::from_rgb(120, 220, 160))
                        .monospace()
                        .strong(),
                );
                if ui.button("Copy code").clicked() {
                    *copy = Some((totp.code.clone(), "TOTP code".into()));
                }
            });
            ui.add(
                egui::ProgressBar::new(1.0 - totp.progress)
                    .text(format!("{}s remaining", totp.remaining_secs))
                    .desired_width(280.0),
            );
        }
        Err(e) => {
            ui.colored_label(Color32::from_rgb(255, 120, 120), format!("TOTP error: {e}"));
        }
    }
}

fn delete_entry(app: &mut App, id: Uuid) {
    if let Some(v) = app.vault.as_mut() {
        match v.trash_entry(&id) {
            Ok(title) => match v.save() {
                Ok(()) => {
                    app.selected = None;
                    app.screen = Screen::Vault;
                    app.touch();
                    app.ok(format!(
                        "Moved '{title}' to Deleted. You can get it back from there."
                    ));
                }
                Err(err) => app.set_err(err),
            },
            Err(e) => app.set_err(e),
        }
    }
}

fn restore_entry_revision(app: &mut App, id: Uuid, index: usize) {
    if let Some(v) = app.vault.as_mut() {
        let restored = v
            .get_entry_mut(&id)
            .ok_or_else(|| protector_core::ProtectorError::EntryNotFound(id.to_string()))
            .and_then(|e| e.restore_revision(index));
        match restored {
            Ok(()) => {
                match v.save() {
                    Ok(()) => {
                        app.touch();
                        app.ok("Put back. The version you had before this is still in Earlier versions.");
                    }
                    Err(e) => app.set_err(e),
                }
            }
            Err(e) => app.set_err(e),
        }
    }
}
