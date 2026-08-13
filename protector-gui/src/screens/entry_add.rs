use eframe::egui;
use protector_core::{generate_bip39, generate_password, EntryDraft, PasswordPolicy};
use zeroize::Zeroize;

use crate::app::{App, Screen};
use crate::screens::{password_edit, secret_multiline};

pub fn ui_add(app: &mut App, ui: &mut egui::Ui) {
    let editing = app.draft.editing();

    let has_content = draft_has_content(&app.draft);

    ui.horizontal(|ui| {
        if ui.button("← Cancel").clicked() {
            // Discarding a half-typed seed phrase because of one stray click is
            // not recoverable, so a filled form asks first.
            if has_content && !app.confirm_destructive {
                app.set_err(
                    "You have unsaved typing here. Tick the box at the bottom to \
                     discard it, or press Save.",
                );
            } else {
                app.confirm_destructive = false;
                app.draft.zeroize_secrets();
                app.draft = EntryDraft::default();
                crate::screens::clear_secret_undo(ui.ctx());
                app.screen = if editing.is_some() {
                    Screen::ViewEntry
                } else {
                    Screen::Vault
                };
                app.touch();
            }
        }
        ui.heading(if editing.is_some() {
            "Edit item"
        } else {
            "Add something to the vault"
        });
    });

    // Changing type on an existing entry would discard its secrets, so the
    // tabs are creation-only.
    if editing.is_none() {
        ui.label(egui::RichText::new("What are you saving?").small().weak());
        ui.horizontal_wrapped(|ui| {
            kind_tab(ui, app, "password", "Login");
            kind_tab(ui, app, "secure_note", "Note");
            kind_tab(ui, app, "api_key", "API key");
            kind_tab(ui, app, "totp", "Two-factor code");
            kind_tab(ui, app, "recovery_codes", "Backup codes");
            kind_tab(ui, app, "seed_phrase", "Crypto recovery phrase");
            kind_tab(ui, app, "custom", "Other");
        });
    } else {
        ui.label(
            egui::RichText::new(format!("Type: {}", kind_label(app.draft.type_name())))
                .weak()
                .small(),
        );
    }
    ui.separator();

    ui.horizontal(|ui| {
        ui.label("Name it:");
        ui.add(
            egui::TextEdit::singleline(app.draft.title_mut())
                .hint_text("what you will recognise it by, e.g. \"Gmail\""),
        );
    });
    ui.horizontal(|ui| {
        ui.label("Folder:");
        ui.add(
            egui::TextEdit::singleline(&mut app.draft.common_mut().folder)
                .desired_width(140.0)
                .hint_text("optional"),
        );
        ui.label("Tags:");
        ui.add(
            egui::TextEdit::singleline(&mut app.draft.common_mut().tags)
                .desired_width(140.0)
                .hint_text("optional, comma separated"),
        );
    });
    ui.checkbox(
        &mut app.draft.common_mut().favorite,
        "Pin to the top of my list",
    );

    let mut flash_ok: Option<&'static str> = None;
    let mut flash_err: Option<String> = None;
    let confirmed_overwrite = app.confirm_destructive;

    match &mut app.draft {
        EntryDraft::Password {
            username,
            password,
            url,
            notes,
            totp,
            ..
        } => {
            field(ui, "Username or email:", username);
            ui.horizontal(|ui| {
                ui.label("Password:");
                password_edit(ui, "draft_password", password);
                if ui
                    .button("Suggest one")
                    .on_hover_text("Makes a strong random password for this account")
                    .clicked()
                {
                    *password = generate_password(&PasswordPolicy::default());
                }
            });
            field(ui, "Website:", url);
            ui.horizontal(|ui| {
                ui.label("Two-factor setup code:");
                password_edit(ui, "draft_login_totp", totp);
            });
            ui.label(
                egui::RichText::new(
                    "Optional. This is the long code the site shows next to the QR image \
                     when you turn on two-factor, not the 6 digits you type in.",
                )
                .small()
                .weak(),
            );
            field(ui, "Notes:", notes);
        }
        EntryDraft::SecureNote { body, .. } => {
            ui.label("Note:");
            secret_multiline(ui, "draft_note_body", body);
        }
        EntryDraft::ApiKey {
            service,
            key,
            notes,
            ..
        } => {
            field(ui, "Service:", service);
            ui.horizontal(|ui| {
                ui.label("Key:");
                password_edit(ui, "draft_api_key", key);
            });
            field(ui, "Notes:", notes);
        }
        EntryDraft::Totp {
            issuer,
            account,
            secret,
            ..
        } => {
            field(ui, "Website or app:", issuer);
            field(ui, "Account:", account);
            ui.horizontal(|ui| {
                ui.label("Setup code:");
                password_edit(ui, "draft_totp_secret", secret);
            });
            ui.label(
                egui::RichText::new(
                    "The long code shown next to the QR image, not the 6 digits. \
                     Protector will then show you the 6-digit code whenever you need it.",
                )
                .small()
                .weak(),
            );
        }
        EntryDraft::RecoveryCodes {
            service,
            codes,
            notes,
            ..
        } => {
            field(ui, "Service:", service);
            ui.label("Codes, one per line:");
            secret_multiline(ui, "draft_recovery_codes", codes);
            field(ui, "Notes:", notes);
        }
        EntryDraft::SeedPhrase {
            network,
            mnemonic,
            notes,
            word_count,
            ..
        } => {
            field(ui, "Which wallet or coin:", network);
            ui.label("Recovery phrase:");
            secret_multiline(ui, "draft_mnemonic", mnemonic);
            ui.label(
                egui::RichText::new(
                    "Type or paste the words your wallet gave you, separated by spaces.",
                )
                .small()
                .weak(),
            );

            ui.add_space(6.0);
            ui.collapsing("I need a brand new phrase instead", |ui| {
                ui.label(
                    egui::RichText::new(
                        "Only for setting up a NEW wallet. This replaces whatever is \
                         typed above and cannot be undone.",
                    )
                    .color(egui::Color32::from_rgb(255, 200, 100)),
                );
                ui.horizontal(|ui| {
                    ui.label("How many words:");
                    ui.add(egui::Slider::new(word_count, 12..=24).step_by(3.0));
                });
                let occupied = !mnemonic.trim().is_empty();
                if occupied && !confirmed_overwrite {
                    // The old one-click button could wipe a pasted wallet phrase
                    // with no confirmation and no way back. That is the most
                    // valuable thing anyone puts in this app.
                    ui.label(
                        egui::RichText::new(
                            "There is already a phrase above. Tick the box at the \
                             bottom of the form first if you really want to replace it.",
                        )
                        .weak(),
                    );
                }
                let allowed = !occupied || confirmed_overwrite;
                ui.add_enabled_ui(allowed, |ui| {
                    if ui.button("Create a new phrase").clicked() {
                        match generate_bip39(*word_count) {
                            Ok(m) => {
                                *mnemonic = m;
                                flash_ok = Some(
                                    "New phrase created. Write it down on paper before saving.",
                                );
                            }
                            Err(e) => flash_err = Some(e.to_string()),
                        }
                    }
                });
            });
            field(ui, "Notes:", notes);
        }
        EntryDraft::Custom {
            label,
            value,
            notes,
            ..
        } => {
            field(ui, "Label:", label);
            ui.horizontal(|ui| {
                ui.label("Value:");
                password_edit(ui, "draft_custom_value", value);
            });
            field(ui, "Notes:", notes);
        }
    }

    if let Some(m) = flash_ok {
        app.ok(m);
    }
    if let Some(e) = flash_err {
        app.set_err(e);
    }

    // --- custom fields ---
    ui.separator();
    ui.collapsing("Anything else to store with this?", |ui| {
        ui.label(
            egui::RichText::new(
                "PINs, account numbers, security answers: anything that belongs \
                 with this item. Tick Hide for the ones that are secret.",
            )
            .small()
            .weak(),
        );
        let mut remove: Option<usize> = None;
        for (i, f) in app.draft.common_mut().fields.iter_mut().enumerate() {
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut f.name)
                        .desired_width(140.0)
                        .hint_text("what it is"),
                );
                if f.secret {
                    ui.add(
                        egui::TextEdit::singleline(&mut f.value)
                            .password(true)
                            .id(egui::Id::new(("protector.custom_field", i)))
                            .hint_text("value"),
                    );
                } else {
                    ui.add(egui::TextEdit::singleline(&mut f.value).hint_text("value"));
                }
                ui.checkbox(&mut f.secret, "Hide")
                    .on_hover_text("Shows as dots until you choose to reveal it");
                if ui.small_button("Remove").clicked() {
                    remove = Some(i);
                }
            });
        }
        if let Some(i) = remove {
            let mut dropped = app.draft.common_mut().fields.remove(i);
            dropped.name.zeroize();
            dropped.value.zeroize();
        }
        if ui.button("Add a field").clicked() {
            app.draft
                .common_mut()
                .fields
                .push(protector_core::CustomField::new("", "", false));
        }
    });

    ui.add_space(12.0);
    ui.horizontal(|ui| {
        if ui
            .button(if editing.is_some() {
                "Save changes"
            } else {
                "Save to vault"
            })
            .clicked()
        {
            save_draft(app, ui.ctx());
        }
        if has_content {
            ui.checkbox(
                &mut app.confirm_destructive,
                "Allow discarding or replacing what I typed",
            );
        }
    });
    if editing.is_some() {
        ui.label(
            egui::RichText::new(
                "Your previous version is kept, so you can go back to it from the \
                 item's History.",
            )
            .weak()
            .small(),
        );
    }
}

/// Human label for a stored type name.
fn kind_label(type_name: &str) -> &'static str {
    match type_name {
        "secure_note" => "Note",
        "api_key" => "API key",
        "totp" => "Two-factor code",
        "recovery_codes" => "Backup codes",
        "seed_phrase" => "Crypto recovery phrase",
        "custom" => "Other",
        _ => "Login",
    }
}

/// Whether the form holds anything the user would be upset to lose.
fn draft_has_content(draft: &EntryDraft) -> bool {
    if !draft.title().trim().is_empty() {
        return true;
    }
    match draft {
        EntryDraft::Password {
            username,
            password,
            url,
            notes,
            totp,
            ..
        } => [username, password, url, notes, totp]
            .iter()
            .any(|s| !s.trim().is_empty()),
        EntryDraft::SecureNote { body, .. } => !body.trim().is_empty(),
        EntryDraft::ApiKey {
            service,
            key,
            notes,
            ..
        } => [service, key, notes].iter().any(|s| !s.trim().is_empty()),
        EntryDraft::Totp {
            issuer,
            account,
            secret,
            ..
        } => [issuer, account, secret]
            .iter()
            .any(|s| !s.trim().is_empty()),
        EntryDraft::RecoveryCodes {
            service,
            codes,
            notes,
            ..
        } => [service, codes, notes].iter().any(|s| !s.trim().is_empty()),
        EntryDraft::SeedPhrase {
            network,
            mnemonic,
            notes,
            ..
        } => [network, mnemonic, notes]
            .iter()
            .any(|s| !s.trim().is_empty()),
        EntryDraft::Custom {
            label,
            value,
            notes,
            ..
        } => [label, value, notes].iter().any(|s| !s.trim().is_empty()),
    }
}

fn kind_tab(ui: &mut egui::Ui, app: &mut App, kind: &'static str, label: &str) {
    let selected = app.draft.type_name() == kind;
    if ui.selectable_label(selected, label).clicked() && !selected {
        app.draft.switch_kind(kind);
    }
}

fn field(ui: &mut egui::Ui, label: &str, value: &mut String) {
    ui.horizontal(|ui| {
        ui.label(label);
        ui.text_edit_singleline(value);
    });
}

fn save_draft(app: &mut App, ctx: &egui::Context) {
    app.error.clear();
    let draft = app.draft.clone();
    let editing = draft.editing();

    let Some(v) = app.vault.as_mut() else {
        return;
    };

    // Validation happens inside update_entry / into_entry, before anything is
    // mutated. A rejected save leaves both the entry and the draft alone so the
    // user can fix the field rather than retype the form.
    let outcome = match editing {
        Some(id) => v.update_entry(&id, draft).map(|()| id),
        None => draft.into_entry().map(|e| v.add_entry(e)),
    };

    let id = match outcome {
        Ok(id) => id,
        Err(e) => {
            app.set_err(e);
            return;
        }
    };

    match v.save() {
        Ok(()) => {
            app.draft.zeroize_secrets();
            app.draft = EntryDraft::default();
            app.confirm_destructive = false;
            crate::screens::clear_secret_undo(ctx);
            app.selected = Some(id);
            app.screen = if editing.is_some() {
                Screen::ViewEntry
            } else {
                Screen::Vault
            };
            app.touch();
            app.ok(if editing.is_some() {
                "Saved. Your previous version is in this item's History."
            } else {
                "Saved to your vault."
            });
        }
        Err(e) => app.set_err(e),
    }
}
