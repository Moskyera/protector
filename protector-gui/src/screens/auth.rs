use eframe::egui::{self, Color32, RichText};
use protector_core::{
    calibrate_kdf, generate_passphrase, keyfile_is_beside_vault, password_strength,
    password_strength_label, write_new_keyfile, KeyFileDigest, Vault, DEFAULT_PASSPHRASE_WORDS,
    FILE_EXTENSION,
};

use crate::app::{App, Screen};
use crate::screens::password_edit;

pub fn ui_create(app: &mut App, ui: &mut egui::Ui) {
    ui.heading("Start a new vault");
    ui.label(
        RichText::new(
            "Your master password is the only thing that opens this vault. \
             Nobody can reset it for you, so pick one you will not lose.",
        )
        .weak(),
    );
    ui.add_space(12.0);

    ui.horizontal(|ui| {
        ui.label("Call it:");
        ui.text_edit_singleline(&mut app.vault_name);
    });
    path_row(ui, &mut app.vault_path, true);

    ui.add_space(12.0);
    ui.label(RichText::new("Master password").strong());
    // The rules are stated before the user is judged against them. Previously
    // the only way to learn them was to be rejected.
    ui.label(
        RichText::new(
            "At least 12 characters. A few random words is the easiest way \
             to get something both strong and memorable.",
        )
        .small()
        .weak(),
    );

    ui.horizontal(|ui| {
        password_edit(ui, "pw_create", &mut app.auth_password);
        if ui
            .button("Suggest a strong password")
            .on_hover_text("Picks random words for you. Easy to write down, very hard to guess.")
            .clicked()
        {
            let generated = generate_passphrase(DEFAULT_PASSPHRASE_WORDS, "-");
            app.auth_password2.clone_from(&generated);
            app.auth_password = generated;
            app.reveal_secrets = true;
        }
    });

    if app.reveal_secrets && !app.auth_password.is_empty() {
        ui.add_space(4.0);
        ui.label(RichText::new(&app.auth_password).monospace().size(15.0));
        ui.colored_label(
            Color32::from_rgb(255, 200, 100),
            "Write this down on paper before you continue. It is not shown again.",
        );
    }

    let strength = password_strength(&app.auth_password);
    ui.add(egui::ProgressBar::new(strength).desired_width(420.0));
    ui.label(
        RichText::new(password_strength_label(&app.auth_password))
            .small()
            .color(if app.auth_password.is_empty() {
                Color32::GRAY
            } else if strength < 0.5 {
                Color32::from_rgb(255, 140, 140)
            } else {
                Color32::from_rgb(140, 210, 160)
            }),
    );

    ui.add_space(8.0);
    ui.horizontal(|ui| {
        ui.label("Type it again:");
        password_edit(ui, "pw_create_confirm", &mut app.auth_password2);
    });

    // --- second factor ---
    ui.add_space(14.0);
    ui.separator();
    ui.checkbox(
        &mut app.use_keyfile,
        "Also protect this vault with a key file (recommended)",
    );
    if app.use_keyfile {
        ui.label(
            RichText::new(
                "Protector will create a small file and ask you where to put it. \
                 Keep it on a USB stick, not next to the vault. From then on, \
                 opening the vault needs both your password and that file, so a \
                 stolen copy of the vault alone is useless.",
            )
            .small()
            .weak(),
        );
        ui.colored_label(
            Color32::from_rgb(255, 200, 100),
            "Lose the key file and the vault is lost, exactly as if you had forgotten \
             the password. Set up recovery shares straight afterwards.",
        );
    } else {
        ui.label(
            RichText::new(
                "Without it, anyone who copies your vault file can spend as long as \
                 they like guessing your password against it.",
            )
            .small()
            .weak(),
        );
    }

    ui.add_space(12.0);
    ui.colored_label(
        Color32::from_rgb(255, 200, 100),
        "If you forget this password, nobody can reset it and everything in the vault \
         is lost. Once you are in, set up recovery shares so that cannot happen.",
    );

    ui.add_space(12.0);
    ui.horizontal(|ui| {
        if ui.button("Create vault").clicked() {
            do_create(app, ui.ctx());
        }
        if ui.button("Back").clicked() {
            app.screen = Screen::Welcome;
            app.reveal_secrets = false;
            app.clear_auth_fields(ui.ctx());
        }
    });
}

pub fn ui_unlock(app: &mut App, ui: &mut egui::Ui) {
    ui.heading("Open your vault");
    path_row(ui, &mut app.vault_path, false);

    // The header says whether a key file is needed, and reading it needs no
    // password, so the field appears only for vaults that actually use one
    // rather than confusing everybody else.
    let needs_keyfile = protector_core::inspect_vault(app.vault_path.trim())
        .map(|f| f.keyfile_required)
        .unwrap_or(false);

    ui.add_space(8.0);
    ui.horizontal(|ui| {
        ui.label("Master password:");
        let resp = password_edit(ui, "pw_unlock", &mut app.auth_password);
        if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) && !needs_keyfile {
            do_open(app, ui.ctx());
        }
    });

    if needs_keyfile {
        ui.horizontal(|ui| {
            ui.label("Key file:");
            ui.text_edit_singleline(&mut app.keyfile_path);
            if ui.button("Choose…").clicked() {
                if let Some(p) = rfd::FileDialog::new()
                    .set_title("Select your key file")
                    .add_filter("Protector key file", &["key"])
                    .pick_file()
                {
                    app.keyfile_path = p.display().to_string();
                }
            }
        });
        ui.label(
            RichText::new(
                "This vault needs its key file as well as the password. \
                 It is usually on the USB stick you chose when you created the vault.",
            )
            .small()
            .weak(),
        );
    }
    ui.label(
        RichText::new("Opening takes a second or two. That slowness is deliberate: it is what makes guessing your password impractical.")
            .small()
            .weak(),
    );
    ui.add_space(12.0);
    ui.horizontal(|ui| {
        if ui.button("Open").clicked() {
            do_open(app, ui.ctx());
        }
        if ui.button("Back").clicked() {
            app.screen = Screen::Welcome;
            app.clear_auth_fields(ui.ctx());
        }
    });
}

fn path_row(ui: &mut egui::Ui, path: &mut String, save: bool) {
    ui.horizontal(|ui| {
        ui.label(if save { "Save it at:" } else { "Vault file:" });
        ui.text_edit_singleline(path);
        if ui.button("Choose…").clicked() {
            let mut dlg = rfd::FileDialog::new().add_filter("Protector vault", &[FILE_EXTENSION]);
            let picked = if save {
                dlg = dlg.set_file_name("vault.protector");
                dlg.save_file()
            } else {
                dlg.pick_file()
            };
            if let Some(p) = picked {
                *path = p.display().to_string();
            }
        }
    });
}

fn do_create(app: &mut App, ctx: &egui::Context) {
    app.error.clear();
    if app.auth_password != app.auth_password2 {
        app.set_err("The two passwords do not match. Check the second box.");
        return;
    }
    let path = std::path::PathBuf::from(app.vault_path.trim());

    // The key file is created before the vault, so a failure here (cancelled
    // dialog, unwritable drive) leaves nothing behind to clean up.
    let keyfile = if app.use_keyfile {
        match create_keyfile_for(&path) {
            Ok(Some(k)) => Some(k),
            // Cancelled the picker: not an error, just nothing to do yet.
            Ok(None) => return,
            Err(e) => {
                app.set_err(e);
                return;
            }
        }
    } else {
        None
    };

    // Calibrate the KDF to this machine. A faster CPU should buy a more
    // expensive vault, not a faster unlock.
    let kdf = calibrate_kdf(std::time::Duration::from_secs(1));
    let protected = keyfile.is_some();
    match Vault::create_full(&path, &app.auth_password, &app.vault_name, kdf, keyfile) {
        Ok(v) => {
            app.on_vault_unlocked(v);
            app.clear_auth_fields(ctx);
            app.reveal_secrets = false;
            app.screen = Screen::Vault;
            // The first success message is where a new user is most receptive,
            // so it says what to do next instead of reporting KDF parameters.
            app.ok(if protected {
                "Vault created, protected by your password and your key file. \
                 Back up both, separately. Now set up recovery shares, which is \
                 the only way back if you lose either one."
                    .to_string()
            } else {
                format!(
                    "Vault created at {}. Keep a copy of this file somewhere safe, \
                     and set up recovery shares before you rely on it.",
                    path.display()
                )
            });
        }
        Err(e) => app.set_err(e),
    }
}

/// Ask where the key file should live, then generate it there.
///
/// `Ok(None)` means the user cancelled the picker.
fn create_keyfile_for(vault_path: &std::path::Path) -> Result<Option<KeyFileDigest>, String> {
    let Some(dest) = rfd::FileDialog::new()
        .set_title("Where should the key file go? Ideally a USB stick.")
        .add_filter("Protector key file", &["key"])
        .set_file_name("protector.key")
        .save_file()
    else {
        return Ok(None);
    };

    // A key file in the same folder as the vault is not a second factor: whoever
    // copies one copies the other in the same gesture.
    if keyfile_is_beside_vault(&dest, vault_path) {
        return Err(
            "That is the same folder as the vault, so anyone copying the vault would \
             copy the key file too. Choose a different drive, such as a USB stick."
                .into(),
        );
    }

    write_new_keyfile(&dest).map_err(|e| e.to_string())?;
    KeyFileDigest::from_path(&dest)
        .map(Some)
        .map_err(|e| e.to_string())
}

fn do_open(app: &mut App, ctx: &egui::Context) {
    app.error.clear();
    let path = std::path::PathBuf::from(app.vault_path.trim());

    let keyfile_path = app.keyfile_path.trim().to_string();
    let keyfile = if keyfile_path.is_empty() {
        None
    } else {
        match KeyFileDigest::from_path(std::path::Path::new(&keyfile_path)) {
            Ok(k) => Some(k),
            Err(e) => {
                app.set_err(e);
                return;
            }
        }
    };

    match Vault::open_with_keyfile(&path, &app.auth_password, keyfile) {
        Ok(v) => {
            let count = v.list_sorted().len();
            app.on_vault_unlocked(v);
            app.clear_auth_fields(ctx);
            app.screen = Screen::Vault;
            app.ok(match count {
                0 => "Vault open. It is empty, use Add to put something in it.".to_string(),
                1 => "Vault open, 1 item.".to_string(),
                n => format!("Vault open, {n} items."),
            });
        }
        Err(e) => app.set_err(e),
    }
}
