//! Protector desktop GUI (egui/eframe).
//! Native Windows/Linux binary — no browser engine required.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use eframe::egui::{self, Color32, RichText, Sense, Vec2};
use protector_core::{
    default_vault_path, generate_bip39, generate_password, generate_totp, password_strength,
    validate_bip39_mnemonic, Entry, EntryKind, PasswordPolicy, Share, Vault, FILE_EXTENSION,
};
use uuid::Uuid;

/// Tracks a clipboard write so we can clear it after a timeout (only if still our text).
struct ClipboardWatch {
    text: String,
    set_at: Instant,
    clear_after: Duration,
}

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([980.0, 680.0])
            .with_min_inner_size([720.0, 480.0])
            .with_title("Protector"),
        ..Default::default()
    };
    eframe::run_native(
        "Protector",
        options,
        Box::new(|cc| Ok(Box::new(ProtectorApp::new(cc)))),
    )
}

#[derive(Default)]
enum Screen {
    #[default]
    Welcome,
    Create,
    Unlock,
    Vault,
    AddEntry,
    ViewEntry,
    ShamirSetup,
    ShamirRecover,
    ChangePassword,
}

#[derive(Clone, Copy, PartialEq)]
enum AddKind {
    Password,
    Note,
    ApiKey,
    Totp,
    Recovery,
    Seed,
    Custom,
}

struct ProtectorApp {
    screen: Screen,
    status: String,
    error: String,

    // paths / auth
    vault_path: String,
    master_password: String,
    master_password2: String,
    vault_name: String,

    vault: Option<Vault>,
    unlocked_at: Option<Instant>,
    auto_lock_secs: u64,

    // list / search
    search: String,
    selected: Option<Uuid>,
    reveal_secrets: bool,

    // add form
    add_kind: AddKind,
    f_title: String,
    f_username: String,
    f_password: String,
    f_url: String,
    f_notes: String,
    f_service: String,
    f_key: String,
    f_issuer: String,
    f_account: String,
    f_secret: String,
    f_codes: String,
    f_mnemonic: String,
    f_network: String,
    f_label: String,
    f_value: String,
    gen_seed_words: u8,

    // shamir
    shamir_k: u8,
    shamir_n: u8,
    shamir_shares_out: Vec<String>,
    shamir_recover_input: String,
    shamir_new_password: String,
    shamir_new_password2: String,

    // change pw
    old_password: String,
    new_password: String,
    new_password2: String,

    // clipboard auto-clear
    clipboard: Option<ClipboardWatch>,
    clipboard_clear_secs: u64,
}

impl ProtectorApp {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let mut style = (*cc.egui_ctx.style()).clone();
        style.visuals.dark_mode = true;
        cc.egui_ctx.set_style(style);

        Self {
            screen: Screen::Welcome,
            status: "Protector — quantum-resistant vault".into(),
            error: String::new(),
            vault_path: default_vault_path_string(),
            master_password: String::new(),
            master_password2: String::new(),
            vault_name: "My Vault".into(),
            vault: None,
            unlocked_at: None,
            auto_lock_secs: 300,
            search: String::new(),
            selected: None,
            reveal_secrets: false,
            add_kind: AddKind::Password,
            f_title: String::new(),
            f_username: String::new(),
            f_password: String::new(),
            f_url: String::new(),
            f_notes: String::new(),
            f_service: String::new(),
            f_key: String::new(),
            f_issuer: String::new(),
            f_account: String::new(),
            f_secret: String::new(),
            f_codes: String::new(),
            f_mnemonic: String::new(),
            f_network: String::new(),
            f_label: String::new(),
            f_value: String::new(),
            gen_seed_words: 12,
            shamir_k: 3,
            shamir_n: 5,
            shamir_shares_out: Vec::new(),
            shamir_recover_input: String::new(),
            shamir_new_password: String::new(),
            shamir_new_password2: String::new(),
            old_password: String::new(),
            new_password: String::new(),
            new_password2: String::new(),
            clipboard: None,
            clipboard_clear_secs: 45,
        }
    }

    fn clear_secrets(&mut self) {
        self.master_password.clear();
        self.master_password2.clear();
        self.old_password.clear();
        self.new_password.clear();
        self.new_password2.clear();
        self.shamir_new_password.clear();
        self.shamir_new_password2.clear();
        self.f_password.clear();
        self.f_key.clear();
        self.f_secret.clear();
        self.f_mnemonic.clear();
        self.f_codes.clear();
        self.reveal_secrets = false;
    }

    fn copy_to_clipboard(&mut self, text: &str, label: &str) {
        match arboard::Clipboard::new() {
            Ok(mut cb) => {
                if let Err(e) = cb.set_text(text.to_string()) {
                    self.set_err(format!("Clipboard error: {e}"));
                    return;
                }
                let secs = self
                    .vault
                    .as_ref()
                    .map(|v| v.settings().clipboard_clear_secs)
                    .unwrap_or(self.clipboard_clear_secs)
                    .max(5);
                self.clipboard_clear_secs = secs;
                self.clipboard = Some(ClipboardWatch {
                    text: text.to_string(),
                    set_at: Instant::now(),
                    clear_after: Duration::from_secs(secs),
                });
                self.touch();
                self.ok(format!(
                    "Copied {label} — clipboard auto-clears in {secs}s"
                ));
            }
            Err(e) => self.set_err(format!("Clipboard unavailable: {e}")),
        }
    }

    fn check_clipboard_clear(&mut self) {
        let Some(watch) = self.clipboard.as_ref() else {
            return;
        };
        if watch.set_at.elapsed() < watch.clear_after {
            return;
        }
        let our_text = watch.text.clone();
        self.clipboard = None;
        if let Ok(mut cb) = arboard::Clipboard::new() {
            // Only clear if the clipboard still holds what we put there
            // (don't wipe if the user copied something else).
            match cb.get_text() {
                Ok(current) if current == our_text => {
                    let _ = cb.set_text(String::new());
                    self.status = "Clipboard cleared.".into();
                }
                _ => {
                    self.status = "Clipboard auto-clear skipped (content changed).".into();
                }
            }
        }
    }

    fn clipboard_remaining_secs(&self) -> Option<u64> {
        self.clipboard.as_ref().map(|w| {
            let elapsed = w.set_at.elapsed();
            if elapsed >= w.clear_after {
                0
            } else {
                (w.clear_after - elapsed).as_secs() + 1
            }
        })
    }

    fn lock(&mut self) {
        // Clear clipboard on lock if it still holds our secret
        if let Some(watch) = self.clipboard.take() {
            if let Ok(mut cb) = arboard::Clipboard::new() {
                if cb.get_text().ok().as_deref() == Some(watch.text.as_str()) {
                    let _ = cb.set_text(String::new());
                }
            }
        }
        self.vault = None;
        self.selected = None;
        self.unlocked_at = None;
        self.clear_secrets();
        self.screen = Screen::Unlock;
        self.status = "Vault locked.".into();
    }

    fn check_auto_lock(&mut self) {
        if let (Some(vault), Some(at)) = (&self.vault, self.unlocked_at) {
            let secs = vault.settings().auto_lock_secs.max(30);
            if at.elapsed() > Duration::from_secs(secs) {
                self.lock();
                self.error = "Auto-locked due to inactivity.".into();
            }
        }
    }

    fn touch(&mut self) {
        self.unlocked_at = Some(Instant::now());
    }

    fn set_err(&mut self, e: impl ToString) {
        self.error = e.to_string();
    }

    fn ok(&mut self, msg: impl Into<String>) {
        self.error.clear();
        self.status = msg.into();
    }
}

impl eframe::App for ProtectorApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.check_auto_lock();
        self.check_clipboard_clear();

        egui::TopBottomPanel::top("top").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.heading(RichText::new("🛡 Protector").color(Color32::from_rgb(100, 200, 255)));
                ui.label(RichText::new("AES-256-GCM · Argon2id · Shamir · TOTP").weak().small());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if self.vault.is_some() {
                        if ui.button("Lock").clicked() {
                            self.lock();
                        }
                        if ui.button("Export…").clicked() {
                            self.do_export();
                        }
                        if ui.button("Shamir").clicked() {
                            self.screen = Screen::ShamirSetup;
                            self.touch();
                        }
                        if ui.button("Password").clicked() {
                            self.screen = Screen::ChangePassword;
                            self.touch();
                        }
                    }
                });
            });
            if !self.status.is_empty() {
                ui.label(RichText::new(&self.status).color(Color32::from_rgb(160, 220, 160)));
            }
            if !self.error.is_empty() {
                ui.colored_label(Color32::from_rgb(255, 120, 120), &self.error);
            }
        });

        egui::TopBottomPanel::bottom("bottom").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(
                        "No backdoor: lost password + no Shamir shares = permanent data loss (by design).",
                    )
                    .small()
                    .weak(),
                );
                if let Some(secs) = self.clipboard_remaining_secs() {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.colored_label(
                            Color32::from_rgb(255, 200, 100),
                            format!("📋 Clipboard clears in {secs}s"),
                        );
                    });
                }
            });
        });

        let viewing_totp = matches!(self.screen, Screen::ViewEntry)
            && self.selected.and_then(|id| {
                self.vault
                    .as_ref()
                    .and_then(|v| v.get_entry(&id))
                    .map(|e| matches!(e.kind, EntryKind::Totp { .. }))
            })
            .unwrap_or(false);

        egui::CentralPanel::default().show(ctx, |ui| match self.screen {
            Screen::Welcome => self.ui_welcome(ui),
            Screen::Create => self.ui_create(ui),
            Screen::Unlock => self.ui_unlock(ui),
            Screen::Vault => self.ui_vault(ui),
            Screen::AddEntry => self.ui_add(ui),
            Screen::ViewEntry => self.ui_view(ui),
            Screen::ShamirSetup => self.ui_shamir_setup(ui),
            Screen::ShamirRecover => self.ui_shamir_recover(ui),
            Screen::ChangePassword => self.ui_change_password(ui),
        });

        // Faster refresh for live TOTP + clipboard countdown
        if viewing_totp || self.clipboard.is_some() {
            ctx.request_repaint_after(Duration::from_millis(200));
        } else {
            ctx.request_repaint_after(Duration::from_secs(1));
        }
    }
}

impl ProtectorApp {
    fn ui_welcome(&mut self, ui: &mut egui::Ui) {
        ui.vertical_centered(|ui| {
            ui.add_space(40.0);
            ui.heading("Welcome to Protector");
            ui.label("Local quantum-resistant secret vault for Windows & Linux.");
            ui.add_space(12.0);
            ui.label("• Passwords, notes, API keys, TOTP, recovery codes");
            ui.label("• Crypto seed phrases (BIP39)");
            ui.label("• Shamir secret sharing recovery");
            ui.label("• Portable .protector backup file");
            ui.add_space(24.0);

            if ui
                .add_sized(Vec2::new(260.0, 36.0), egui::Button::new("Create new vault"))
                .clicked()
            {
                self.screen = Screen::Create;
                self.error.clear();
            }
            ui.add_space(8.0);
            if ui
                .add_sized(Vec2::new(260.0, 36.0), egui::Button::new("Open existing vault"))
                .clicked()
            {
                self.screen = Screen::Unlock;
                self.error.clear();
            }
            ui.add_space(8.0);
            if ui
                .add_sized(
                    Vec2::new(260.0, 36.0),
                    egui::Button::new("Recover with Shamir shares"),
                )
                .clicked()
            {
                self.screen = Screen::ShamirRecover;
                self.error.clear();
            }
        });
    }

    fn ui_create(&mut self, ui: &mut egui::Ui) {
        ui.heading("Create vault");
        ui.horizontal(|ui| {
            ui.label("Path:");
            ui.text_edit_singleline(&mut self.vault_path);
            if ui.button("Browse…").clicked() {
                if let Some(p) = rfd::FileDialog::new()
                    .add_filter("Protector vault", &[FILE_EXTENSION])
                    .set_file_name("vault.protector")
                    .save_file()
                {
                    self.vault_path = p.display().to_string();
                }
            }
        });
        ui.horizontal(|ui| {
            ui.label("Name:");
            ui.text_edit_singleline(&mut self.vault_name);
        });
        ui.horizontal(|ui| {
            ui.label("Master password:");
            ui.add(egui::TextEdit::singleline(&mut self.master_password).password(true));
        });
        let strength = password_strength(&self.master_password);
        ui.add(egui::ProgressBar::new(strength).text(format!("Strength {:.0}%", strength * 100.0)));
        ui.horizontal(|ui| {
            ui.label("Confirm:");
            ui.add(egui::TextEdit::singleline(&mut self.master_password2).password(true));
        });
        ui.add_space(8.0);
        ui.colored_label(
            Color32::from_rgb(255, 200, 100),
            "If you forget this password and have no Shamir shares, the vault is gone forever.",
        );
        ui.add_space(12.0);
        ui.horizontal(|ui| {
            if ui.button("Create").clicked() {
                self.do_create();
            }
            if ui.button("Back").clicked() {
                self.screen = Screen::Welcome;
                self.clear_secrets();
            }
        });
    }

    fn ui_unlock(&mut self, ui: &mut egui::Ui) {
        ui.heading("Unlock vault");
        ui.horizontal(|ui| {
            ui.label("Path:");
            ui.text_edit_singleline(&mut self.vault_path);
            if ui.button("Browse…").clicked() {
                if let Some(p) = rfd::FileDialog::new()
                    .add_filter("Protector vault", &[FILE_EXTENSION])
                    .pick_file()
                {
                    self.vault_path = p.display().to_string();
                }
            }
        });
        ui.horizontal(|ui| {
            ui.label("Master password:");
            let resp = ui.add(egui::TextEdit::singleline(&mut self.master_password).password(true));
            if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                self.do_open();
            }
        });
        ui.add_space(12.0);
        ui.horizontal(|ui| {
            if ui.button("Unlock").clicked() {
                self.do_open();
            }
            if ui.button("Back").clicked() {
                self.screen = Screen::Welcome;
                self.clear_secrets();
            }
        });
    }

    fn ui_vault(&mut self, ui: &mut egui::Ui) {
        let (name, count, shamir_label, items) = {
            let Some(vault) = self.vault.as_ref() else {
                self.screen = Screen::Welcome;
                return;
            };
            let (sh, k, n) = vault.shamir_info();
            let shamir_label = if sh {
                Some(format!("· Shamir {k:?}-of-{n:?}"))
            } else {
                None
            };
            let query = self.search.to_lowercase();
            let items: Vec<(Uuid, String, String, bool)> = vault
                .list_sorted()
                .into_iter()
                .filter(|e| {
                    query.is_empty()
                        || e.title.to_lowercase().contains(&query)
                        || e.kind.type_name().contains(&query)
                })
                .map(|e| {
                    (
                        e.id,
                        e.title.clone(),
                        e.kind.type_name().to_string(),
                        e.favorite,
                    )
                })
                .collect();
            (
                vault.settings().name.clone(),
                vault.entries().len(),
                shamir_label,
                items,
            )
        };

        let mut go_add = false;
        let mut search_changed = false;
        let mut open_id: Option<Uuid> = None;

        ui.horizontal(|ui| {
            ui.heading(&name);
            ui.label(format!("· {count} entries"));
            if let Some(label) = &shamir_label {
                ui.label(label);
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("+ Add").clicked() {
                    go_add = true;
                }
            });
        });

        ui.horizontal(|ui| {
            ui.label("Search:");
            if ui.text_edit_singleline(&mut self.search).changed() {
                search_changed = true;
            }
        });

        ui.separator();

        egui::ScrollArea::vertical().show(ui, |ui| {
            for (id, title, kind, fav) in items {
                let selected = self.selected == Some(id);
                let label = if fav {
                    format!("★ {title}  [{kind}]")
                } else {
                    format!("  {title}  [{kind}]")
                };
                let resp = ui.selectable_label(selected, label);
                if resp.clicked() || resp.double_clicked() {
                    open_id = Some(id);
                }
            }
        });

        if go_add {
            self.reset_form();
            self.screen = Screen::AddEntry;
            self.touch();
        }
        if search_changed {
            self.touch();
        }
        if let Some(id) = open_id {
            self.selected = Some(id);
            self.reveal_secrets = false;
            self.screen = Screen::ViewEntry;
            self.touch();
        }
    }

    fn ui_view(&mut self, ui: &mut egui::Ui) {
        let id = match self.selected {
            Some(id) => id,
            None => {
                self.screen = Screen::Vault;
                return;
            }
        };

        // clone data we need out of vault borrow
        let entry = match self.vault.as_ref().and_then(|v| v.get_entry(&id)).cloned() {
            Some(e) => e,
            None => {
                self.set_err("Entry not found");
                self.screen = Screen::Vault;
                return;
            }
        };

        let mut go_back = false;
        let mut do_delete = false;
        let mut copy_payload: Option<(String, String)> = None; // (text, label)

        ui.horizontal(|ui| {
            if ui.button("← Back").clicked() {
                go_back = true;
            }
            ui.heading(&entry.title);
            ui.label(format!("[{}]", entry.kind.type_name()));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Delete").clicked() {
                    do_delete = true;
                }
            });
        });
        ui.label(format!(
            "Created {} · Updated {}",
            entry.created_display(),
            entry.updated_display()
        ));
        ui.checkbox(&mut self.reveal_secrets, "Reveal secrets");
        ui.separator();

        match &entry.kind {
            EntryKind::Password {
                username,
                password,
                url,
                notes,
            } => {
                ui.horizontal(|ui| {
                    ui.label(format!("Username: {username}"));
                    if ui.small_button("Copy").clicked() {
                        copy_payload = Some((username.clone(), "username".into()));
                    }
                });
                ui.horizontal(|ui| {
                    ui.label(format!(
                        "Password: {}",
                        if self.reveal_secrets {
                            password.clone()
                        } else {
                            "••••••••".into()
                        }
                    ));
                    if ui.small_button("Copy").clicked() {
                        copy_payload = Some((password.clone(), "password".into()));
                    }
                });
                if !url.is_empty() {
                    ui.horizontal(|ui| {
                        ui.label(format!("URL: {url}"));
                        if ui.small_button("Copy").clicked() {
                            copy_payload = Some((url.clone(), "url".into()));
                        }
                    });
                }
                if !notes.is_empty() {
                    ui.label(format!("Notes: {notes}"));
                }
            }
            EntryKind::SecureNote { body } => {
                if self.reveal_secrets {
                    ui.label(body);
                    if ui.button("Copy note").clicked() {
                        copy_payload = Some((body.clone(), "note".into()));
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
                ui.horizontal(|ui| {
                    ui.label(format!(
                        "Key: {}",
                        if self.reveal_secrets {
                            key.clone()
                        } else {
                            "••••••••".into()
                        }
                    ));
                    if ui.small_button("Copy").clicked() {
                        copy_payload = Some((key.clone(), "API key".into()));
                    }
                });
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

                match generate_totp(secret, *period, *digits) {
                    Ok(totp) => {
                        ui.add_space(12.0);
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
                                copy_payload = Some((totp.code.clone(), "TOTP code".into()));
                            }
                        });
                        ui.add(
                            egui::ProgressBar::new(1.0 - totp.progress)
                                .text(format!("{}s remaining", totp.remaining_secs))
                                .desired_width(280.0),
                        );
                        ui.label(
                            RichText::new("Code refreshes automatically every period.")
                                .small()
                                .weak(),
                        );
                    }
                    Err(e) => {
                        ui.colored_label(
                            Color32::from_rgb(255, 120, 120),
                            format!("TOTP error: {e}"),
                        );
                    }
                }

                if self.reveal_secrets {
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        ui.label(format!("Secret: {secret}"));
                        if ui.small_button("Copy secret").clicked() {
                            copy_payload = Some((secret.clone(), "TOTP secret".into()));
                        }
                    });
                } else {
                    ui.label("Secret: •••••••• (reveal to show)");
                }
            }
            EntryKind::RecoveryCodes {
                service,
                codes,
                notes,
            } => {
                ui.label(format!("Service: {service}"));
                if self.reveal_secrets {
                    for (i, c) in codes.iter().enumerate() {
                        ui.horizontal(|ui| {
                            ui.label(format!("  [{:02}] {c}", i + 1));
                            if ui.small_button("Copy").clicked() {
                                copy_payload = Some((c.clone(), "recovery code".into()));
                            }
                        });
                    }
                    if ui.button("Copy all").clicked() {
                        copy_payload = Some((codes.join("\n"), "recovery codes".into()));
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
                ui.colored_label(Color32::from_rgb(255, 180, 80), "⚠ Seed phrase — treat as cash");
                if !network.is_empty() {
                    ui.label(format!("Network: {network}"));
                }
                if self.reveal_secrets {
                    ui.label(format!("Mnemonic: {mnemonic}"));
                    if ui.button("Copy mnemonic").clicked() {
                        copy_payload = Some((mnemonic.clone(), "seed phrase".into()));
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
                ui.horizontal(|ui| {
                    ui.label(format!(
                        "Value: {}",
                        if self.reveal_secrets {
                            value.clone()
                        } else {
                            "••••••••".into()
                        }
                    ));
                    if ui.small_button("Copy").clicked() {
                        copy_payload = Some((value.clone(), "value".into()));
                    }
                });
                if !notes.is_empty() {
                    ui.label(format!("Notes: {notes}"));
                }
            }
        }

        if go_back {
            self.screen = Screen::Vault;
            self.reveal_secrets = false;
            self.touch();
        }
        if do_delete {
            self.do_delete(id);
        }
        if let Some((text, label)) = copy_payload {
            self.copy_to_clipboard(&text, &label);
        }

        let _ = ui.interact(ui.max_rect(), ui.id().with("view_touch"), Sense::hover());
        if ui.input(|i| i.pointer.any_down()) {
            self.touch();
        }
    }

    fn ui_add(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            if ui.button("← Cancel").clicked() {
                self.screen = Screen::Vault;
                self.touch();
            }
            ui.heading("Add secret");
        });

        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.add_kind, AddKind::Password, "Password");
            ui.selectable_value(&mut self.add_kind, AddKind::Note, "Note");
            ui.selectable_value(&mut self.add_kind, AddKind::ApiKey, "API key");
            ui.selectable_value(&mut self.add_kind, AddKind::Totp, "TOTP");
            ui.selectable_value(&mut self.add_kind, AddKind::Recovery, "Recovery");
            ui.selectable_value(&mut self.add_kind, AddKind::Seed, "Seed phrase");
            ui.selectable_value(&mut self.add_kind, AddKind::Custom, "Custom");
        });
        ui.separator();

        ui.horizontal(|ui| {
            ui.label("Title:");
            ui.text_edit_singleline(&mut self.f_title);
        });

        match self.add_kind {
            AddKind::Password => {
                field(ui, "Username:", &mut self.f_username);
                ui.horizontal(|ui| {
                    ui.label("Password:");
                    ui.add(egui::TextEdit::singleline(&mut self.f_password).password(true));
                    if ui.button("Generate").clicked() {
                        self.f_password = generate_password(&PasswordPolicy::default());
                    }
                });
                field(ui, "URL:", &mut self.f_url);
                field(ui, "Notes:", &mut self.f_notes);
            }
            AddKind::Note => {
                ui.label("Body:");
                ui.text_edit_multiline(&mut self.f_notes);
            }
            AddKind::ApiKey => {
                field(ui, "Service:", &mut self.f_service);
                ui.horizontal(|ui| {
                    ui.label("Key:");
                    ui.add(egui::TextEdit::singleline(&mut self.f_key).password(true));
                });
                field(ui, "Notes:", &mut self.f_notes);
            }
            AddKind::Totp => {
                field(ui, "Issuer:", &mut self.f_issuer);
                field(ui, "Account:", &mut self.f_account);
                ui.horizontal(|ui| {
                    ui.label("Secret:");
                    ui.add(egui::TextEdit::singleline(&mut self.f_secret).password(true));
                });
            }
            AddKind::Recovery => {
                field(ui, "Service:", &mut self.f_service);
                ui.label("Codes (one per line):");
                ui.text_edit_multiline(&mut self.f_codes);
            }
            AddKind::Seed => {
                field(ui, "Network:", &mut self.f_network);
                ui.horizontal(|ui| {
                    ui.label("Words:");
                    ui.add(egui::Slider::new(&mut self.gen_seed_words, 12..=24).step_by(3.0));
                    if ui.button("Generate BIP39").clicked() {
                        match generate_bip39(self.gen_seed_words) {
                            Ok(m) => {
                                self.f_mnemonic = m;
                                self.ok("Generated mnemonic");
                            }
                            Err(e) => self.set_err(e),
                        }
                    }
                });
                ui.label("Mnemonic:");
                ui.text_edit_multiline(&mut self.f_mnemonic);
                field(ui, "Notes:", &mut self.f_notes);
            }
            AddKind::Custom => {
                field(ui, "Label:", &mut self.f_label);
                ui.horizontal(|ui| {
                    ui.label("Value:");
                    ui.add(egui::TextEdit::singleline(&mut self.f_value).password(true));
                });
                field(ui, "Notes:", &mut self.f_notes);
            }
        }

        ui.add_space(12.0);
        if ui.button("Save to vault").clicked() {
            self.do_add();
        }
    }

    fn ui_shamir_setup(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            if ui.button("← Back").clicked() {
                self.screen = Screen::Vault;
                self.shamir_shares_out.clear();
                self.touch();
            }
            ui.heading("Shamir recovery setup");
        });
        ui.label("Splits the vault DEK into N shares. Any K shares can recover the vault without the master password.");
        ui.label("Shares are NOT stored in the vault file — write them down and store separately.");
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            ui.label("Threshold K:");
            ui.add(egui::Slider::new(&mut self.shamir_k, 2..=10));
            ui.label("Total N:");
            ui.add(egui::Slider::new(&mut self.shamir_n, 2..=16));
        });
        if self.shamir_n < self.shamir_k {
            self.shamir_n = self.shamir_k;
        }
        ui.horizontal(|ui| {
            ui.label("Master password (to save config):");
            ui.add(egui::TextEdit::singleline(&mut self.master_password).password(true));
        });
        if ui.button("Generate shares").clicked() {
            self.do_shamir_setup();
        }
        if !self.shamir_shares_out.is_empty() {
            ui.separator();
            ui.colored_label(
                Color32::from_rgb(255, 200, 100),
                "Copy these NOW — they will not be shown again after you leave this screen:",
            );
            egui::ScrollArea::vertical().max_height(240.0).show(ui, |ui| {
                for s in &self.shamir_shares_out {
                    ui.monospace(s);
                }
            });
        }
    }

    fn ui_shamir_recover(&mut self, ui: &mut egui::Ui) {
        ui.heading("Recover with Shamir shares");
        ui.horizontal(|ui| {
            ui.label("Vault path:");
            ui.text_edit_singleline(&mut self.vault_path);
            if ui.button("Browse…").clicked() {
                if let Some(p) = rfd::FileDialog::new()
                    .add_filter("Protector vault", &[FILE_EXTENSION])
                    .pick_file()
                {
                    self.vault_path = p.display().to_string();
                }
            }
        });
        ui.label("Paste shares (one per line, format id-hex):");
        ui.text_edit_multiline(&mut self.shamir_recover_input);
        ui.horizontal(|ui| {
            ui.label("New master password:");
            ui.add(egui::TextEdit::singleline(&mut self.shamir_new_password).password(true));
        });
        ui.horizontal(|ui| {
            ui.label("Confirm:");
            ui.add(egui::TextEdit::singleline(&mut self.shamir_new_password2).password(true));
        });
        ui.horizontal(|ui| {
            if ui.button("Recover").clicked() {
                self.do_shamir_recover();
            }
            if ui.button("Back").clicked() {
                self.screen = Screen::Welcome;
                self.clear_secrets();
            }
        });
    }

    fn ui_change_password(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            if ui.button("← Back").clicked() {
                self.screen = Screen::Vault;
                self.clear_secrets();
                self.touch();
            }
            ui.heading("Change master password");
        });
        ui.horizontal(|ui| {
            ui.label("Current:");
            ui.add(egui::TextEdit::singleline(&mut self.old_password).password(true));
        });
        ui.horizontal(|ui| {
            ui.label("New:");
            ui.add(egui::TextEdit::singleline(&mut self.new_password).password(true));
        });
        ui.horizontal(|ui| {
            ui.label("Confirm:");
            ui.add(egui::TextEdit::singleline(&mut self.new_password2).password(true));
        });
        if ui.button("Change password").clicked() {
            self.do_change_password();
        }
    }

    // --- actions ---

    fn do_create(&mut self) {
        self.error.clear();
        if self.master_password != self.master_password2 {
            self.set_err("Passwords do not match");
            return;
        }
        let path = PathBuf::from(self.vault_path.trim());
        match Vault::create(&path, &self.master_password, &self.vault_name) {
            Ok(v) => {
                self.auto_lock_secs = v.settings().auto_lock_secs;
                self.clipboard_clear_secs = v.settings().clipboard_clear_secs.max(5);
                self.vault = Some(v);
                self.unlocked_at = Some(Instant::now());
                let keep_pw = self.master_password.clone();
                self.clear_secrets();
                // keep path; password cleared from UI after create — user must re-enter for next save ops
                // Actually we need password for subsequent saves. Store session password carefully.
                self.master_password = keep_pw;
                self.screen = Screen::Vault;
                self.ok(format!("Vault created: {}", path.display()));
            }
            Err(e) => self.set_err(e),
        }
    }

    fn do_open(&mut self) {
        self.error.clear();
        let path = PathBuf::from(self.vault_path.trim());
        match Vault::open(&path, &self.master_password) {
            Ok(v) => {
                self.auto_lock_secs = v.settings().auto_lock_secs;
                self.clipboard_clear_secs = v.settings().clipboard_clear_secs.max(5);
                self.vault = Some(v);
                self.unlocked_at = Some(Instant::now());
                self.screen = Screen::Vault;
                self.ok("Vault unlocked");
            }
            Err(e) => self.set_err(e),
        }
    }

    fn do_add(&mut self) {
        self.error.clear();
        if self.f_title.trim().is_empty() {
            self.set_err("Title required");
            return;
        }
        let kind = match self.add_kind {
            AddKind::Password => EntryKind::Password {
                username: self.f_username.clone(),
                password: self.f_password.clone(),
                url: self.f_url.clone(),
                notes: self.f_notes.clone(),
            },
            AddKind::Note => EntryKind::SecureNote {
                body: self.f_notes.clone(),
            },
            AddKind::ApiKey => EntryKind::ApiKey {
                service: self.f_service.clone(),
                key: self.f_key.clone(),
                notes: self.f_notes.clone(),
            },
            AddKind::Totp => EntryKind::Totp {
                secret: self.f_secret.clone(),
                issuer: self.f_issuer.clone(),
                account: self.f_account.clone(),
                period: 30,
                digits: 6,
            },
            AddKind::Recovery => EntryKind::RecoveryCodes {
                service: self.f_service.clone(),
                codes: self
                    .f_codes
                    .lines()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect(),
                notes: self.f_notes.clone(),
            },
            AddKind::Seed => {
                if let Err(e) = validate_bip39_mnemonic(&self.f_mnemonic) {
                    self.set_err(e);
                    return;
                }
                EntryKind::SeedPhrase {
                    mnemonic: self
                        .f_mnemonic
                        .split_whitespace()
                        .collect::<Vec<_>>()
                        .join(" "),
                    passphrase: String::new(),
                    network: self.f_network.clone(),
                    notes: self.f_notes.clone(),
                }
            }
            AddKind::Custom => EntryKind::Custom {
                label: self.f_label.clone(),
                value: self.f_value.clone(),
                notes: self.f_notes.clone(),
            },
        };

        let entry = Entry::new(self.f_title.trim(), kind);
        let pw = self.master_password.clone();
        if let Some(v) = self.vault.as_mut() {
            let id = v.add_entry(entry);
            match v.save(&pw) {
                Ok(()) => {
                    self.reset_form();
                    self.selected = Some(id);
                    self.screen = Screen::Vault;
                    self.touch();
                    self.ok("Entry saved");
                }
                Err(e) => self.set_err(e),
            }
        }
    }

    fn do_delete(&mut self, id: Uuid) {
        let pw = self.master_password.clone();
        if let Some(v) = self.vault.as_mut() {
            match v.remove_entry(&id) {
                Ok(e) => match v.save(&pw) {
                    Ok(()) => {
                        self.selected = None;
                        self.screen = Screen::Vault;
                        self.touch();
                        self.ok(format!("Deleted {}", e.title));
                    }
                    Err(err) => self.set_err(err),
                },
                Err(e) => self.set_err(e),
            }
        }
    }

    fn do_export(&mut self) {
        let src = match self.vault.as_ref() {
            Some(v) => v.path().to_path_buf(),
            None => return,
        };
        if let Some(dest) = rfd::FileDialog::new()
            .add_filter("Protector vault", &[FILE_EXTENSION])
            .set_file_name("protector-backup.protector")
            .save_file()
        {
            match std::fs::copy(&src, &dest) {
                Ok(_) => self.ok(format!(
                    "Exported encrypted vault to {} (password still required)",
                    dest.display()
                )),
                Err(e) => self.set_err(e),
            }
        }
    }

    fn do_shamir_setup(&mut self) {
        self.error.clear();
        let pw = self.master_password.clone();
        if pw.is_empty() {
            self.set_err("Enter master password to save Shamir config");
            return;
        }
        if let Some(v) = self.vault.as_mut() {
            match v.configure_shamir(self.shamir_k, self.shamir_n) {
                Ok(shares) => match v.save(&pw) {
                    Ok(()) => {
                        self.shamir_shares_out =
                            shares.iter().map(Share::to_portable).collect();
                        self.touch();
                        self.ok(format!(
                            "Shamir {}-of-{} configured — store shares offline!",
                            self.shamir_k, self.shamir_n
                        ));
                    }
                    Err(e) => self.set_err(e),
                },
                Err(e) => self.set_err(e),
            }
        }
    }

    fn do_shamir_recover(&mut self) {
        self.error.clear();
        if self.shamir_new_password != self.shamir_new_password2 {
            self.set_err("Passwords do not match");
            return;
        }
        let shares: Result<Vec<Share>, _> = self
            .shamir_recover_input
            .lines()
            .map(|l| l.trim())
            .filter(|l| !l.is_empty())
            .map(Share::from_portable)
            .collect();
        let shares = match shares {
            Ok(s) => s,
            Err(e) => {
                self.set_err(e);
                return;
            }
        };
        let path = PathBuf::from(self.vault_path.trim());
        match Vault::recover_with_shares(&path, &shares, &self.shamir_new_password) {
            Ok(v) => {
                self.master_password = self.shamir_new_password.clone();
                self.vault = Some(v);
                self.unlocked_at = Some(Instant::now());
                self.shamir_recover_input.clear();
                self.shamir_new_password.clear();
                self.shamir_new_password2.clear();
                self.screen = Screen::Vault;
                self.ok("Vault recovered — new master password set");
            }
            Err(e) => self.set_err(e),
        }
    }

    fn do_change_password(&mut self) {
        self.error.clear();
        if self.new_password != self.new_password2 {
            self.set_err("New passwords do not match");
            return;
        }
        if let Some(v) = self.vault.as_mut() {
            match v.change_password(&self.old_password, &self.new_password) {
                Ok(()) => {
                    let new_pw = self.new_password.clone();
                    self.old_password.clear();
                    self.new_password.clear();
                    self.new_password2.clear();
                    self.master_password = new_pw;
                    self.screen = Screen::Vault;
                    self.touch();
                    self.ok("Master password changed");
                }
                Err(e) => self.set_err(e),
            }
        }
    }

    fn reset_form(&mut self) {
        self.f_title.clear();
        self.f_username.clear();
        self.f_password.clear();
        self.f_url.clear();
        self.f_notes.clear();
        self.f_service.clear();
        self.f_key.clear();
        self.f_issuer.clear();
        self.f_account.clear();
        self.f_secret.clear();
        self.f_codes.clear();
        self.f_mnemonic.clear();
        self.f_network.clear();
        self.f_label.clear();
        self.f_value.clear();
    }
}

fn field(ui: &mut egui::Ui, label: &str, value: &mut String) {
    ui.horizontal(|ui| {
        ui.label(label);
        ui.text_edit_singleline(value);
    });
}

fn default_vault_path_string() -> String {
    default_vault_path().display().to_string()
}
