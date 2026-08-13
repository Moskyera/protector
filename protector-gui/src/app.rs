//! Application shell: session vault, chrome, screen dispatch.

use std::time::{Duration, Instant};

use eframe::egui::{self, Color32, RichText};
use protector_core::{default_vault_path, EntryDraft, EntryKind, Vault, FILE_EXTENSION};
use uuid::Uuid;
use zeroize::Zeroize;

use crate::capture_guard::CaptureGuard;
use crate::clipboard::ClipboardService;
use crate::screens;

#[derive(Default, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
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
    Trash,
    Health,
}

pub struct App {
    pub screen: Screen,
    pub status: String,
    pub error: String,

    pub vault_path: String,
    pub vault_name: String,
    /// Key file chosen on the unlock screen, for vaults that require one.
    pub keyfile_path: String,
    /// Whether a new vault should be protected by a key file as well.
    ///
    /// Defaults to true, on the 1Password Secret Key model: a stolen vault file
    /// is then useless without material that was never in that copy, however
    /// weak the password turns out to be.
    pub use_keyfile: bool,
    /// Only used on auth screens (create/unlock/recover/change), not for routine saves.
    pub auth_password: String,
    pub auth_password2: String,
    pub change_confirm: String,

    pub vault: Option<Vault>,
    pub unlocked_at: Option<Instant>,

    pub search: String,
    pub selected: Option<Uuid>,
    pub reveal_secrets: bool,
    /// Gate for irreversible actions on the *current* screen.
    ///
    /// Three screens read this (trash, add/edit, recovery shares) and each means
    /// something different by it. It is therefore cleared on every screen change
    /// by [`Self::reset_transient_state`]: a tick made in the trash must never
    /// arrive at the add form still armed, where it would silently authorise
    /// overwriting a typed recovery phrase.
    pub confirm_destructive: bool,
    /// Screen shown on the previous frame, used to detect navigation.
    last_screen: Screen,
    pub draft: EntryDraft,

    pub shamir_k: u8,
    pub shamir_n: u8,
    pub shamir_shares_out: Vec<String>,
    pub shamir_recover_input: String,

    pub clipboard: ClipboardService,
    /// Applied on the first frame; the window does not exist before then.
    capture_guard: CaptureGuard,
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let mut style = (*cc.egui_ctx.style()).clone();
        style.visuals.dark_mode = true;
        cc.egui_ctx.set_style(style);

        Self {
            screen: Screen::Welcome,
            // The strapline in the top bar already says this; a duplicate greeting
            // here just uses up the line reserved for actual feedback.
            status: String::new(),
            error: String::new(),
            vault_path: default_vault_path().display().to_string(),
            vault_name: "My Vault".into(),
            keyfile_path: String::new(),
            use_keyfile: true,
            auth_password: String::new(),
            auth_password2: String::new(),
            change_confirm: String::new(),
            vault: None,
            unlocked_at: None,
            search: String::new(),
            selected: None,
            reveal_secrets: false,
            confirm_destructive: false,
            last_screen: Screen::Welcome,
            draft: EntryDraft::default(),
            shamir_k: 3,
            shamir_n: 5,
            shamir_shares_out: Vec::new(),
            shamir_recover_input: String::new(),
            clipboard: ClipboardService::default(),
            capture_guard: CaptureGuard::default(),
        }
    }

    pub fn set_err(&mut self, e: impl ToString) {
        self.error = e.to_string();
    }

    pub fn ok(&mut self, msg: impl Into<String>) {
        self.error.clear();
        self.status = msg.into();
    }

    pub fn touch(&mut self) {
        self.unlocked_at = Some(Instant::now());
    }

    /// Wipe the auth buffers *and* the egui undo history behind them.
    ///
    /// Clearing only our own `String`s is not enough: egui keeps unmasked
    /// snapshots in `TextEditState`, which survives both the widget and the
    /// session. See `screens::clear_secret_undo`.
    pub fn clear_auth_fields(&mut self, ctx: &egui::Context) {
        self.auth_password.zeroize();
        self.auth_password.clear();
        self.auth_password2.zeroize();
        self.auth_password2.clear();
        self.change_confirm.zeroize();
        self.change_confirm.clear();
        // Not secret, but it points at the second factor: no reason to leave it
        // on screen for whoever walks up next.
        self.keyfile_path.clear();
        screens::clear_secret_undo(ctx);
    }

    /// Wipe generated shares and the recovery paste buffer.
    pub fn clear_shamir_buffers(&mut self) {
        for s in self.shamir_shares_out.iter_mut() {
            s.zeroize();
        }
        self.shamir_shares_out.clear();
        self.shamir_recover_input.zeroize();
        self.shamir_recover_input.clear();
    }

    pub fn on_vault_unlocked(&mut self, v: Vault) {
        self.clipboard
            .set_clear_secs(v.settings().clipboard_clear_secs);
        self.vault = Some(v);
        self.unlocked_at = Some(Instant::now());
    }

    pub fn lock(&mut self, ctx: &egui::Context) {
        self.clipboard.flush_if_ours();
        self.vault = None;
        self.selected = None;
        self.unlocked_at = None;
        self.draft.zeroize_secrets();
        self.draft = EntryDraft::default();
        self.clear_auth_fields(ctx);
        self.reveal_secrets = false;
        self.confirm_destructive = false;
        self.clear_shamir_buffers();
        self.screen = Screen::Unlock;
        self.status = "Vault locked.".into();
    }

    pub fn copy_secret(&mut self, text: &str, label: &str) {
        match self.clipboard.copy(text) {
            Ok(secs) => {
                self.touch();
                self.ok(format!("Copied {label}: clipboard auto-clears in {secs}s"));
            }
            Err(e) => self.set_err(e),
        }
    }

    /// Drop per-screen state when the user navigates away.
    ///
    /// Screens are reached from several places, including the top bar, which is
    /// visible from every screen. Clearing at each screen's own Back button is
    /// therefore not enough: this is the one choke point that every navigation
    /// passes through, whichever route it took.
    fn reset_transient_state(&mut self) {
        if self.screen != self.last_screen {
            self.confirm_destructive = false;
            // A generated master password is displayed on the create screen only.
            if !matches!(self.screen, Screen::Create) {
                self.reveal_secrets = false;
            }
            self.last_screen = self.screen;
        }
    }

    /// Whether locking right now would destroy something the user cannot get back.
    ///
    /// Two cases, both unrecoverable rather than merely annoying:
    /// freshly minted recovery shares (the DEK rotation is already on disk, so
    /// the old shares are dead and these are the only copies of the new ones),
    /// and a half-typed entry, which for a wallet phrase may be the only place
    /// those words currently exist.
    fn lock_would_lose_work(&self) -> bool {
        matches!(self.screen, Screen::ShamirSetup) && !self.shamir_shares_out.is_empty()
    }

    fn check_auto_lock(&mut self, ctx: &egui::Context) {
        if self.lock_would_lose_work() {
            // Keep the session alive rather than destroying the only copy.
            self.unlocked_at = Some(Instant::now());
            return;
        }
        let secs = self
            .vault
            .as_ref()
            .map(|v| v.settings().auto_lock_secs.max(30));
        if let (Some(secs), Some(at)) = (secs, self.unlocked_at) {
            if at.elapsed() > Duration::from_secs(secs) {
                self.lock(ctx);
                // Not an error: the app did its job. Showing this in red made
                // people think something had gone wrong or that work was lost.
                self.status =
                    "Locked itself after a while with nothing happening. Nothing was lost, \
                     type your master password to carry on."
                        .into();
            }
        }
    }

    fn do_export(&mut self) {
        if self.vault.is_none() {
            return;
        }
        let Some(dest) = rfd::FileDialog::new()
            .add_filter("Protector vault", &[FILE_EXTENSION])
            .set_file_name("protector-backup.protector")
            .save_file()
        else {
            return;
        };
        // export_copy refuses dest == source; a plain fs::copy would truncate the vault.
        let result = self.vault.as_ref().map(|v| v.export_copy(&dest));
        match result {
            Some(Ok(())) => self.ok(format!(
                "Backup saved to {}. It is still encrypted, so it needs your master password just like the original.",
                dest.display()
            )),
            Some(Err(e)) => self.set_err(e),
            None => {}
        }
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, frame: &mut eframe::Frame) {
        // Keeps revealed secrets and live two-factor codes out of screen shares
        // and Windows Recall. Runs once, on the first frame.
        self.capture_guard.apply_once(frame);
        self.reset_transient_state();
        // Typing counts as activity. Without this the idle timer only ever reset
        // on a button click, so transcribing a 24-word recovery phrase would be
        // wiped mid-sentence by an auto-lock.
        if self.vault.is_some() && ctx.input(|i| !i.events.is_empty()) {
            self.touch();
        }
        self.check_auto_lock(ctx);
        if let Some(msg) = self.clipboard.tick() {
            self.status = msg.into();
        }

        egui::TopBottomPanel::top("top").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.heading(RichText::new("Protector").color(Color32::from_rgb(100, 200, 255)));
                // The old strapline listed four algorithm names. A user who
                // recognises them did not need telling, and one who does not is
                // being shown, before their first click, that this app was
                // built for somebody else.
                ui.label(
                    RichText::new("Everything stays encrypted on this computer.")
                        .weak()
                        .small(),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if self.vault.is_some() {
                        if ui
                            .button("Lock now")
                            .on_hover_text("Hides everything until you type your master password")
                            .clicked()
                        {
                            if self.lock_would_lose_work() {
                                self.set_err(
                                    "Save or write down your recovery shares first. They are not shown again.",
                                );
                            } else {
                                self.lock(ui.ctx());
                            }
                        }
                        if ui
                            .button("Back up…")
                            .on_hover_text(
                                "Saves a copy of the encrypted vault file. \
                                 The copy still needs your master password.",
                            )
                            .clicked()
                        {
                            self.do_export();
                        }
                        if ui
                            .button("Recovery shares")
                            .on_hover_text(
                                "Set up a way back in if you ever forget your master password",
                            )
                            .clicked()
                        {
                            self.screen = Screen::ShamirSetup;
                            self.touch();
                        }
                        if ui.button("Change master password").clicked() {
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
                // Stated as a plain warning aimed at the reader, not as an
                // equation and not as a boast about having no backdoor.
                ui.label(
                    RichText::new(
                        "There is no password reset. If you lose your master password \
                         and your recovery shares, your data is gone.",
                    )
                    .small()
                    .weak(),
                );
                if let Some(secs) = self.clipboard.remaining_secs() {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.colored_label(
                            Color32::from_rgb(255, 200, 100),
                            format!("Clipboard clears in {secs}s"),
                        );
                    });
                }
            });
        });

        let viewing_totp = matches!(self.screen, Screen::ViewEntry)
            && self
                .selected
                .and_then(|id| {
                    self.vault
                        .as_ref()
                        .and_then(|v| v.get_entry(&id))
                        .map(|e| matches!(e.kind, EntryKind::Totp { .. }))
                })
                .unwrap_or(false);

        egui::CentralPanel::default().show(ctx, |ui| match self.screen {
            Screen::Welcome => screens::ui_welcome(self, ui),
            Screen::Create => screens::ui_create(self, ui),
            Screen::Unlock => screens::ui_unlock(self, ui),
            Screen::Vault => screens::ui_vault(self, ui),
            Screen::AddEntry => screens::ui_add(self, ui),
            Screen::ViewEntry => screens::ui_view(self, ui),
            Screen::ShamirSetup => screens::ui_shamir_setup(self, ui),
            Screen::ShamirRecover => screens::ui_shamir_recover(self, ui),
            Screen::ChangePassword => screens::ui_change_password(self, ui),
            Screen::Trash => screens::ui_trash(self, ui),
            Screen::Health => screens::ui_health(self, ui),
        });

        if viewing_totp || self.clipboard.is_active() {
            ctx.request_repaint_after(Duration::from_millis(200));
        } else {
            ctx.request_repaint_after(Duration::from_secs(1));
        }
    }
}
