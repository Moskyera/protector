//! UI screens. Each takes `&mut App` and a `Ui`.

use eframe::egui;

mod auth;
mod change_password;
mod entry_add;
mod entry_view;
mod health;
mod shamir;
mod trash;
mod vault_list;
mod welcome;

pub use auth::{ui_create, ui_unlock};
pub use change_password::ui_change_password;
pub use entry_add::ui_add;
pub use entry_view::ui_view;
pub use health::ui_health;
pub use shamir::{ui_shamir_recover, ui_shamir_setup};
pub use trash::ui_trash;
pub use vault_list::ui_vault;
pub use welcome::ui_welcome;

// --- Secret-bearing text fields ---
//
// egui feeds the *unmasked* string into `TextEdit`'s undoer, and `TextEditState`
// lives in `Context` memory for the whole process: longer than the widget, and
// longer than the unlocked session. Without an explicit wipe, pressing Ctrl+Z in
// the empty password box of a *locked* vault restores the master password and
// hands an attacker the session back.
//
// So every field that has held a secret gets a stable, explicit id here, and all
// of them are wiped on lock and after every auth submit.

/// Ids of every field that has ever held a secret.
const SECRET_FIELD_IDS: &[&str] = &[
    // master password
    "pw_create",
    "pw_create_confirm",
    "pw_unlock",
    "pw_change_current",
    "pw_change_new",
    "pw_change_confirm",
    "pw_recover_new",
    "pw_recover_confirm",
    "pw_shamir_confirm",
    // Shamir shares (DEK-equivalent)
    "shamir_recover_input",
    // entry draft
    "draft_password",
    "draft_api_key",
    "draft_totp_secret",
    "draft_login_totp",
    "draft_custom_value",
    "draft_note_body",
    "draft_recovery_codes",
    "draft_mnemonic",
];

fn secret_field_id(name: &str) -> egui::Id {
    egui::Id::new(("protector.secret_field", name))
}

/// Masked single-line field with a stable id, so its undo history can be wiped.
pub fn password_edit(ui: &mut egui::Ui, name: &str, text: &mut String) -> egui::Response {
    ui.add(
        egui::TextEdit::singleline(text)
            .password(true)
            .id(secret_field_id(name)),
    )
}

/// Multi-line field holding secret text (notes, codes, mnemonics, shares).
pub fn secret_multiline(ui: &mut egui::Ui, name: &str, text: &mut String) -> egui::Response {
    ui.add(egui::TextEdit::multiline(text).id(secret_field_id(name)))
}

/// Wipe the undo history of every secret-bearing field.
pub fn clear_secret_undo(ctx: &egui::Context) {
    for name in SECRET_FIELD_IDS {
        let id = secret_field_id(name);
        if let Some(mut state) = egui::TextEdit::load_state(ctx, id) {
            state.clear_undoer();
            egui::TextEdit::store_state(ctx, id, state);
        }
    }
}
