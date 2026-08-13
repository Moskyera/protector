use eframe::egui;
use uuid::Uuid;

use crate::app::{App, Screen};

pub fn ui_vault(app: &mut App, ui: &mut egui::Ui) {
    let (name, count, shamir_label, items) = {
        let Some(vault) = app.vault.as_ref() else {
            app.screen = Screen::Welcome;
            return;
        };
        // `{:?}` on the Options rendered this as "Shamir Some(3)-of-Some(5)".
        let shamir_label = match vault.shamir_info() {
            (true, Some(k), Some(n)) => Some(format!("· recovery: any {k} of {n} shares")),
            _ => None,
        };
        // Vault::search covers title, folder, tags, custom-field names and the
        // identifying fields of each kind, and deliberately never secrets.
        let items: Vec<(Uuid, String, String, bool, Option<String>)> = vault
            .search(&app.search)
            .into_iter()
            .map(|e| {
                (
                    e.id,
                    e.title.clone(),
                    e.kind.display_name().to_string(),
                    e.favorite,
                    e.folder.clone(),
                )
            })
            .collect();
        (
            vault.settings().name.clone(),
            vault.list_sorted().len(),
            shamir_label,
            items,
        )
    };
    let trash_count = app.vault.as_ref().map(|v| v.trashed().len()).unwrap_or(0);

    let mut go_add = false;
    let mut go_trash = false;
    let mut go_health = false;
    let mut search_changed = false;
    let mut open_id: Option<Uuid> = None;

    ui.horizontal(|ui| {
        ui.heading(&name);
        ui.label(format!("· {count} item(s)"));
        if let Some(label) = &shamir_label {
            ui.label(label);
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui.button("Add").clicked() {
                go_add = true;
            }
            if ui
                .button("Check my passwords")
                .on_hover_text("Finds weak or repeated passwords. Stays on this computer.")
                .clicked()
            {
                go_health = true;
            }
            if ui
                .button(if trash_count > 0 {
                    format!("Deleted ({trash_count})")
                } else {
                    "Deleted".to_string()
                })
                .on_hover_text("Things you deleted recently. You can still get them back.")
                .clicked()
            {
                go_trash = true;
            }
        });
    });

    ui.horizontal(|ui| {
        ui.label("Search:");
        if ui
            .add(
                egui::TextEdit::singleline(&mut app.search)
                    .hint_text("name, username, website, folder or tag"),
            )
            .changed()
        {
            search_changed = true;
        }
        if !app.search.is_empty() && ui.small_button("✕").clicked() {
            app.search.clear();
            search_changed = true;
        }
    });
    ui.separator();

    egui::ScrollArea::vertical().show(ui, |ui| {
        if items.is_empty() {
            ui.label(
                egui::RichText::new(if app.search.is_empty() {
                    "Nothing saved yet. Press Add to put your first password, note \
                     or recovery phrase in here."
                } else {
                    // Search deliberately never looks inside secrets, so that a
                    // search box cannot be used to confirm a guess about the
                    // contents. Saying so turns a silent gap into a feature.
                    "Nothing matches. Searching looks at names, usernames, websites, \
                     folders and tags, never inside the secrets themselves."
                })
                .weak(),
            );
        }
        for (id, title, kind, fav, folder) in items {
            let selected = app.selected == Some(id);
            let star = if fav { "★ " } else { "  " };
            let folder = folder.map(|f| format!("  ({f})")).unwrap_or_default();
            let resp = ui.selectable_label(selected, format!("{star}{title}  [{kind}]{folder}"));
            if resp.clicked() || resp.double_clicked() {
                open_id = Some(id);
            }
        }
    });

    if go_add {
        app.draft = Default::default();
        app.screen = Screen::AddEntry;
        app.touch();
    }
    if go_trash {
        app.screen = Screen::Trash;
        app.touch();
    }
    if go_health {
        app.screen = Screen::Health;
        app.touch();
    }
    if search_changed {
        app.touch();
    }
    if let Some(id) = open_id {
        app.selected = Some(id);
        app.reveal_secrets = false;
        app.screen = Screen::ViewEntry;
        app.touch();
    }
}
