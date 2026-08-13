use eframe::egui::{self, Color32, RichText};
use uuid::Uuid;

use crate::app::{App, Screen};

pub fn ui_trash(app: &mut App, ui: &mut egui::Ui) {
    let (items, retention) = {
        let Some(vault) = app.vault.as_ref() else {
            app.screen = Screen::Welcome;
            return;
        };
        let items: Vec<(Uuid, String, String, String)> = vault
            .trashed()
            .into_iter()
            .map(|e| {
                (
                    e.id,
                    e.title.clone(),
                    e.kind.display_name().to_string(),
                    e.deleted_display().unwrap_or_default(),
                )
            })
            .collect();
        (items, vault.settings().trash_retention_days)
    };

    let mut go_back = false;
    let mut restore: Option<Uuid> = None;
    let mut purge: Option<Uuid> = None;
    let mut empty = false;

    ui.horizontal(|ui| {
        if ui.button("← Back").clicked() {
            go_back = true;
        }
        ui.heading("Deleted");
        ui.label(format!("{} item(s)", items.len()));
    });

    if retention > 0 {
        ui.label(
            RichText::new(format!(
                "Anything here can still be put back. After {retention} days it is \
                 destroyed for good, automatically."
            ))
            .weak()
            .small(),
        );
    } else {
        ui.label(
            RichText::new(
                "Automatic clean-up is switched off, so these stay here until you \
                 remove them yourself.",
            )
            .weak()
            .small(),
        );
    }
    ui.separator();

    if items.is_empty() {
        ui.label(RichText::new("Nothing deleted recently.").weak());
    }

    egui::ScrollArea::vertical().show(ui, |ui| {
        for (id, title, kind, deleted) in &items {
            ui.horizontal(|ui| {
                ui.label(format!("{title}  [{kind}]"));
                ui.label(RichText::new(format!("deleted {deleted}")).weak().small());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .small_button("Destroy")
                        .on_hover_text("Removes it permanently. Cannot be undone.")
                        .clicked()
                    {
                        purge = Some(*id);
                    }
                    if ui
                        .small_button("Put it back")
                        .on_hover_text("Returns it to your list, unchanged")
                        .clicked()
                    {
                        restore = Some(*id);
                    }
                });
            });
        }
    });

    if !items.is_empty() {
        ui.separator();
        ui.horizontal(|ui| {
            // One checkbox used to gate both Destroy and Empty without saying so,
            // which meant ticking it to remove a single item also armed the
            // button that removes everything.
            ui.checkbox(
                &mut app.confirm_destructive,
                "Yes, permanently destroy things (needed by both buttons here)",
            );
            ui.add_enabled_ui(app.confirm_destructive, |ui| {
                if ui
                    .button(
                        RichText::new(format!("Destroy all {} permanently", items.len()))
                            .color(Color32::from_rgb(255, 140, 140)),
                    )
                    .clicked()
                {
                    empty = true;
                }
            });
        });
    }

    if go_back {
        app.confirm_destructive = false;
        app.screen = Screen::Vault;
        app.touch();
    }
    if let Some(id) = restore {
        act(app, |v| {
            v.restore_entry(&id)
                .map(|t| format!("'{t}' is back in your list."))
        });
    }
    if let Some(id) = purge {
        if app.confirm_destructive {
            act(app, |v| {
                v.purge_entry(&id)
                    .map(|()| "Destroyed permanently.".to_string())
            });
            // Disarm again: the tick authorised this one row, not the button
            // below it that destroys everything.
            app.confirm_destructive = false;
        } else {
            app.set_err("Tick the box first. Destroying an item here cannot be undone.");
        }
    }
    if empty {
        act(app, |v| {
            let n = v.empty_trash();
            Ok(format!("Destroyed {n} item(s) permanently."))
        });
        app.confirm_destructive = false;
    }
}

/// Run a mutation and persist it, reporting either outcome.
fn act(
    app: &mut App,
    f: impl FnOnce(&mut protector_core::Vault) -> protector_core::Result<String>,
) {
    let Some(v) = app.vault.as_mut() else {
        return;
    };
    match f(v).and_then(|msg| v.save().map(|()| msg)) {
        Ok(msg) => {
            app.touch();
            app.ok(msg);
        }
        Err(e) => app.set_err(e),
    }
}
