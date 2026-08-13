use eframe::egui::{self, Color32, RichText};
use protector_core::{IssueKind, Severity};
use uuid::Uuid;

use crate::app::{App, Screen};

pub fn ui_health(app: &mut App, ui: &mut egui::Ui) {
    let Some(vault) = app.vault.as_ref() else {
        app.screen = Screen::Welcome;
        return;
    };
    let report = protector_core::health_report(vault);

    let mut go_back = false;
    let mut open: Option<Uuid> = None;

    ui.horizontal(|ui| {
        if ui.button("← Back").clicked() {
            go_back = true;
        }
        ui.heading("Password check");
        ui.label(format!(
            "{} of {} item(s) analysed",
            report.analysed, report.examined
        ));
    });
    ui.label(
        RichText::new(
            "Worked out entirely on this computer. Nothing was sent anywhere and no \
             website was contacted.",
        )
        .weak()
        .small(),
    );
    ui.separator();

    if report.is_clean() {
        ui.colored_label(Color32::from_rgb(120, 220, 160), clean_message(&report));
    } else {
        ui.horizontal(|ui| {
            summary(
                ui,
                "worth fixing now",
                report.count_severity(Severity::High),
                Color32::from_rgb(255, 120, 120),
            );
            summary(
                ui,
                "worth a look",
                report.count_severity(Severity::Medium),
                Color32::from_rgb(255, 200, 100),
            );
            summary(
                ui,
                "suggestions",
                report.count_severity(Severity::Low),
                Color32::from_rgb(150, 190, 255),
            );
        });
        ui.add_space(8.0);

        egui::ScrollArea::vertical().show(ui, |ui| {
            for issue in &report.issues {
                ui.horizontal(|ui| {
                    ui.colored_label(severity_color(issue.severity()), badge(issue.kind));
                    if ui.link(&issue.title).clicked() {
                        open = Some(issue.entry_id);
                    }
                    ui.label(RichText::new(&issue.detail).weak().small());
                });
            }
        });

        ui.add_space(8.0);
        if report.count(IssueKind::Reused) > 0 {
            ui.label(
                RichText::new(
                    "Start with the repeated ones. If any single site is breached, every \
                     account sharing that password is open too.",
                )
                .weak()
                .small(),
            );
        }
    }

    if go_back {
        app.screen = Screen::Vault;
        app.touch();
    }
    if let Some(id) = open {
        app.selected = Some(id);
        app.reveal_secrets = false;
        app.screen = Screen::ViewEntry;
        app.touch();
    }
}

fn summary(ui: &mut egui::Ui, label: &str, count: usize, color: Color32) {
    if count > 0 {
        ui.colored_label(color, format!("{count} {label}"));
    }
}

fn severity_color(severity: Severity) -> Color32 {
    match severity {
        Severity::High => Color32::from_rgb(255, 120, 120),
        Severity::Medium => Color32::from_rgb(255, 200, 100),
        Severity::Low => Color32::from_rgb(150, 190, 255),
    }
}

fn badge(kind: IssueKind) -> String {
    format!("[{}]", kind.label())
}

/// The clean verdict must not claim more than was examined: only logins have
/// their strength and reuse analysed, so a vault of API keys would otherwise be
/// told everything is fine when nothing was checked at all.
fn clean_message(report: &protector_core::HealthReport) -> String {
    let others = report.examined.saturating_sub(report.analysed);
    match (report.analysed, others) {
        (0, 0) => "Nothing saved yet.".into(),
        (0, n) => format!(
            "No logins to check. The {n} other item(s) here hold codes and keys that were issued to you, so there is no password strength to judge."
        ),
        (a, 0) => format!("Nothing to fix. All {a} login(s) are strong and used only once."),
        (a, n) => format!(
            "Nothing to fix in the {a} login(s) checked. The other {n} item(s) hold issued codes and keys, which are not checked for strength or reuse."
        ),
    }
}
