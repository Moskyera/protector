use eframe::egui::{self, RichText, Vec2};

use crate::app::{App, Screen};

/// Three buttons, each named after the situation the user is actually in.
///
/// The old middle button read "Recover with Shamir shares", which is a surname
/// and a jargon noun on the very first screen: someone who has forgotten their
/// password cannot tell that it is the button for them, and someone who has not
/// cannot tell that it is not.
pub fn ui_welcome(app: &mut App, ui: &mut egui::Ui) {
    ui.vertical_centered(|ui| {
        ui.add_space(32.0);
        ui.heading("Welcome to Protector");
        ui.add_space(4.0);
        ui.label("A safe place for the passwords and codes you cannot afford to lose.");
        ui.label(
            RichText::new(
                "Everything is kept in one encrypted file on this computer. \
                 No account, nothing sent anywhere.",
            )
            .weak(),
        );
        ui.add_space(16.0);

        ui.label("Good for:");
        ui.label("Website logins, notes and API keys");
        ui.label("Two-factor codes, so they are not only on your phone");
        ui.label("Crypto wallet recovery phrases");
        ui.label("Backup codes you were told to keep somewhere safe");
        ui.add_space(28.0);

        let wide = Vec2::new(320.0, 38.0);

        if ui
            .add_sized(wide, egui::Button::new("Start a new vault"))
            .on_hover_text("Takes about a minute. You will choose a master password.")
            .clicked()
        {
            app.screen = Screen::Create;
            app.error.clear();
        }
        ui.add_space(8.0);

        if ui
            .add_sized(wide, egui::Button::new("Open my vault"))
            .on_hover_text("You will need your master password")
            .clicked()
        {
            app.screen = Screen::Unlock;
            app.error.clear();
        }
        ui.add_space(8.0);

        if ui
            .add_sized(wide, egui::Button::new("I forgot my master password"))
            .on_hover_text(
                "Only works if you set up recovery shares earlier. \
                 Without them there is no way back in.",
            )
            .clicked()
        {
            app.screen = Screen::ShamirRecover;
            app.error.clear();
        }

        ui.add_space(20.0);
        ui.label(
            RichText::new(
                "New here? Start a new vault. It will suggest a strong master password \
                 for you, and you can set up a way back in afterwards.",
            )
            .small()
            .weak(),
        );
    });
}
