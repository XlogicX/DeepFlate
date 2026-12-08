//! Follow the desktop's light/dark preference.
//!
//! egui already has a `ThemePreference::System` mode, but on Linux it has
//! nothing to follow: winit's `system_theme()` returns `None` unconditionally
//! there, so eframe never learns what the desktop wants. The XDG desktop portal
//! does know, and both GNOME and KDE implement it, so ask it directly and keep
//! listening for changes.
//!
//! Every failure path here leaves egui's own default in place. A machine with no
//! portal (a bare window manager, say) is a normal thing to run on, not a reason
//! to refuse to start.

use eframe::egui::{Context, ThemePreference};
use zbus::zvariant::{OwnedValue, Value};

const DESTINATION: &str = "org.freedesktop.portal.Desktop";
const PATH: &str = "/org/freedesktop/portal/desktop";
const INTERFACE: &str = "org.freedesktop.portal.Settings";
const NAMESPACE: &str = "org.freedesktop.appearance";
const KEY: &str = "color-scheme";

type Failed = Box<dyn std::error::Error>;

/// Apply the desktop's current preference, then keep applying it as it changes.
///
/// This function and `watch` are permanent cargo-mutants MISSED entries, kept
/// out of `.cargo/mutants.toml` on purpose. Blanking either body really changes
/// what the program does (the window stops following the theme), so neither is
/// an equivalent mutant, and that file is for equivalents only. They survive
/// only because the test that would kill them needs a live XDG portal and is
/// gated to skip without a session bus, like `reads_the_live_portal_when_one_is_present`,
/// while the mutants harness runs headless. Documented, not excluded.
pub fn follow_system(ctx: Context) {
    std::thread::spawn(move || {
        if let Err(reason) = watch(&ctx) {
            eprintln!("deepflate-gui: not following the system theme: {reason}");
        }
    });
}

/// The watcher thread's body: apply the initial scheme, then follow changes.
/// A documented cargo-mutants MISSED; see `follow_system` for why it stays in
/// the missed list rather than being excluded.
fn watch(ctx: &Context) -> Result<(), Failed> {
    let connection = zbus::blocking::Connection::session()?;
    let mut current = None;

    if let Ok(scheme) = read_current(&connection, DESTINATION) {
        current = Some(scheme);
        apply(ctx, scheme);
    }

    // The portal emits SettingChanged whenever the user flips the toggle, so
    // the window follows along live rather than only at startup.
    let proxy = zbus::blocking::Proxy::new(&connection, DESTINATION, PATH, INTERFACE)?;
    for signal in proxy.receive_signal("SettingChanged")? {
        let (namespace, key, value): (String, String, OwnedValue) = signal.body().deserialize()?;
        if let Some(scheme) = scheme_from_signal(&namespace, &key, &value, current) {
            current = Some(scheme);
            apply(ctx, scheme);
        }
    }
    Ok(())
}

/// Which scheme a `SettingChanged` signal calls for, if any.
///
/// The portal broadcasts every setting on one signal, so most of them are not
/// ours: it has to be the appearance namespace and the colour-scheme key, carry
/// a value we can actually read, and differ from what is already applied —
/// GNOME emits the signal twice per toggle, and repainting for a value that has
/// not changed is work for nothing.
///
/// Separated from the listening loop because none of that needs a bus: it is a
/// decision about three strings and a number, and testing it through a live
/// portal would test the portal.
fn scheme_from_signal(
    namespace: &str,
    key: &str,
    value: &Value<'_>,
    current: Option<u32>,
) -> Option<u32> {
    if namespace == NAMESPACE && key == KEY {
        as_u32(value).filter(|s| current != Some(*s))
    } else {
        None
    }
}

/// Ask the portal what the colour scheme is now.
///
/// `destination` is a parameter rather than the constant so a test can point it
/// at a bus name nobody owns — which is the no-portal case the module header
/// promises to survive, and the only branch here reachable without a desktop.
fn read_current(connection: &zbus::blocking::Connection, destination: &str) -> Result<u32, Failed> {
    // `ReadOne` is the current call; `Read` is its predecessor and wraps the
    // answer in one more layer of variant. `as_u32` digs through either.
    for method in ["ReadOne", "Read"] {
        let reply = connection.call_method(
            Some(destination),
            PATH,
            Some(INTERFACE),
            method,
            &(NAMESPACE, KEY),
        );
        if let Ok(message) = reply
            && let Ok(value) = message.body().deserialize::<OwnedValue>()
            && let Some(scheme) = as_u32(&value)
        {
            return Ok(scheme);
        }
    }
    Err("portal did not report a color-scheme".into())
}

/// Dig a `u32` out of however many layers of variant it arrived wrapped in.
fn as_u32(value: &Value<'_>) -> Option<u32> {
    match value {
        Value::U32(scheme) => Some(*scheme),
        Value::Value(inner) => as_u32(inner),
        _ => None,
    }
}

/// `color-scheme`: 0 = no preference, 1 = prefer dark, 2 = prefer light.
/// "No preference" hands the decision back to egui rather than picking for it.
fn preference(scheme: u32) -> ThemePreference {
    match scheme {
        1 => ThemePreference::Dark,
        2 => ThemePreference::Light,
        _ => ThemePreference::System,
    }
}

fn apply(ctx: &Context, scheme: u32) {
    ctx.set_theme(preference(scheme));
    ctx.request_repaint();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn color_scheme_codes_map_to_the_right_preference() {
        assert_eq!(preference(1), ThemePreference::Dark);
        assert_eq!(preference(2), ThemePreference::Light);
        // 0 is "no preference"; anything else is a value the spec has not
        // defined, and guessing at it would be worse than deferring.
        assert_eq!(preference(0), ThemePreference::System);
        assert_eq!(preference(99), ThemePreference::System);
    }

    #[test]
    fn reads_the_live_portal_when_one_is_present() {
        // Gated the same way as the DeflateDefector interop test: this asserts
        // against the real desktop when there is one, and skips cleanly on a
        // machine with no session bus or no portal.
        let Ok(connection) = zbus::blocking::Connection::session() else {
            eprintln!("SKIP: no session bus");
            return;
        };
        match read_current(&connection, DESTINATION) {
            Ok(scheme) => {
                eprintln!("portal color-scheme = {scheme} -> {:?}", preference(scheme));
                assert!(
                    scheme <= 2,
                    "color-scheme {scheme} is outside the spec's 0..=2"
                );
            }
            Err(reason) => eprintln!("SKIP: portal has no color-scheme ({reason})"),
        }
    }

    #[test]
    fn a_u32_is_found_through_any_depth_of_variant() {
        // `ReadOne` answers with `v u`, the older `Read` with `v v u`.
        let bare = Value::U32(1);
        assert_eq!(as_u32(&bare), Some(1));

        let once = Value::Value(Box::new(Value::U32(2)));
        assert_eq!(as_u32(&once), Some(2));

        let twice = Value::Value(Box::new(Value::Value(Box::new(Value::U32(1)))));
        assert_eq!(as_u32(&twice), Some(1));

        assert_eq!(as_u32(&Value::Str("dark".into())), None);
    }

    #[test]
    fn only_our_own_setting_changes_the_theme() {
        let dark = Value::U32(1);
        // The signal we care about.
        assert_eq!(
            scheme_from_signal(NAMESPACE, KEY, &dark, None),
            Some(1),
            "the appearance namespace and colour-scheme key, with a new value"
        );
        // Everything else on the same signal belongs to some other setting.
        assert_eq!(
            scheme_from_signal("org.example.other", KEY, &dark, None),
            None,
            "another namespace is not ours"
        );
        assert_eq!(
            scheme_from_signal(NAMESPACE, "accent-colour", &dark, None),
            None,
            "another key in our namespace is still not ours"
        );
        // A value we cannot read is not a scheme.
        assert_eq!(
            scheme_from_signal(NAMESPACE, KEY, &Value::Str("dark".into()), None),
            None
        );
    }

    #[test]
    fn a_repeat_of_the_scheme_already_applied_is_ignored() {
        // GNOME emits SettingChanged twice for one toggle. Acting on both costs
        // a second repaint for a theme that did not move.
        let dark = Value::U32(1);
        assert_eq!(scheme_from_signal(NAMESPACE, KEY, &dark, Some(1)), None);
        assert_eq!(
            scheme_from_signal(NAMESPACE, KEY, &dark, Some(2)),
            Some(1),
            "a genuine change is still applied"
        );
        // Wrapped in a variant, as the portal sometimes sends it.
        let wrapped = Value::Value(Box::new(Value::U32(2)));
        assert_eq!(
            scheme_from_signal(NAMESPACE, KEY, &wrapped, Some(1)),
            Some(2)
        );
    }

    #[test]
    fn applying_a_scheme_sets_the_context_theme() {
        let ctx = Context::default();
        apply(&ctx, 1);
        assert_eq!(
            ctx.options(|o| o.theme_preference),
            ThemePreference::Dark,
            "1 is prefer-dark"
        );
        apply(&ctx, 2);
        assert_eq!(ctx.options(|o| o.theme_preference), ThemePreference::Light);
        apply(&ctx, 0);
        assert_eq!(
            ctx.options(|o| o.theme_preference),
            ThemePreference::System,
            "no preference hands the choice back to egui"
        );
    }

    #[test]
    fn no_portal_on_the_bus_is_a_failure_not_a_guess() {
        // The header promises a machine without a portal still starts: every
        // failure here leaves egui's own default alone. That only holds if this
        // reports failure rather than inventing a scheme — a fabricated 0 or 1
        // would silently pin the theme on every such machine.
        let Ok(connection) = zbus::blocking::Connection::session() else {
            return; // no session bus in this environment; nothing to ask
        };
        let answer = read_current(&connection, "net.xlogicx.deepflate.NoSuchPortal");
        assert!(
            answer.is_err(),
            "nothing owns that name, so there is no scheme to report — got {answer:?}"
        );
    }
}
