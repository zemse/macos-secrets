//! Pure GUI view-model + Liquid-Glass version-guard tests (run on both OSes).

use secrets_gui::{GlassChoice, GuiViewModel, glass_choice};

#[test]
fn glass_guard_picks_by_macos_version() {
    assert_eq!(glass_choice(26), GlassChoice::LiquidGlass);
    assert_eq!(glass_choice(27), GlassChoice::LiquidGlass);
    assert_eq!(glass_choice(15), GlassChoice::VisualEffectFallback);
    assert_eq!(glass_choice(0), GlassChoice::VisualEffectFallback);
}

#[test]
fn reveal_is_scoped_to_selection() {
    let mut vm = GuiViewModel::new(vec!["a".into(), "b".into()]);
    vm.reveal("a", "SECRET");
    assert_eq!(vm.revealed_value(), Some("SECRET"));
    vm.select(1); // move selection → revealed value must clear
    assert_eq!(vm.revealed_value(), None);
}
