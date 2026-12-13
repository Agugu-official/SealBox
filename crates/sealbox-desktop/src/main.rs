slint::include_modules!();

fn main() -> Result<(), slint::PlatformError> {
    let app = MainWindow::new()?;
    let state = sealbox_core::view_state::TaskProgressView::default();
    let status = if state.active {
        state.title
    } else {
        "SealBox ready — Stage 0 desktop shell".to_string()
    };
    app.set_status_text(status.into());
    app.run()
}
