//! Tools dialog callback wiring, split cleanly by tool domain.

mod convert_recovery;
mod diff_grep;
mod par2;
mod repair_hash;

use std::rc::Rc;

use slint::ComponentHandle;

use crate::MainWindow;
use crate::state::SharedState;

pub(crate) fn wire_tools_dialog_callbacks(app: &MainWindow, state: &SharedState) {
    // tools-close()
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_tools_close(move || {
            st.borrow_mut().recovered_password = None;
            if let Some(app) = weak.upgrade() {
                app.set_tools_recovery_reveal(false);
                app.set_tools_recovery_result_text("".into());
                app.set_tools_recovery_found(false);
                app.set_tools_dialog_open(false);
            }
        });
    }

    par2::wire_par2_callbacks(app, state);
    repair_hash::wire_repair_and_hash_callbacks(app, state);
    convert_recovery::wire_convert_and_recovery_callbacks(app, state);
    diff_grep::wire_diff_and_grep_callbacks(app, state);
}
