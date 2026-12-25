//! Throttle native progress before crossing UniFFI. The public listener and
//! cancellation token stay in callbacks so the Kotlin contract remains stable.
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use sealbox_core::archive::ProgressEvent;

use crate::callbacks::FfiProgressListener;

const PROGRESS_INTERVAL: Duration = Duration::from_millis(100);
const PROGRESS_STEP_PERMILLE: u32 = 10;

#[derive(Debug, Default)]
struct ThrottleState {
    last_emit: Option<Instant>,
    last_permille: u32,
}

fn progress_permille(completed_bytes: u64, total_bytes: u64) -> u32 {
    if total_bytes == 0 {
        return 0;
    }
    if completed_bytes >= total_bytes {
        return 1_000;
    }
    let scaled = (u128::from(completed_bytes) * 1_000) / u128::from(total_bytes);
    u32::try_from(scaled).unwrap_or(1_000)
}

impl ThrottleState {
    fn should_emit(&mut self, event: &ProgressEvent, now: Instant, interval: Duration) -> bool {
        let permille = progress_permille(event.completed_bytes, event.total_bytes);
        let complete = event.total_bytes > 0 && event.completed_bytes >= event.total_bytes;
        let elapsed = self
            .last_emit
            .is_none_or(|last| now.saturating_duration_since(last) >= interval);
        if complete
            || elapsed
            || permille.saturating_sub(self.last_permille) >= PROGRESS_STEP_PERMILLE
        {
            self.last_emit = Some(now);
            self.last_permille = permille;
            true
        } else {
            false
        }
    }
}

pub(crate) fn make_progress_cb(
    listener: Option<Arc<dyn FfiProgressListener>>,
) -> impl Fn(ProgressEvent) + Send + Sync {
    make_throttled_progress_cb(listener, PROGRESS_INTERVAL)
}

pub(crate) fn make_throttled_progress_cb(
    listener: Option<Arc<dyn FfiProgressListener>>,
    interval: Duration,
) -> impl Fn(ProgressEvent) + Send + Sync {
    let active = listener.map(|cb| (cb, Mutex::new(ThrottleState::default())));
    move |event| {
        let Some((listener, lock)) = &active else {
            return;
        };
        let emit = {
            let mut state = lock.lock().unwrap_or_else(PoisonError::into_inner);
            state.should_emit(&event, Instant::now(), interval)
        };
        // A listener may cancel via its existing token or re-enter the callback.
        // Never hold the throttle lock across the foreign call.
        if emit {
            listener.on_progress(event.into());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        FfiProgressListener, ThrottleState, make_progress_cb, make_throttled_progress_cb,
        progress_permille,
    };
    use crate::callbacks::FfiCancelToken;
    use crate::types::FfiProgressEvent;
    use sealbox_core::archive::ProgressEvent;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, PoisonError, Weak};
    use std::time::{Duration, Instant};

    type ProgressCallback = dyn Fn(ProgressEvent) + Send + Sync;

    #[derive(Default)]
    struct RecordingListener {
        events: Mutex<Vec<FfiProgressEvent>>,
    }

    impl RecordingListener {
        fn recorded(&self) -> Vec<FfiProgressEvent> {
            self.events.lock().unwrap().clone()
        }
    }

    impl FfiProgressListener for RecordingListener {
        fn on_progress(&self, event: FfiProgressEvent) {
            self.events.lock().unwrap().push(event);
        }
    }

    struct ReentrantListener {
        nested_cb: Mutex<Option<Weak<ProgressCallback>>>,
        calls: AtomicUsize,
    }

    impl FfiProgressListener for ReentrantListener {
        fn on_progress(&self, _event: FfiProgressEvent) {
            let call_idx = self.calls.fetch_add(1, Ordering::SeqCst);
            if call_idx == 0 {
                let nested = self
                    .nested_cb
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .as_ref()
                    .and_then(Weak::upgrade);
                if let Some(cb) = nested {
                    cb(ProgressEvent {
                        completed_bytes: 100,
                        total_bytes: 100,
                        current_entry: "nested-final".to_string(),
                    });
                }
            }
        }
    }

    #[test]
    fn cancel_token_shares_state_with_cloned_core_token() {
        let ffi_token = FfiCancelToken::new();
        let core_token = ffi_token.inner().clone();

        assert!(!ffi_token.is_cancelled());
        assert!(!core_token.is_cancelled());

        ffi_token.cancel();
        assert!(ffi_token.is_cancelled());
        assert!(core_token.is_cancelled());

        let ffi_token_2 = FfiCancelToken::new();
        let core_token_2 = ffi_token_2.inner().clone();
        core_token_2.cancel();
        assert!(ffi_token_2.is_cancelled());
    }

    #[test]
    fn progress_permille_handles_zero_and_large_totals() {
        assert_eq!(progress_permille(0, 0), 0);
        assert_eq!(progress_permille(42, 0), 0);
        assert_eq!(progress_permille(0, 100), 0);
        assert_eq!(progress_permille(1, 100), 10);
        assert_eq!(progress_permille(100, 100), 1_000);
        assert_eq!(progress_permille(150, 100), 1_000);
        assert_eq!(progress_permille(u64::MAX - 1, u64::MAX), 999);
        assert_eq!(progress_permille(u64::MAX, u64::MAX), 1_000);
    }

    fn progress(bytes: u64, total: u64) -> ProgressEvent {
        ProgressEvent {
            completed_bytes: bytes,
            total_bytes: total,
            current_entry: String::new(),
        }
    }

    #[test]
    fn unknown_totals_and_elapsed_time_use_the_last_emitted_event() {
        let mut state = ThrottleState::default();
        let now = Instant::now();
        let interval = Duration::from_millis(100);
        assert!(state.should_emit(&progress(0, 0), now, interval));
        assert!(!state.should_emit(&progress(400, 0), now + Duration::from_millis(99), interval));
        assert!(state.should_emit(&progress(500, 0), now + interval, interval));
        assert!(!state.should_emit(&progress(510, 100_000), now + interval, interval));
        assert!(state.should_emit(&progress(1_000, 100_000), now + interval, interval));
        assert!(!state.should_emit(&progress(1_999, 100_000), now + interval, interval));
        assert!(state.should_emit(&progress(2_000, 100_000), now + interval, interval));
    }

    #[test]
    fn listener_can_cancel_from_inside_the_void_callback() {
        struct CancelOnProgress(Arc<FfiCancelToken>);
        impl FfiProgressListener for CancelOnProgress {
            fn on_progress(&self, _: FfiProgressEvent) {
                self.0.cancel();
            }
        }
        let token = FfiCancelToken::new();
        let native = token.inner().clone();
        let listener = Arc::new(CancelOnProgress(token));
        let cb = make_progress_cb(Some(listener));
        assert!(!native.is_cancelled());
        cb(progress(1, 10));
        assert!(native.is_cancelled());
    }

    #[test]
    fn terminal_event_is_always_delivered_even_below_step_and_interval() {
        let listener = Arc::new(RecordingListener::default());
        let cb = make_throttled_progress_cb(
            Some(Arc::clone(&listener) as Arc<dyn FfiProgressListener>),
            Duration::from_secs(60),
        );

        cb(ProgressEvent {
            completed_bytes: 995,
            total_bytes: 1_000,
            current_entry: "almost".to_string(),
        });
        cb(ProgressEvent {
            completed_bytes: 999,
            total_bytes: 1_000,
            current_entry: "throttled".to_string(),
        });
        cb(ProgressEvent {
            completed_bytes: 1_000,
            total_bytes: 1_000,
            current_entry: "done".to_string(),
        });

        let events = listener.recorded();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].completed_bytes, 995);
        assert_eq!(events[1].completed_bytes, 1_000);
        assert_eq!(events[1].current_entry, "done");
    }

    #[test]
    fn reentrant_listener_does_not_deadlock() {
        let listener = Arc::new(ReentrantListener {
            nested_cb: Mutex::new(None),
            calls: AtomicUsize::new(0),
        });
        let cb: Arc<ProgressCallback> = Arc::new(make_throttled_progress_cb(
            Some(Arc::clone(&listener) as Arc<dyn FfiProgressListener>),
            Duration::from_secs(60),
        ));
        *listener
            .nested_cb
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(Arc::downgrade(&cb));

        cb(ProgressEvent {
            completed_bytes: 0,
            total_bytes: 100,
            current_entry: "outer-start".to_string(),
        });

        assert_eq!(listener.calls.load(Ordering::SeqCst), 2);
    }
}
