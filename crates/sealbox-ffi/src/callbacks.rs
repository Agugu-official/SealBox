use std::path::Path;
use std::sync::Arc;

use sealbox_core::{archive::CancelToken, sync::SyncTransport};

use crate::{
    error::{FfiError, ffi_err_to_core},
    types::FfiProgressEvent,
};

/// Cooperative cancellation token shared across foreign UI threads and native engine callbacks.
#[derive(Debug, Default, uniffi::Object)]
pub struct FfiCancelToken {
    inner: CancelToken,
}

#[uniffi::export]
impl FfiCancelToken {
    #[uniffi::constructor]
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: CancelToken::new(),
        })
    }

    pub fn cancel(&self) {
        self.inner.cancel();
    }

    pub fn is_cancelled(&self) -> bool {
        self.inner.is_cancelled()
    }
}

impl FfiCancelToken {
    pub(crate) fn inner(&self) -> &CancelToken {
        &self.inner
    }
}

/// Foreign-implementable progress listener invoked during extract and integrity-test jobs.
#[uniffi::export(rust, foreign)]
pub trait FfiProgressListener: Send + Sync {
    fn on_progress(&self, event: FfiProgressEvent);
}

/// Foreign-implementable transport backend for end-to-end encrypted `.sbvault` synchronization.
#[uniffi::export(rust, foreign)]
pub trait FfiSyncTransport: Send + Sync {
    fn pull_remote_copy(&self, dest_path: String) -> Result<bool, FfiError>;
    fn push_merged_copy(&self, src_path: String) -> Result<(), FfiError>;
}

/// Adapts a foreign [`FfiSyncTransport`] to [`sealbox_core::sync::SyncTransport`].
pub(crate) struct SyncTransportAdapter(pub(crate) Arc<dyn FfiSyncTransport>);

impl SyncTransport for SyncTransportAdapter {
    fn pull_remote_copy(&self, dest: &Path) -> sealbox_core::Result<bool> {
        self.0
            .pull_remote_copy(dest.to_string_lossy().into_owned())
            .map_err(ffi_err_to_core)
    }

    fn push_merged_copy(&self, src: &Path) -> sealbox_core::Result<()> {
        self.0
            .push_merged_copy(src.to_string_lossy().into_owned())
            .map_err(ffi_err_to_core)
    }
}
