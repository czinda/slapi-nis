//! SLAPI backend references and backend transactions.
//!
//! A *backend* in DS is the database instance that stores a subtree.  Most
//! operations happen implicitly in the correct backend based on the target DN.
//! These types are needed when you must explicitly select a backend — for
//! example, when setting up an ACL check context with `slapi_access_allowed`
//! or when wrapping multiple changes in a single backend transaction.
//!
//! # Typical usage
//!
//! ```rust,ignore
//! let backend = BackendRef::new(&target_sdn)?;
//! pb.set_op_backend(&backend);
//! ```

use crate::dn::SdnRef;
use crate::error::{LDAPError, PluginError};
use crate::log::{log_error, ErrorLevel};
use crate::pblock::Pblock;
// use std::ops::Deref;

extern "C" {
    /// Begin a backend transaction on the pblock's current backend.
    ///
    /// Returns 0 on success; non-zero on failure.
    fn slapi_back_transaction_begin(pb: *const libc::c_void) -> i32;

    /// Commit the backend transaction on the pblock's current backend.
    ///
    /// Returns 0 on success; non-zero on failure.
    fn slapi_back_transaction_commit(pb: *const libc::c_void) -> i32;

    /// Abort (roll back) the backend transaction on the pblock's current backend.
    ///
    /// Returns 0 on success; non-zero on failure.
    fn slapi_back_transaction_abort(pb: *const libc::c_void) -> i32;

    /// Select the backend that exactly serves the given SDN.
    ///
    /// Returns a pointer to the backend or `NULL` if no backend serves `sdn`.
    /// The returned pointer is DS-owned; do not free it.
    fn slapi_be_select_exact(sdn: *const libc::c_void) -> *const libc::c_void;
}

/// A borrowed reference to a SLAPI backend instance.
///
/// Obtained via [`BackendRef::new`] from a known DN.  The underlying
/// `Slapi_Backend *` is owned by DS and valid for the server process lifetime.
pub struct BackendRef {
    /// Raw `*const Slapi_Backend` owned by DS; must not be freed.
    raw_be: *const libc::c_void,
}

impl BackendRef {
    /// Select the backend that exactly serves `dn`.
    ///
    /// Calls `slapi_be_select_exact`.
    ///
    /// # Errors
    ///
    /// Returns `Err(PluginError::GenericFailure)` if no backend serves the
    /// given DN (e.g. `dn` is not under any suffix).
    pub fn new(dn: &SdnRef) -> Result<Self, PluginError> {
        let raw_be = unsafe { slapi_be_select_exact(dn.as_ptr()) };
        if raw_be.is_null() {
            Err(PluginError::GenericFailure)
        } else {
            Ok(BackendRef { raw_be })
        }
    }

    /// Return the raw `*const Slapi_Backend` pointer.
    ///
    /// Valid for the server process lifetime.
    pub(crate) fn as_ptr(&self) -> *const libc::c_void {
        self.raw_be
    }

    /// Begin a backend transaction, consuming `self` and returning a
    /// [`BackendRefTxn`] RAII guard.
    ///
    /// Sets `SLAPI_BACKEND` on a fresh pblock and calls
    /// `slapi_back_transaction_begin`.
    ///
    /// The transaction is automatically **aborted** if the [`BackendRefTxn`] is
    /// dropped without calling [`BackendRefTxn::commit`].
    ///
    /// # Errors
    ///
    /// - `Err(PluginError::Pblock)` if setting the backend on the pblock fails.
    /// - `Err(PluginError::TxnFailure)` if `slapi_back_transaction_begin` fails.
    pub fn begin_txn(self) -> Result<BackendRefTxn, PluginError> {
        let mut pb = Pblock::new();
        if pb.set_op_backend(&self) != 0 {
            return Err(PluginError::Pblock);
        }
        let rc = unsafe { slapi_back_transaction_begin(pb.as_ptr()) };
        if rc != 0 {
            Err(PluginError::TxnFailure)
        } else {
            Ok(BackendRefTxn {
                pb,
                _be: self,
                committed: false,
            })
        }
    }
}

/// An active backend transaction, as an RAII guard.
///
/// Created by [`BackendRef::begin_txn`].  If dropped without calling
/// [`commit`], the transaction is automatically aborted via
/// `slapi_back_transaction_abort`.
///
/// [`commit`]: BackendRefTxn::commit
pub struct BackendRefTxn {
    /// Pblock holding the backend reference for the transaction.
    pb: Pblock,
    /// Backend reference kept alive for the transaction duration.
    // Used to keep lifetimes in check.
    _be: BackendRef,
    /// Set to `true` by [`commit`] to suppress the abort in `drop`.
    ///
    /// [`commit`]: BackendRefTxn::commit
    committed: bool,
}

impl BackendRefTxn {
    /// Commit the transaction.
    ///
    /// Calls `slapi_back_transaction_commit` and marks this guard as committed
    /// so that the `Drop` implementation does not also abort it.  Returns
    /// `Err` when DS reports a commit failure; the database may be in an
    /// inconsistent state in that case.
    pub fn commit(mut self) -> Result<(), LDAPError> {
        let rc = unsafe { slapi_back_transaction_commit(self.pb.as_ptr()) };
        if rc != 0 {
            let _ = log_error(
                ErrorLevel::Error,
                "schema-compat".to_string(),
                format!("slapi_back_transaction_commit failed: rc={rc}"),
            );
            return Err(LDAPError::from(rc));
        }
        self.committed = true;
        Ok(())
    }
}

impl Drop for BackendRefTxn {
    /// Abort the transaction if it has not been committed.
    fn drop(&mut self) {
        if !self.committed {
            unsafe {
                let _ = slapi_back_transaction_abort(self.pb.as_ptr());
            }
        }
    }
}
