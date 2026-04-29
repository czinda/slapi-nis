//! SLAPI parameter block (`Pblock` / `PblockRef`) wrappers.
//!
//! The SLAPI parameter block (`Slapi_PBlock`) is the primary data-exchange
//! mechanism between DS and plugins.  Every hook invocation receives a
//! `*const c_void` pointer to a pblock; the binding layer wraps this in a
//! [`PblockRef`] before passing it to the Rust hook method.
//!
//! # Types
//!
//! | Type | Ownership | Drop behaviour |
//! |------|-----------|----------------|
//! | [`Pblock`] | Owned (created by Rust) | `slapi_pblock_destroy` on drop |
//! | [`PblockRef`] | Borrowed (created by DS) | No drop action |
//!
//! `Pblock` derefs to `PblockRef` so all getter/setter methods are available
//! on both.  DS-owned pblocks (all hook pblocks) use `PblockRef` directly.
//! Rust-owned pblocks (search, modify) are created with [`Pblock::new`].
//!
//! # Available slots
//!
//! The pblock slots that may be read or written depend on the context:
//!
//! - **Init pblock** (`plugin_init`) — `SLAPI_PLUGIN_CONFIG_ENTRY` (slot 52),
//!   plugin version, and hook registration slots.
//! - **Operation pblocks** (pre/post hooks) — operation-specific slots such as
//!   `SLAPI_ADD_ENTRY`, `SLAPI_MODIFY_MODS`, `SLAPI_TARGET_SDN`, etc.
//!
//! # Hook registration methods
//!
//! The `register_*_fn` methods set function-pointer slots in the init pblock.
//! They are called by the [`slapi_r_plugin_hooks!`] macro; plugin code
//! normally does not call them directly.
//!
//! [`slapi_r_plugin_hooks!`]: crate::macros

use libc;
use std::ops::{Deref, DerefMut};
use std::os::raw::c_char;
use std::ptr;

use crate::backend::BackendRef;
use crate::constants::{PblockType, PluginFnType, PluginVersion};
use crate::entry::EntryRef;
use crate::error::PluginError;
pub use crate::log::{log_error, ErrorLevel};

extern "C" {
    /// Set a slot in the pblock.
    ///
    /// `arg` is the `SLAPI_*` constant identifying the slot.  `value` is cast
    /// to whatever type DS expects for that slot.  Returns 0 on success.
    fn slapi_pblock_set(pb: *const libc::c_void, arg: i32, value: *const libc::c_void) -> i32;

    /// Get a slot from the pblock.
    ///
    /// `value` must point to a `*mut c_void` that DS will fill.  Returns 0
    /// on success; non-zero (and logs an error) if the slot is unknown.
    fn slapi_pblock_get(pb: *const libc::c_void, arg: i32, value: *const libc::c_void) -> i32;

    /// Free a pblock previously allocated with `slapi_pblock_new`.
    ///
    /// DS-owned pblocks must **not** be passed here.
    fn slapi_pblock_destroy(pb: *mut libc::c_void);

    /// Allocate a new, empty pblock.
    ///
    /// Used internally by [`Pblock::new`].  The returned pointer is freed by
    /// [`Pblock`]'s `Drop` implementation via `slapi_pblock_destroy`.
    fn slapi_pblock_new() -> *mut libc::c_void;

    /// Return non-zero if the operation in `pb` is an internal DS operation.
    ///
    /// Internal operations are initiated by plugins rather than LDAP clients.
    fn slapi_op_internal(pb: *const libc::c_void) -> i32;

    /// Send an LDAP result to the client.
    ///
    /// `err` is the LDAP result code.  `matched`, `text`, `nentries`, and
    /// `urls` may all be null/zero for simple result sends.
    fn slapi_send_ldap_result(
        pb: *const libc::c_void,
        err: i32,
        matched: *const c_char,
        text: *const c_char,
        nentries: i32,
        urls: *const *const libc::c_void,
    );

    /// Send one synthesized entry to the LDAP client during a pre-search hook.
    ///
    /// Used by virtual-entry plugins to inject entries into the search result
    /// stream before (or instead of) the backend running.  `controls` is a
    /// NULL-terminated array of response controls to attach, or NULL for none.
    /// `attrs` is a NULL-terminated list of attribute names to return (NULL
    /// = all).  `attrsonly` = 1 returns only attribute types, not values.
    ///
    /// Returns 0 on success, −1 on error (e.g. client disconnected).
    fn slapi_send_ldap_search_entry(
        pb: *mut libc::c_void,
        e: *mut libc::c_void,
        controls: *const *mut libc::c_void,
        attrs: *const *const c_char,
        attrsonly: i32,
    ) -> i32;
}

/// An owned SLAPI parameter block created by Rust code.
///
/// Use `Pblock` when Rust needs to create a fresh pblock, for example when
/// building an internal search or modify operation.  The inner pblock is
/// allocated with `slapi_pblock_new` and freed with `slapi_pblock_destroy`
/// when `Pblock` is dropped.
///
/// `Pblock` derefs to [`PblockRef`], so all getter and setter methods are
/// available directly on a `Pblock` value.
pub struct Pblock {
    /// Inner borrowed reference; shares all getter/setter methods via `Deref`.
    value: PblockRef,
}

impl Default for Pblock {
    fn default() -> Self {
        Self::new()
    }
}

impl Pblock {
    /// Allocate a new, empty pblock via `slapi_pblock_new`.
    ///
    /// The pblock is freed automatically when this value is dropped.
    #[must_use]
    pub fn new() -> Pblock {
        let raw_pb = unsafe { slapi_pblock_new() };
        Pblock {
            value: PblockRef { raw_pb },
        }
    }
}

impl Deref for Pblock {
    type Target = PblockRef;

    fn deref(&self) -> &Self::Target {
        &self.value
    }
}

impl DerefMut for Pblock {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.value
    }
}

impl Drop for Pblock {
    fn drop(&mut self) {
        unsafe { slapi_pblock_destroy(self.value.raw_pb.cast_mut()) }
    }
}

/// A borrowed reference to a SLAPI parameter block.
///
/// `PblockRef` wraps a `*const c_void` pointing to a `Slapi_PBlock`.  It does
/// not own the pblock; the memory is managed by DS (for hook pblocks) or by
/// the enclosing [`Pblock`] (for Rust-allocated pblocks).
///
/// Hook methods receive `&mut PblockRef` so they can call both getters and
/// setters.  The `mut` requirement is a Rust-level convention to prevent
/// concurrent pblock access; the underlying C API does not enforce it.
pub struct PblockRef {
    /// Raw `*const c_void` to the `Slapi_PBlock`.
    ///
    /// Valid for the duration of the hook invocation (DS-owned pblocks) or
    /// until the enclosing [`Pblock`] is dropped (Rust-owned pblocks).  Must
    /// not be freed by Rust code unless this is a `Pblock` (owned) pblock.
    raw_pb: *const libc::c_void,
}

impl PblockRef {
    /// Wrap a raw DS pblock pointer in a `PblockRef`.
    ///
    /// Called by the macro-generated trampolines to convert the `*const c_void`
    /// argument received from DS into the typed `&mut PblockRef` that hook
    /// methods expect.
    #[must_use]
    pub fn new(raw_pb: *const libc::c_void) -> Self {
        PblockRef { raw_pb }
    }

    /// Return the raw pblock pointer.
    ///
    /// # Safety
    /// The returned pointer is only valid for the lifetime of this `PblockRef`.
    /// Passing it beyond that lifetime is undefined behaviour.
    #[must_use]
    pub unsafe fn as_ptr(&self) -> *const libc::c_void {
        self.raw_pb
    }

    /// Return the raw pblock pointer as a mutable pointer.
    ///
    /// Needed when calling SLAPI functions that take `*mut c_void` for the
    /// pblock even though they do not actually mutate it (e.g. `slapi_filter_test`,
    /// `slapi_send_ldap_search_entry`).
    ///
    /// # Safety
    /// The returned pointer is only valid for the lifetime of this `PblockRef`.
    #[must_use]
    pub unsafe fn as_mut_ptr(&self) -> *mut libc::c_void {
        self.raw_pb.cast_mut()
    }

    /// Return the raw `SLAPI_SEARCH_FILTER` pointer without creating a lifetime-
    /// bound [`SlapiFilterRef`].
    ///
    /// Returns `null` when the filter slot is unset.  This method is intended
    /// for backends that need to hold the filter pointer across calls that also
    /// take `&mut self` on the pblock (which would conflict with the borrow in
    /// [`get_search_filter_ref`]).
    ///
    /// # Safety
    /// The returned pointer is only valid while the search operation is active.
    ///
    /// [`get_search_filter_ref`]: PblockRef::get_search_filter_ref
    /// [`SlapiFilterRef`]: crate::filter::SlapiFilterRef
    #[must_use]
    pub unsafe fn get_search_filter_raw(&self) -> *mut libc::c_void {
        // addr_of_mut! requires the binding to be mut; the write happens
        // through the raw pointer (C code), invisible to the Rust borrow checker.
        let mut ptr: *mut libc::c_void = std::ptr::null_mut();
        slapi_pblock_get(
            self.raw_pb,
            PblockType::SearchFilter as i32,
            std::ptr::addr_of_mut!(ptr).cast::<libc::c_void>(),
        );
        ptr
    }

    /// Return the `SLAPI_SEARCH_ATTRSONLY` flag from the pblock.
    ///
    /// Returns `false` when the slot is unset.
    #[must_use]
    pub fn get_search_attrsonly(&mut self) -> bool {
        self.get_value_i32(PblockType::SearchAttrsOnly).unwrap_or(0) != 0
    }

    /// Return the raw `char **` attribute list from `SLAPI_SEARCH_ATTRS` (116).
    ///
    /// The returned pointer is valid for the lifetime of the pblock.  NULL means
    /// "return all attributes" (the default when no attribute list was requested).
    #[must_use]
    pub unsafe fn get_search_attrs_raw(&self) -> *mut *mut libc::c_char {
        let mut ptr: *mut *mut libc::c_char = std::ptr::null_mut();
        slapi_pblock_get(
            self.raw_pb,
            116, // SLAPI_SEARCH_ATTRS
            std::ptr::addr_of_mut!(ptr).cast::<libc::c_void>(),
        );
        ptr
    }

    // ── private helpers ────────────────────────────────────────────────────

    /// Set a pblock slot that holds a `*const *const c_char` (null-terminated
    /// array of C strings, e.g. OID lists and syntax name arrays).
    fn set_pb_char_arr_ptr(&mut self, req_type: PblockType, ptr: *const *const c_char) -> i32 {
        let value_ptr: *const libc::c_void = ptr.cast::<libc::c_void>();
        unsafe { slapi_pblock_set(self.raw_pb, req_type as i32, value_ptr) }
    }

    /// Set a pblock slot that holds a single `*const c_char` (C string).
    fn set_pb_char_ptr(&mut self, req_type: PblockType, ptr: *const c_char) -> i32 {
        let value_ptr: *const libc::c_void = ptr.cast::<libc::c_void>();
        unsafe { slapi_pblock_set(self.raw_pb, req_type as i32, value_ptr) }
    }

    /// Set a pblock slot that holds a `fn(*const c_void) -> i32` function pointer.
    fn set_pb_fn_ptr(
        &mut self,
        fn_type: PluginFnType,
        ptr: extern "C" fn(*const libc::c_void) -> i32,
    ) -> i32 {
        let value_ptr: *const libc::c_void = ptr as *const libc::c_void;
        unsafe { slapi_pblock_set(self.raw_pb, fn_type as i32, value_ptr) }
    }

    /// Read any pointer-sized pblock slot into a `*const c_void`.
    ///
    /// Logs at `ErrorLevel::Error` and returns `Err(())` when DS returns
    /// non-zero (unknown slot discriminant).
    fn get_value_ptr(&mut self, req_type: PblockType) -> Result<*const libc::c_void, ()> {
        let mut value: *mut libc::c_void = ptr::null_mut::<libc::c_void>();
        let value_ptr: *const libc::c_void = std::ptr::addr_of_mut!(value).cast::<libc::c_void>();
        match unsafe { slapi_pblock_get(self.raw_pb, req_type as i32, value_ptr) } {
            0 => Ok(value),
            e => {
                log_error!(ErrorLevel::Error, "Unable to get from pblock -> {:?}", e);
                Err(())
            }
        }
    }

    /// Read an `i32` pblock slot.
    ///
    /// Logs at `ErrorLevel::Error` and returns `Err(())` on failure.
    fn get_value_i32(&mut self, req_type: PblockType) -> Result<i32, ()> {
        let mut value: i32 = 0;
        let value_ptr: *const libc::c_void = std::ptr::addr_of_mut!(value).cast::<libc::c_void>();
        match unsafe { slapi_pblock_get(self.raw_pb, req_type as i32, value_ptr) } {
            0 => Ok(value),
            e => {
                log_error!(ErrorLevel::Error, "Unable to get from pblock -> {:?}", e);
                Err(())
            }
        }
    }

    // ── lifecycle hook registration ────────────────────────────────────────

    /// Register the plugin start function (`SLAPI_PLUGIN_START_FN`).
    pub fn register_start_fn(&mut self, ptr: extern "C" fn(*const libc::c_void) -> i32) -> i32 {
        self.set_pb_fn_ptr(PluginFnType::Start, ptr)
    }

    /// Register the plugin close function (`SLAPI_PLUGIN_CLOSE_FN`).
    pub fn register_close_fn(&mut self, ptr: extern "C" fn(*const libc::c_void) -> i32) -> i32 {
        self.set_pb_fn_ptr(PluginFnType::Close, ptr)
    }

    // ── pre-operation hooks ────────────────────────────────────────────────

    /// Register the pre-search hook function (`SLAPI_PLUGIN_PRE_SEARCH_FN`).
    ///
    /// The hook fires before each client-visible LDAP search.  The
    /// implementation may synthesize virtual entries via
    /// [`PblockRef::send_search_entry`].
    pub fn register_pre_search_fn(
        &mut self,
        ptr: extern "C" fn(*const libc::c_void) -> i32,
    ) -> i32 {
        self.set_pb_fn_ptr(PluginFnType::PreSearch, ptr)
    }

    /// Register the pre-compare hook function (`SLAPI_PLUGIN_PRE_COMPARE_FN`).
    pub fn register_pre_compare_fn(
        &mut self,
        ptr: extern "C" fn(*const libc::c_void) -> i32,
    ) -> i32 {
        self.set_pb_fn_ptr(PluginFnType::PreCompare, ptr)
    }

    /// Register the pre-extended-operation hook (`SLAPI_PLUGIN_PRE_EXTOP_FN`).
    ///
    /// This fires before any extended operation OID is dispatched.  It is
    /// distinct from the extop *handler* slot (`has_extop`).
    pub fn register_pre_extop_fn(
        &mut self,
        ptr: extern "C" fn(*const libc::c_void) -> i32,
    ) -> i32 {
        self.set_pb_fn_ptr(PluginFnType::PreExtop, ptr)
    }

    /// Register the pre-bind hook function (`SLAPI_PLUGIN_PRE_BIND_FN`).
    pub fn register_pre_bind_fn(&mut self, ptr: extern "C" fn(*const libc::c_void) -> i32) -> i32 {
        self.set_pb_fn_ptr(PluginFnType::PreBind, ptr)
    }

    /// Register the pre-add hook function (`SLAPI_PLUGIN_PRE_ADD_FN`).
    pub fn register_pre_add_fn(&mut self, ptr: extern "C" fn(*const libc::c_void) -> i32) -> i32 {
        self.set_pb_fn_ptr(PluginFnType::PreAdd, ptr)
    }

    /// Register the pre-modify hook function (`SLAPI_PLUGIN_PRE_MODIFY_FN`).
    pub fn register_pre_modify_fn(
        &mut self,
        ptr: extern "C" fn(*const libc::c_void) -> i32,
    ) -> i32 {
        self.set_pb_fn_ptr(PluginFnType::PreModify, ptr)
    }

    /// Register the pre-ModRDN hook function (`SLAPI_PLUGIN_PRE_MODRDN_FN`).
    pub fn register_pre_modrdn_fn(
        &mut self,
        ptr: extern "C" fn(*const libc::c_void) -> i32,
    ) -> i32 {
        self.set_pb_fn_ptr(PluginFnType::PreModRDN, ptr)
    }

    /// Register the pre-delete hook function (`SLAPI_PLUGIN_PRE_DELETE_FN`).
    pub fn register_pre_delete_fn(
        &mut self,
        ptr: extern "C" fn(*const libc::c_void) -> i32,
    ) -> i32 {
        self.set_pb_fn_ptr(PluginFnType::PreDelete, ptr)
    }

    // ── internal pre-operation hooks ───────────────────────────────────────

    /// Register the internal pre-add hook (`SLAPI_PLUGIN_INTERNAL_PRE_ADD_FN`).
    pub fn register_internal_pre_add_fn(
        &mut self,
        ptr: extern "C" fn(*const libc::c_void) -> i32,
    ) -> i32 {
        self.set_pb_fn_ptr(PluginFnType::InternalPreAdd, ptr)
    }

    /// Register the internal pre-modify hook (`SLAPI_PLUGIN_INTERNAL_PRE_MODIFY_FN`).
    pub fn register_internal_pre_modify_fn(
        &mut self,
        ptr: extern "C" fn(*const libc::c_void) -> i32,
    ) -> i32 {
        self.set_pb_fn_ptr(PluginFnType::InternalPreModify, ptr)
    }

    // ── backend pre-operation hooks (bepreoperation) ───────────────────────

    /// Register the backend pre-add hook (`SLAPI_PLUGIN_BE_PRE_ADD_FN`).
    pub fn register_be_pre_add_fn(
        &mut self,
        ptr: extern "C" fn(*const libc::c_void) -> i32,
    ) -> i32 {
        self.set_pb_fn_ptr(PluginFnType::BePreAdd, ptr)
    }

    /// Register the backend pre-modify hook (`SLAPI_PLUGIN_BE_PRE_MODIFY_FN`).
    pub fn register_be_pre_modify_fn(
        &mut self,
        ptr: extern "C" fn(*const libc::c_void) -> i32,
    ) -> i32 {
        self.set_pb_fn_ptr(PluginFnType::BePreModify, ptr)
    }

    /// Register the backend pre-ModRDN hook (`SLAPI_PLUGIN_BE_PRE_MODRDN_FN`).
    pub fn register_be_pre_modrdn_fn(
        &mut self,
        ptr: extern "C" fn(*const libc::c_void) -> i32,
    ) -> i32 {
        self.set_pb_fn_ptr(PluginFnType::BePreModRDN, ptr)
    }

    /// Register the backend pre-delete hook (`SLAPI_PLUGIN_BE_PRE_DELETE_FN`).
    pub fn register_be_pre_delete_fn(
        &mut self,
        ptr: extern "C" fn(*const libc::c_void) -> i32,
    ) -> i32 {
        self.set_pb_fn_ptr(PluginFnType::BePreDelete, ptr)
    }

    // ── backend-transaction pre-operation hooks ────────────────────────────

    /// Register the betxn pre-add hook (`SLAPI_PLUGIN_BE_TXN_PRE_ADD_FN`).
    pub fn register_betxn_pre_add_fn(
        &mut self,
        ptr: extern "C" fn(*const libc::c_void) -> i32,
    ) -> i32 {
        self.set_pb_fn_ptr(PluginFnType::BeTxnPreAdd, ptr)
    }

    /// Register the betxn pre-modify hook (`SLAPI_PLUGIN_BE_TXN_PRE_MODIFY_FN`).
    pub fn register_betxn_pre_modify_fn(
        &mut self,
        ptr: extern "C" fn(*const libc::c_void) -> i32,
    ) -> i32 {
        self.set_pb_fn_ptr(PluginFnType::BeTxnPreModify, ptr)
    }

    /// Register the betxn pre-ModRDN hook (`SLAPI_PLUGIN_BE_TXN_PRE_MODRDN_FN`).
    pub fn register_betxn_pre_modrdn_fn(
        &mut self,
        ptr: extern "C" fn(*const libc::c_void) -> i32,
    ) -> i32 {
        self.set_pb_fn_ptr(PluginFnType::BeTxnPreModRDN, ptr)
    }

    /// Register the betxn pre-delete hook (`SLAPI_PLUGIN_BE_TXN_PRE_DELETE_FN`).
    pub fn register_betxn_pre_delete_fn(
        &mut self,
        ptr: extern "C" fn(*const libc::c_void) -> i32,
    ) -> i32 {
        self.set_pb_fn_ptr(PluginFnType::BeTxnPreDelete, ptr)
    }

    // ── post-operation hooks ───────────────────────────────────────────────

    /// Register the post-bind hook function (`SLAPI_PLUGIN_POST_BIND_FN`).
    pub fn register_post_bind_fn(&mut self, ptr: extern "C" fn(*const libc::c_void) -> i32) -> i32 {
        self.set_pb_fn_ptr(PluginFnType::PostBind, ptr)
    }

    /// Register the post-add hook function (`SLAPI_PLUGIN_POST_ADD_FN`).
    pub fn register_post_add_fn(&mut self, ptr: extern "C" fn(*const libc::c_void) -> i32) -> i32 {
        self.set_pb_fn_ptr(PluginFnType::PostAdd, ptr)
    }

    /// Register the post-modify hook function (`SLAPI_PLUGIN_POST_MODIFY_FN`).
    pub fn register_post_modify_fn(
        &mut self,
        ptr: extern "C" fn(*const libc::c_void) -> i32,
    ) -> i32 {
        self.set_pb_fn_ptr(PluginFnType::PostModify, ptr)
    }

    /// Register the post-ModRDN hook function (`SLAPI_PLUGIN_POST_MODRDN_FN`).
    pub fn register_post_modrdn_fn(
        &mut self,
        ptr: extern "C" fn(*const libc::c_void) -> i32,
    ) -> i32 {
        self.set_pb_fn_ptr(PluginFnType::PostModRDN, ptr)
    }

    /// Register the post-delete hook function (`SLAPI_PLUGIN_POST_DELETE_FN`).
    pub fn register_post_delete_fn(
        &mut self,
        ptr: extern "C" fn(*const libc::c_void) -> i32,
    ) -> i32 {
        self.set_pb_fn_ptr(PluginFnType::PostDelete, ptr)
    }

    // ── internal post-operation hooks ──────────────────────────────────────

    /// Register the internal post-add hook (`SLAPI_PLUGIN_INTERNAL_POST_ADD_FN`).
    pub fn register_internal_post_add_fn(
        &mut self,
        ptr: extern "C" fn(*const libc::c_void) -> i32,
    ) -> i32 {
        self.set_pb_fn_ptr(PluginFnType::InternalPostAdd, ptr)
    }

    /// Register the internal post-modify hook (`SLAPI_PLUGIN_INTERNAL_POST_MODIFY_FN`).
    pub fn register_internal_post_modify_fn(
        &mut self,
        ptr: extern "C" fn(*const libc::c_void) -> i32,
    ) -> i32 {
        self.set_pb_fn_ptr(PluginFnType::InternalPostModify, ptr)
    }

    /// Register the internal post-ModRDN hook (`SLAPI_PLUGIN_INTERNAL_POST_MODRDN_FN`).
    pub fn register_internal_post_modrdn_fn(
        &mut self,
        ptr: extern "C" fn(*const libc::c_void) -> i32,
    ) -> i32 {
        self.set_pb_fn_ptr(PluginFnType::InternalPostModRDN, ptr)
    }

    /// Register the internal post-delete hook (`SLAPI_PLUGIN_INTERNAL_POST_DELETE_FN`).
    pub fn register_internal_post_delete_fn(
        &mut self,
        ptr: extern "C" fn(*const libc::c_void) -> i32,
    ) -> i32 {
        self.set_pb_fn_ptr(PluginFnType::InternalPostDelete, ptr)
    }

    // ── backend post-operation hooks (bepostoperation) ─────────────────────

    /// Register the backend post-add hook (`SLAPI_PLUGIN_BE_POST_ADD_FN`).
    pub fn register_be_post_add_fn(
        &mut self,
        ptr: extern "C" fn(*const libc::c_void) -> i32,
    ) -> i32 {
        self.set_pb_fn_ptr(PluginFnType::BePostAdd, ptr)
    }

    /// Register the backend post-modify hook (`SLAPI_PLUGIN_BE_POST_MODIFY_FN`).
    pub fn register_be_post_modify_fn(
        &mut self,
        ptr: extern "C" fn(*const libc::c_void) -> i32,
    ) -> i32 {
        self.set_pb_fn_ptr(PluginFnType::BePostModify, ptr)
    }

    /// Register the backend post-ModRDN hook (`SLAPI_PLUGIN_BE_POST_MODRDN_FN`).
    pub fn register_be_post_modrdn_fn(
        &mut self,
        ptr: extern "C" fn(*const libc::c_void) -> i32,
    ) -> i32 {
        self.set_pb_fn_ptr(PluginFnType::BePostModRDN, ptr)
    }

    /// Register the backend post-delete hook (`SLAPI_PLUGIN_BE_POST_DELETE_FN`).
    pub fn register_be_post_delete_fn(
        &mut self,
        ptr: extern "C" fn(*const libc::c_void) -> i32,
    ) -> i32 {
        self.set_pb_fn_ptr(PluginFnType::BePostDelete, ptr)
    }

    // ── backend-txn post-operation hooks (betxnpostoperation) ──────────────

    /// Register the betxn post-add hook (`SLAPI_PLUGIN_BE_TXN_POST_ADD_FN`).
    pub fn register_betxn_post_add_fn(
        &mut self,
        ptr: extern "C" fn(*const libc::c_void) -> i32,
    ) -> i32 {
        self.set_pb_fn_ptr(PluginFnType::BeTxnPostAdd, ptr)
    }

    /// Register the betxn post-modify hook (`SLAPI_PLUGIN_BE_TXN_POST_MODIFY_FN`).
    pub fn register_betxn_post_modify_fn(
        &mut self,
        ptr: extern "C" fn(*const libc::c_void) -> i32,
    ) -> i32 {
        self.set_pb_fn_ptr(PluginFnType::BeTxnPostModify, ptr)
    }

    /// Register the betxn post-ModRDN hook (`SLAPI_PLUGIN_BE_TXN_POST_MODRDN_FN`).
    pub fn register_betxn_post_modrdn_fn(
        &mut self,
        ptr: extern "C" fn(*const libc::c_void) -> i32,
    ) -> i32 {
        self.set_pb_fn_ptr(PluginFnType::BeTxnPostModRDN, ptr)
    }

    /// Register the betxn post-delete hook (`SLAPI_PLUGIN_BE_TXN_POST_DELETE_FN`).
    pub fn register_betxn_post_delete_fn(
        &mut self,
        ptr: extern "C" fn(*const libc::c_void) -> i32,
    ) -> i32 {
        self.set_pb_fn_ptr(PluginFnType::BeTxnPostDelete, ptr)
    }

    // ── syntax plugin registration ─────────────────────────────────────────

    /// Register the syntax filter-AVA function.
    ///
    /// Uses a raw `slapi_pblock_set` call because the function signature does
    /// not match the standard `fn(*const c_void) -> i32` pattern.
    pub fn register_syntax_filter_ava_fn(
        &mut self,
        ptr: extern "C" fn(
            *const core::ffi::c_void,
            *const core::ffi::c_void,
            *const core::ffi::c_void,
            i32,
            *mut core::ffi::c_void,
        ) -> i32,
    ) -> i32 {
        // We can't use self.set_pb_fn_ptr here as the fn type sig is different.
        let value_ptr: *const libc::c_void = ptr as *const libc::c_void;
        unsafe { slapi_pblock_set(self.raw_pb, PluginFnType::SyntaxFilterAva as i32, value_ptr) }
    }

    /// Register the syntax values-to-keys function.
    pub fn register_syntax_values2keys_fn(
        &mut self,
        ptr: extern "C" fn(*const libc::c_void) -> i32,
    ) -> i32 {
        self.set_pb_fn_ptr(PluginFnType::SyntaxValuesToKeys, ptr)
    }

    /// Register the syntax assertion-to-keys-AVA function.
    pub fn register_syntax_assertion2keys_fn(
        &mut self,
        ptr: extern "C" fn(*const libc::c_void) -> i32,
    ) -> i32 {
        self.set_pb_fn_ptr(PluginFnType::SyntaxAssertion2KeysAva, ptr)
    }

    /// Register the syntax flags function.
    pub fn register_syntax_flags_fn(
        &mut self,
        ptr: extern "C" fn(*const libc::c_void) -> i32,
    ) -> i32 {
        self.set_pb_fn_ptr(PluginFnType::SyntaxFlags, ptr)
    }

    /// Register the syntax OID string (`SLAPI_PLUGIN_SYNTAX_OID`).
    pub fn register_syntax_oid(&mut self, ptr: *const c_char) -> i32 {
        self.set_pb_char_ptr(PblockType::SyntaxOid, ptr)
    }

    /// Register the syntax compare function.
    pub fn register_syntax_compare_fn(
        &mut self,
        ptr: extern "C" fn(*const libc::c_void) -> i32,
    ) -> i32 {
        self.set_pb_fn_ptr(PluginFnType::SyntaxCompare, ptr)
    }

    /// Register the syntax validate function.
    pub fn register_syntax_validate_fn(
        &mut self,
        ptr: extern "C" fn(*const libc::c_void) -> i32,
    ) -> i32 {
        self.set_pb_fn_ptr(PluginFnType::SyntaxValidate, ptr)
    }

    /// Register the null-terminated syntax name array (`SLAPI_PLUGIN_SYNTAX_NAMES`).
    pub fn register_syntax_names(&mut self, arr_ptr: *const *const c_char) -> i32 {
        self.set_pb_char_arr_ptr(PblockType::SyntaxNames, arr_ptr)
    }

    // ── matching rule registration ─────────────────────────────────────────

    /// Register the matching-rule filter-create function.
    pub fn register_mr_filter_create_fn(
        &mut self,
        ptr: extern "C" fn(*const libc::c_void) -> i32,
    ) -> i32 {
        self.set_pb_fn_ptr(PluginFnType::MRFilterCreate, ptr)
    }

    /// Register the matching-rule indexer-create function.
    pub fn register_mr_indexer_create_fn(
        &mut self,
        ptr: extern "C" fn(*const libc::c_void) -> i32,
    ) -> i32 {
        self.set_pb_fn_ptr(PluginFnType::MRIndexerCreate, ptr)
    }

    /// Register the matching-rule filter-AVA function.
    ///
    /// Uses a raw `slapi_pblock_set` call because the signature differs from
    /// the standard `fn(*const c_void) -> i32` pattern.
    pub fn register_mr_filter_ava_fn(
        &mut self,
        ptr: extern "C" fn(
            *const core::ffi::c_void,
            *const core::ffi::c_void,
            *const core::ffi::c_void,
            i32,
            *mut core::ffi::c_void,
        ) -> i32,
    ) -> i32 {
        let value_ptr: *const libc::c_void = ptr as *const libc::c_void;
        unsafe { slapi_pblock_set(self.raw_pb, PluginFnType::MRFilterAva as i32, value_ptr) }
    }

    /// Register the matching-rule filter-sub function.
    pub fn register_mr_filter_sub_fn(
        &mut self,
        ptr: extern "C" fn(*const libc::c_void) -> i32,
    ) -> i32 {
        self.set_pb_fn_ptr(PluginFnType::MRFilterSub, ptr)
    }

    /// Register the matching-rule values-to-keys function.
    ///
    /// Uses a raw `slapi_pblock_set` call because the signature differs from
    /// the standard `fn(*const c_void) -> i32` pattern.
    pub fn register_mr_values2keys_fn(
        &mut self,
        ptr: extern "C" fn(
            *const core::ffi::c_void,
            *const core::ffi::c_void,
            *mut core::ffi::c_void,
            i32,
        ) -> i32,
    ) -> i32 {
        let value_ptr: *const libc::c_void = ptr as *const libc::c_void;
        unsafe { slapi_pblock_set(self.raw_pb, PluginFnType::MRValuesToKeys as i32, value_ptr) }
    }

    /// Register the matching-rule assertion-to-keys-AVA function.
    pub fn register_mr_assertion2keys_ava_fn(
        &mut self,
        ptr: extern "C" fn(*const libc::c_void) -> i32,
    ) -> i32 {
        self.set_pb_fn_ptr(PluginFnType::MRAssertionToKeysAva, ptr)
    }

    /// Register the matching-rule assertion-to-keys-sub function.
    pub fn register_mr_assertion2keys_sub_fn(
        &mut self,
        ptr: extern "C" fn(*const libc::c_void) -> i32,
    ) -> i32 {
        self.set_pb_fn_ptr(PluginFnType::MRAssertionToKeysSub, ptr)
    }

    /// Register the matching-rule compare function.
    ///
    /// Uses a raw `slapi_pblock_set` call because the signature takes two
    /// arguments rather than one.
    pub fn register_mr_compare_fn(
        &mut self,
        ptr: extern "C" fn(*const libc::c_void, *const libc::c_void) -> i32,
    ) -> i32 {
        let value_ptr: *const libc::c_void = ptr as *const libc::c_void;
        unsafe { slapi_pblock_set(self.raw_pb, PluginFnType::MRCompare as i32, value_ptr) }
    }

    /// Register the null-terminated matching-rule name array (`SLAPI_PLUGIN_MR_NAMES`).
    pub fn register_mr_names(&mut self, arr_ptr: *const *const c_char) -> i32 {
        self.set_pb_char_arr_ptr(PblockType::MRNames, arr_ptr)
    }

    // ── password storage scheme registration ───────────────────────────────

    /// Register the password storage encrypt function.
    ///
    /// The function receives the cleartext password and returns the encoded
    /// form as a `*const c_char` (DS will strdup it).
    pub fn register_pwd_storage_encrypt_fn(
        &mut self,
        ptr: extern "C" fn(*const c_char) -> *const c_char,
    ) -> i32 {
        let value_ptr: *const libc::c_void = ptr as *const libc::c_void;
        unsafe {
            slapi_pblock_set(
                self.raw_pb,
                PluginFnType::PwdStorageEncrypt as i32,
                value_ptr,
            )
        }
    }

    /// Register the password storage compare function.
    ///
    /// The function receives the cleartext and the already-encoded password;
    /// returns non-zero if they match.
    pub fn register_pwd_storage_compare_fn(
        &mut self,
        ptr: extern "C" fn(*const c_char, *const c_char) -> i32,
    ) -> i32 {
        let value_ptr: *const libc::c_void = ptr as *const libc::c_void;
        unsafe {
            slapi_pblock_set(
                self.raw_pb,
                PluginFnType::PwdStorageCompare as i32,
                value_ptr,
            )
        }
    }

    /// Register the `{SCHEME}` name used in `userPassword` values.
    pub fn register_pwd_storage_scheme_name(&mut self, ptr: *const c_char) -> i32 {
        self.set_pb_char_ptr(PblockType::PwdStorageSchemeName, ptr)
    }

    // ── extended operation registration ───────────────────────────────────

    /// Register the extended operation handler function (`SLAPI_PLUGIN_EXT_OP_FN`).
    pub fn register_extop_fn(&mut self, ptr: extern "C" fn(*const libc::c_void) -> i32) -> i32 {
        self.set_pb_fn_ptr(PluginFnType::ExtOpFn, ptr)
    }

    /// Register the NULL-terminated OID list for an extended operation plugin.
    ///
    /// `ptr` must point to a `*const c_char` array that remains valid for the
    /// lifetime of the DS process (typically a `static mut` array).
    pub fn register_extop_oidlist(&mut self, ptr: *const *const c_char) -> i32 {
        let value_ptr: *const libc::c_void = ptr.cast::<libc::c_void>();
        unsafe { slapi_pblock_set(self.raw_pb, PluginFnType::ExtOpOidList as i32, value_ptr) }
    }

    /// Register the NULL-terminated name list for an extended operation plugin.
    ///
    /// `ptr` must point to a `*const c_char` array that remains valid for the
    /// lifetime of the DS process (typically a `static mut` array).
    pub fn register_extop_namelist(&mut self, ptr: *const *const c_char) -> i32 {
        let value_ptr: *const libc::c_void = ptr.cast::<libc::c_void>();
        unsafe { slapi_pblock_set(self.raw_pb, PluginFnType::ExtOpNameList as i32, value_ptr) }
    }

    // ── operation pblock getters ───────────────────────────────────────────

    /// Get the plugin configuration entry (`SLAPI_PLUGIN_CONFIG_ENTRY`, slot 52).
    ///
    /// Available only during `plugin_init` (the init pblock).  Returns `None`
    /// if the slot is not set (e.g. when called from an operation pblock).
    pub fn get_plugin_config_entryref(&mut self) -> Option<EntryRef> {
        self.get_value_ptr(PblockType::ConfigEntry)
            .ok()
            .filter(|p| !p.is_null())
            .map(EntryRef::new)
    }

    /// Get the entry being added (`SLAPI_ADD_ENTRY`, slot 60).
    ///
    /// Available in `pre_add` and `betxn_pre_add` hooks.
    ///
    /// # Errors
    ///
    /// Returns `Err(PluginError::Pblock)` if the pblock slot cannot be read.
    pub fn get_op_add_entryref(&mut self) -> Result<EntryRef, PluginError> {
        self.get_value_ptr(PblockType::AddEntry)
            .map_err(|()| PluginError::Pblock)
            .map(EntryRef::new)
    }

    /// Get the entry as it existed *before* the operation (`SLAPI_ENTRY_PRE_OP`, slot 52).
    ///
    /// Slot 52 is shared with `SLAPI_PLUGIN_CONFIG_ENTRY`; during operation
    /// hooks it holds the pre-operation entry.  Available in `be_pre_modify`,
    /// `be_post_modify`, and related hooks.
    pub fn get_pre_op_entryref(&mut self) -> Option<EntryRef> {
        self.get_value_ptr(PblockType::ConfigEntry)
            .ok()
            .filter(|p| !p.is_null())
            .map(EntryRef::new)
    }

    /// Get the raw SLAPI operation object (`SLAPI_OPERATION`, slot 132).
    ///
    /// Returns `None` when the slot is unset.  Pass the returned pointer to
    /// [`ffi::slapi_get_object_extension`][crate::ffi::slapi_get_object_extension]
    /// to retrieve per-operation plugin data attached by a pre-operation hook.
    pub fn get_operation_raw(&mut self) -> Option<*const libc::c_void> {
        self.get_value_ptr(PblockType::Operation)
            .ok()
            .filter(|p| !p.is_null())
    }

    /// Get the committed entry after the operation (`SLAPI_ENTRY_POST_OP`, slot 53).
    ///
    /// Available in `post_add`, `post_modify`, `post_delete`, and
    /// `post_modrdn` hooks.  Returns `None` when the slot is unset or the
    /// operation failed.
    ///
    /// Prefer this over performing a separate internal search in a post-op hook.
    pub fn get_post_op_entryref(&mut self) -> Option<EntryRef> {
        self.get_value_ptr(PblockType::EntryPostOp)
            .ok()
            .filter(|p| !p.is_null())
            .map(EntryRef::new)
    }

    /// Get the target SDN of the current operation (`SLAPI_TARGET_SDN`).
    ///
    /// Covers `SLAPI_TARGET_SDN`, `SLAPI_BIND_TARGET_SDN`,
    /// `SLAPI_MODIFY_TARGET_SDN`, etc. (all map to the same slot).
    /// Returns `None` when the slot is null.
    pub fn get_target_sdn(&mut self) -> Option<crate::dn::SdnRef> {
        self.get_value_ptr(PblockType::TargetSdn)
            .ok()
            .filter(|p| !p.is_null())
            .map(crate::dn::SdnRef::new)
    }

    /// Get the LDAP search scope from the pblock (`SLAPI_SEARCH_SCOPE`).
    ///
    /// Valid only inside `pre_search` / `post_search` hooks.
    /// Returns `None` if the slot is unset or the value is not a recognized scope.
    pub fn get_search_scope(&mut self) -> Option<crate::search::SearchScope> {
        let scope = self.get_value_i32(PblockType::SearchScope).ok()?;
        match scope {
            0 => Some(crate::search::SearchScope::Base),
            1 => Some(crate::search::SearchScope::Onelevel),
            2 => Some(crate::search::SearchScope::Subtree),
            _ => None,
        }
    }

    /// Get the LDAP search filter from the pblock (`SLAPI_SEARCH_FILTER`).
    ///
    /// Valid only inside `pre_search` / `post_search` hooks.  The returned
    /// [`SlapiFilterRef`] borrows the filter from the pblock; do not free it.
    ///
    /// Returns `None` if the slot is null.
    pub fn get_search_filter_ref(&mut self) -> Option<crate::filter::SlapiFilterRef<'_>> {
        self.get_value_ptr(PblockType::SearchFilter)
            .ok()
            .filter(|p| !p.is_null())
            .map(|p| {
                // SAFETY: DS owns the Slapi_Filter pointed to by p; it is valid
                // for the lifetime of the pblock (&mut self).  We cast the
                // *const to *mut because slapi_filter_test requires *mut, but
                // slapi-r-plugin never mutates through this pointer.
                unsafe { crate::filter::SlapiFilterRef::new(p.cast_mut()) }
            })
    }

    /// Send one synthesized `OwnedEntry` to the LDAP client.
    ///
    /// Call this from a `pre_search` hook for each virtual entry that matches
    /// the search request.  After sending all entries, return `Ok(())` to let
    /// the backend also run, or call [`reject_unwilling`] to suppress it.
    ///
    /// `attrs` restricts the returned attribute types (pass `None` for all).
    /// `attrs_only` returns only attribute names without values.
    ///
    /// Returns `Ok(())` on success; `Err(PluginError::GenericFailure)` if the
    /// client disconnected or DS signalled an error.
    ///
    /// [`reject_unwilling`]: PblockRef::reject_unwilling
    ///
    /// # Errors
    ///
    /// Returns `Err(PluginError::GenericFailure)` when the underlying
    /// `slapi_send_ldap_search_entry` call returns −1.
    pub fn send_search_entry(
        &mut self,
        entry: &crate::entry::OwnedEntry,
        attrs: Option<&[&str]>,
        attrs_only: bool,
    ) -> Result<(), PluginError> {
        // Build a NULL-terminated C-string array for the attrs list.
        let owned: Vec<std::ffi::CString>;
        let attrs_ptr: *const *const c_char = if let Some(a) = attrs {
            owned = a.iter()
                .filter_map(|s| std::ffi::CString::new(*s).ok())
                .collect();
            let mut ptrs: Vec<*const c_char> = owned.iter().map(|s| s.as_ptr()).collect();
            ptrs.push(std::ptr::null());
            ptrs.as_ptr()
        } else {
            std::ptr::null()
        };

        // SAFETY: self.raw_pb is a valid pblock pointer for the duration of
        // this hook call.  entry.as_ptr() returns a valid Slapi_Entry*.
        let rc = unsafe {
            slapi_send_ldap_search_entry(
                self.raw_pb.cast_mut(),
                entry.as_ptr().cast_mut(),
                std::ptr::null(),
                attrs_ptr,
                i32::from(attrs_only),
            )
        };
        if rc == 0 { Ok(()) } else { Err(PluginError::GenericFailure) }
    }

    /// Get the bind DN from the connection (`SLAPI_CONN_DN`).
    ///
    /// Returns `None` for anonymous or unauthenticated connections.
    pub fn get_conn_dn(&mut self) -> Option<String> {
        self.get_value_ptr(PblockType::ConnDn)
            .ok()
            .filter(|p| !p.is_null())
            .and_then(|p| {
                let cs = unsafe { std::ffi::CStr::from_ptr(p.cast::<c_char>()) };
                cs.to_str().ok().map(str::to_owned)
            })
    }

    /// Get the authentication method used for the connection (`SLAPI_CONN_AUTHMETHOD`).
    ///
    /// Returns a string such as `"LDAP"`, `"SSL"`, or `"SASL"`.
    pub fn get_conn_authmethod(&mut self) -> Option<String> {
        self.get_value_ptr(PblockType::ConnAuthMethod)
            .ok()
            .filter(|p| !p.is_null())
            .and_then(|p| {
                let cs = unsafe { std::ffi::CStr::from_ptr(p.cast::<c_char>()) };
                cs.to_str().ok().map(str::to_owned)
            })
    }

    /// Get the OID of an incoming extended operation request (`SLAPI_EXT_OP_REQ_OID`).
    ///
    /// Available in `extop` hooks.  Use this to dispatch to the correct handler
    /// when a plugin registers multiple OIDs.
    pub fn get_extop_req_oid(&mut self) -> Option<String> {
        self.get_value_ptr(PblockType::ExtOpReqOid)
            .ok()
            .filter(|p| !p.is_null())
            .and_then(|p| {
                let cs = unsafe { std::ffi::CStr::from_ptr(p.cast::<c_char>()) };
                cs.to_str().ok().map(str::to_owned)
            })
    }

    /// Get the raw BER value of an incoming extended operation request (`SLAPI_EXT_OP_REQ_VALUE`).
    ///
    /// Available in `extop` hooks.  The returned [`BerValRef`] is valid for the
    /// duration of the hook invocation.
    ///
    /// [`BerValRef`]: crate::ber::BerValRef
    pub fn get_extop_req_value(&mut self) -> Option<crate::ber::BerValRef> {
        self.get_value_ptr(PblockType::ExtOpReqValue)
            .ok()
            .filter(|p| !p.is_null())
            .map(crate::ber::BerValRef::new)
    }

    // ── operation pblock setters ───────────────────────────────────────────

    /// Set the OID of the extended operation response (`SLAPI_EXT_OP_RET_OID`, slot 162).
    ///
    /// DS strdups the string, so the `CString` may be freed after this call returns.
    pub fn set_extop_ret_oid(&mut self, oid: &str) -> i32 {
        use std::ffi::CString;
        let Ok(cs) = CString::new(oid) else {
            return 1;
        };
        // DS strdups this; passing the stack pointer is safe.
        unsafe {
            slapi_pblock_set(
                self.raw_pb,
                PblockType::ExtOpRetOid as i32,
                cs.as_ptr().cast::<libc::c_void>(),
            )
        }
    }

    /// Set the BER response value for an extended operation (`SLAPI_EXT_OP_RET_VALUE`).
    pub fn set_extop_ret_value(&mut self, bv: &crate::ber::BerValRef) -> i32 {
        unsafe { slapi_pblock_set(self.raw_pb, PblockType::ExtOpRetValue as i32, bv.as_ptr()) }
    }

    /// Attach a response control to the current LDAP operation result.
    ///
    /// DS includes all controls added via this function in the LDAP response
    /// sent to the client.  Unlike [`set_extop_ret_value`] (which sets the
    /// `ExtendedResponse` value field), this adds an LDAP response control
    /// that the client reads via `ldap_parse_result(…, serverctrls, …)`.
    ///
    /// Used by the IPA keytab extended operations to return key material in
    /// a server control with OID `2.16.840.1.113730.3.8.10.5`.
    ///
    /// [`set_extop_ret_value`]: PblockRef::set_extop_ret_value
    pub fn add_response_control(&mut self, oid: &str, val: &[u8], iscritical: i32) -> i32 {
        use std::ffi::CString;
        let Ok(oid_c) = CString::new(oid) else {
            return -1;
        };
        let bv = crate::ber::OwnedBerVal::from_bytes(val);
        // SAFETY: self.raw_pb is a valid DS pblock; oid_c is a valid NUL-terminated
        // string; bv is a valid ol_berval referencing `val`, which outlives this call.
        // slapi_add_rescontrol copies the oid and berval into DS-managed memory.
        unsafe {
            crate::ffi::slapi_add_rescontrol(
                self.raw_pb,
                oid_c.as_ptr(),
                bv.as_ptr().cast_mut(),
                iscritical,
            )
        }
    }

    /// Get the modify-mods list (`SLAPI_MODIFY_MODS`) as a raw pointer.
    ///
    /// Returns `None` when no mods are present.  The pointer points to a
    /// `LDAPMod **` list owned by DS; do not free it.
    pub fn get_modify_mods_raw(&mut self) -> Option<*const libc::c_void> {
        self.get_value_ptr(PblockType::ModifyMods)
            .ok()
            .filter(|p| !p.is_null())
    }

    /// Set the modify-mods list (`SLAPI_MODIFY_MODS`).
    ///
    /// # Safety
    /// `mods` must be a valid pointer to a `LDAPMod **` list that outlives
    /// the pblock operation this is being set for.
    pub unsafe fn set_modify_mods_raw(&mut self, mods: *const libc::c_void) -> i32 {
        slapi_pblock_set(self.raw_pb, PblockType::ModifyMods as i32, mods)
    }

    /// Get the original target DN string (`SLAPI_ORIGINAL_TARGET`).
    pub fn get_original_target(&mut self) -> Option<String> {
        self.get_value_ptr(PblockType::OriginalTarget)
            .ok()
            .filter(|p| !p.is_null())
            .and_then(|p| {
                let cs = unsafe { std::ffi::CStr::from_ptr(p.cast::<c_char>()) };
                cs.to_str().ok().map(str::to_owned)
            })
    }

    /// Set the plugin version string (`SLAPI_PLUGIN_VERSION`).
    pub fn set_plugin_version(&mut self, vers: &PluginVersion) -> i32 {
        self.set_pb_char_ptr(PblockType::Version, vers.to_char_ptr())
    }

    /// Set `SLAPI_BACKEND` (slot 130) from a [`BackendRef`].
    pub fn set_op_backend(&mut self, be: &BackendRef) -> i32 {
        unsafe { slapi_pblock_set(self.raw_pb, PblockType::Backend as i32, be.as_ptr()) }
    }

    /// Set `SLAPI_BACKEND` (slot 130) from a raw backend pointer.
    ///
    /// Used when setting up an ACL-check context via `slapi_access_allowed`.
    ///
    /// # Safety
    ///
    /// `be` must be a valid pointer to a SLAPI backend returned by
    /// `slapi_be_select` or equivalent, and must remain valid for the duration
    /// of the pblock's use.
    pub unsafe fn set_backend_raw(&mut self, be: *const libc::c_void) -> i32 {
        unsafe { slapi_pblock_set(self.raw_pb, PblockType::Backend as i32, be) }
    }

    /// Get `SLAPI_REQUESTOR_ISROOT` (slot 133).
    ///
    /// Returns `true` when the requestor is the Directory Manager (cn=Directory Manager),
    /// `false` for all other requestors including when the slot is unset.
    pub fn get_requestor_isroot(&mut self) -> bool {
        self.get_value_i32(PblockType::RequestorIsRoot)
            .is_ok_and(|v| v != 0)
    }

    /// Set `SLAPI_REQUESTOR_ISROOT` (slot 133).
    ///
    /// Pass `1` when the requestor is the Directory Manager, `0` otherwise.
    /// Required before calling `slapi_access_allowed` so the ACL engine knows
    /// the requestor's privilege level.
    pub fn set_requestor_isroot(&mut self, is_root: i32) -> i32 {
        unsafe {
            slapi_pblock_set(
                self.raw_pb,
                PblockType::RequestorIsRoot as i32,
                std::ptr::addr_of!(is_root).cast::<libc::c_void>(),
            )
        }
    }

    /// Check whether `bind_dn` has `access` on `attr` of `entry`.
    ///
    /// Convenience wrapper that sets `SLAPI_REQUESTOR_ISROOT` and
    /// `SLAPI_BACKEND` on this pblock, then calls `slapi_access_allowed`.
    ///
    /// Returns `LDAP_SUCCESS` (0) when access is granted; non-zero when denied
    /// or when an internal error prevents the ACL evaluation.  Pass one of the
    /// `SLAPI_ACL_READ`, `SLAPI_ACL_WRITE`, or `SLAPI_ACL_ADD` constants for
    /// the `access` argument.
    pub fn check_access(
        &mut self,
        bind_dn: &str,
        entry: &EntryRef,
        attr: &str,
        access: i32,
    ) -> i32 {
        use crate::constants::LDAP_OPERATIONS_ERROR;
        use crate::dn::dn_is_root;
        use std::ffi::CString;

        let is_root = i32::from(dn_is_root(bind_dn));
        if self.set_requestor_isroot(is_root) != 0 {
            return LDAP_OPERATIONS_ERROR;
        }

        let target_sdn: crate::dn::SdnRef = entry.get_sdnref();

        // SAFETY: slapi_be_select takes a valid Slapi_DN* and returns the backend
        // responsible for that DN; never NULL (falls back to the default backend).
        let be = unsafe { crate::ffi::slapi_be_select(target_sdn.as_ptr()) };
        // SAFETY: `be` is a valid backend pointer returned by slapi_be_select.
        if unsafe { self.set_backend_raw(be) } != 0 {
            return LDAP_OPERATIONS_ERROR;
        }

        let Ok(attr_c) = CString::new(attr) else {
            return LDAP_OPERATIONS_ERROR;
        };

        // SAFETY: self.raw_pb and entry.as_ptr() are valid DS-managed pointers.
        // attr_c is a valid NUL-terminated C string for the duration of this call.
        // NULL is passed for the value (attribute-level ACI check, not value-level).
        unsafe {
            crate::ffi::slapi_access_allowed(
                self.raw_pb,
                entry.as_ptr(),
                attr_c.as_ptr(),
                std::ptr::null(),
                access,
            )
        }
    }

    /// Get the plugin identity (`SLAPI_PLUGIN_IDENTITY`, slot 232).
    ///
    /// Returns `NULL` when the slot is unset.  This is the case in `start` and
    /// `close` lifecycle pblocks — use `plugin_id()` (the macro-generated
    /// helper) for internal operations in those contexts.
    pub fn get_plugin_identity(&mut self) -> *const libc::c_void {
        self.get_value_ptr(PblockType::Identity)
            .unwrap_or(std::ptr::null())
    }

    /// Get the internal operation result code (`SLAPI_PLUGIN_OPRETURN`).
    ///
    /// Returns `-1` when the slot is unset.
    pub fn get_op_result(&mut self) -> i32 {
        self.get_value_i32(PblockType::OpResult).unwrap_or(-1)
    }

    /// Get `SLAPI_RESULT_CODE` (slot 881) — the LDAP result code of the completed operation.
    ///
    /// Available in post-op hooks (e.g. `post_bind`) to read the result that
    /// DS sent to the client.  Returns `0` (`LDAP_SUCCESS`) when the slot is
    /// unset.
    pub fn get_result_code(&mut self) -> i32 {
        self.get_value_i32(PblockType::ResultCode).unwrap_or(0)
    }

    /// Set `SLAPI_RESULT_CODE` (slot 881) — the LDAP result code to return to the client.
    ///
    /// Call this before returning a non-zero error from a pre-operation hook to
    /// communicate the exact LDAP error.  See also [`reject`], which combines
    /// `set_result_code`, `send_ldap_result`, and returning `Err` in one call.
    ///
    /// [`reject`]: PblockRef::reject
    pub fn set_result_code(&mut self, code: i32) -> i32 {
        unsafe {
            slapi_pblock_set(
                self.raw_pb,
                PblockType::ResultCode as i32,
                std::ptr::addr_of!(code).cast::<libc::c_void>(),
            )
        }
    }

    /// Return `true` if the operation is a replication operation.
    ///
    /// Reads `SLAPI_IS_REPLICATED_OPERATION`.  Replication operations are
    /// typically exempt from normal pre-op plugin processing.
    pub fn get_is_replicated_operation(&mut self) -> bool {
        let i = self
            .get_value_i32(PblockType::IsReplicationOperation)
            .unwrap_or(0);
        // Because rust returns the result of the last evaluation, we can
        // just return if not equal 0.
        i != 0
    }

    /// Get the Security Strength Factor of the connection (`SLAPI_OPERATION_SSF`, slot 750).
    ///
    /// Returns `0` when the slot is unset (plain-text connection).  A value
    /// greater than `1` indicates TLS or SASL encryption is in use.
    pub fn get_op_ssf(&mut self) -> i32 {
        self.get_value_i32(PblockType::OpSsf).unwrap_or(0)
    }

    /// Return `true` if this is an internal DS operation (not from a client).
    ///
    /// Internal operations are initiated by plugins (e.g. via
    /// [`Search`] or [`Modify`]) rather than LDAP clients.  They are often
    /// exempt from access-control checks.
    ///
    /// [`Search`]: crate::search::Search
    /// [`Modify`]: crate::modify::Modify
    #[must_use]
    pub fn is_internal_operation(&self) -> bool {
        unsafe { slapi_op_internal(self.raw_pb) != 0 }
    }

    /// Return the target DN of the current operation as a `String`.
    ///
    /// Convenience wrapper around [`get_target_sdn`].  Returns `None` when the
    /// target SDN slot is null.
    ///
    /// [`get_target_sdn`]: PblockRef::get_target_sdn
    pub fn get_target_dn_string(&mut self) -> Option<String> {
        self.get_target_sdn().map(|sdn| sdn.to_dn_string())
    }

    /// Send an LDAP result back to the client via `slapi_send_ldap_result`.
    ///
    /// `err` is the LDAP result code (0 = success).  `errtext` is an optional
    /// human-readable diagnostic message that DS includes in the result PDU.
    pub fn send_ldap_result(&mut self, err: i32, errtext: Option<&str>) {
        use std::ffi::CString;
        let c_text = errtext.and_then(|t| CString::new(t).ok());
        let text_ptr = c_text.as_ref().map_or(ptr::null(), |s| s.as_ptr());
        unsafe { slapi_send_ldap_result(self.raw_pb, err, ptr::null(), text_ptr, 0, ptr::null()) }
    }

    /// Set the target SDN for the current ADD operation (`SLAPI_TARGET_SDN`).
    ///
    /// Use this after changing an entry's RDN to keep the pblock consistent
    /// with the modified entry DN.
    pub fn set_target_sdn(&mut self, sdn: &crate::dn::SdnRef) -> i32 {
        unsafe { slapi_pblock_set(self.raw_pb, PblockType::TargetSdn as i32, sdn.as_ptr()) }
    }

    /// Reject the current operation with the given LDAP result code and message.
    ///
    /// Calls [`send_ldap_result`] and [`set_result_code`], then returns
    /// `Err(PluginError::GenericFailure)`.  Hook implementations can use this
    /// in a single expression:
    ///
    /// ```rust,ignore
    /// return pb.reject(49, "Invalid credentials");
    /// ```
    ///
    /// # Errors
    ///
    /// Always returns `Err(PluginError::GenericFailure)` — this is the intended
    /// usage: return the rejection error directly from a hook.
    ///
    /// [`send_ldap_result`]: PblockRef::send_ldap_result
    /// [`set_result_code`]: PblockRef::set_result_code
    pub fn reject(&mut self, code: i32, msg: &str) -> Result<(), PluginError> {
        self.send_ldap_result(code, Some(msg));
        self.set_result_code(code);
        Err(PluginError::GenericFailure)
    }

    /// Reject with `LDAP_UNWILLING_TO_PERFORM` (53).
    ///
    /// Shorthand for `pb.reject(53, msg)`.
    ///
    /// # Errors
    ///
    /// Always returns `Err(PluginError::GenericFailure)`.
    pub fn reject_unwilling(&mut self, msg: &str) -> Result<(), PluginError> {
        self.reject(53, msg)
    }

    /// Reject with `LDAP_CONSTRAINT_VIOLATION` (19).
    ///
    /// Shorthand for `pb.reject(19, msg)`.
    ///
    /// # Errors
    ///
    /// Always returns `Err(PluginError::GenericFailure)`.
    pub fn reject_constraint(&mut self, msg: &str) -> Result<(), PluginError> {
        self.reject(19, msg)
    }

    // ── BIND operation getters ─────────────────────────────────────────────

    /// Get the BIND authentication method (`SLAPI_BIND_METHOD`, slot 70).
    ///
    /// Returns `None` when the slot is unset.  For simple binds the value
    /// is `LDAP_AUTH_SIMPLE` (0x80); SASL binds carry different method codes.
    /// Available only in `PRE_BIND` hooks.
    pub fn get_bind_method(&mut self) -> Option<u32> {
        self.get_value_i32(PblockType::BindMethod)
            .ok()
            .map(|v| u32::try_from(v).unwrap_or(0))
    }

    /// Get the BIND credentials (`SLAPI_BIND_CREDENTIALS`, slot 71).
    ///
    /// Returns a [`BerValRef`] pointing into DS-managed memory for the
    /// duration of the BIND hook invocation.  The `bv_val` field contains the
    /// password bytes and `bv_len` is its length (0 for anonymous or missing).
    /// Available only in `PRE_BIND` hooks.
    ///
    /// [`BerValRef`]: crate::ber::BerValRef
    pub fn get_bind_credentials(&mut self) -> Option<crate::ber::BerValRef> {
        self.get_value_ptr(PblockType::BindCredentials)
            .ok()
            .filter(|p| !p.is_null())
            .map(crate::ber::BerValRef::new)
    }

    /// Get the raw request controls array (`SLAPI_REQCONTROLS`, slot 51).
    ///
    /// Returns a NULL-terminated `LDAPControl**` array owned by DS.  Pass the
    /// result to [`ffi::slapi_control_present`] to check for a specific OID.
    /// Returns `null` when no controls were sent.
    ///
    /// [`ffi::slapi_control_present`]: crate::ffi::slapi_control_present
    pub fn get_req_controls_raw(&mut self) -> *mut *mut libc::c_void {
        self.get_value_ptr(PblockType::ReqControls)
            .unwrap_or(ptr::null_mut())
            .cast::<*mut libc::c_void>()
            .cast_mut()
    }

    /// Shared implementation of `slapi_control_present` for the two public helpers below.
    ///
    /// Returns `(found, val_ptr)` where `found` is `true` when the control is present
    /// and `val_ptr` is the embedded `struct berval*` (may be null when the control
    /// carries no value).
    fn req_control_present_raw(&mut self, oid: &str) -> (bool, *mut libc::c_void) {
        let controls = self.get_req_controls_raw();
        if controls.is_null() {
            return (false, ptr::null_mut());
        }
        let Ok(oid_c) = std::ffi::CString::new(oid) else {
            return (false, ptr::null_mut());
        };
        let mut val_ptr: *mut libc::c_void = ptr::null_mut();
        // SAFETY: `controls` is a valid `LDAPControl**` from the pblock; `oid_c` is
        // NUL-terminated.  `slapi_control_present` stores the address of the embedded
        // `ldctl_value` berval inside `*val_ptr` — not a copy; valid until the pblock
        // is freed.  Passing NULL for `iscritical` is valid when not needed.
        let found = unsafe {
            crate::ffi::slapi_control_present(
                controls,
                oid_c.as_ptr().cast_mut(),
                &mut val_ptr,
                ptr::null_mut(),
            )
        };
        (found != 0, val_ptr)
    }

    /// Check whether an LDAP request control with the given OID is present.
    ///
    /// Returns `true` when the control is found in `SLAPI_REQCONTROLS`.
    pub fn has_req_control(&mut self, oid: &str) -> bool {
        self.req_control_present_raw(oid).0
    }

    /// Return the value bytes of an LDAP request control as an owned `Vec<u8>`.
    ///
    /// Returns `Some(bytes)` when the control is found and carries a non-empty value,
    /// or `None` when the control is absent or carries a zero-length value.
    pub fn get_req_control_value(&mut self, oid: &str) -> Option<Vec<u8>> {
        let (found, val_ptr) = self.req_control_present_raw(oid);
        if !found || val_ptr.is_null() {
            return None;
        }
        // SAFETY: `val_ptr` is a `struct berval*` embedded in the LDAPControl;
        // its lifetime is tied to the pblock which outlives this call.
        let bv = crate::ber::BerValRef::new(val_ptr.cast_const());
        let bytes = bv.as_bytes();
        if bytes.is_empty() {
            None
        } else {
            Some(bytes.to_vec())
        }
    }
}
