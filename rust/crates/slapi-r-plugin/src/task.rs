//! DS task subsystem types: [`TaskRef`] and [`Task`].
//!
//! DS tasks are long-running administrative operations (e.g. import, export,
//! reindex) submitted by adding an entry under `cn=tasks,cn=config`.
//!
//! Plugin task support is enabled by returning `Some("task-name")` from
//! [`SlapiPlugin3::has_task_handler`] and implementing
//! [`SlapiPlugin3::task_validate`] / [`SlapiPlugin3::task_handler`].
//!
//! The macro generates the required `extern "C"` trampoline and calls
//! [`task_register_handler_fn`] / [`task_unregister_handler_fn`] in
//! `_plugin_init` / `close`.
//!
//! [`SlapiPlugin3::has_task_handler`]: crate::plugin::SlapiPlugin3::has_task_handler
//! [`SlapiPlugin3::task_validate`]: crate::plugin::SlapiPlugin3::task_validate
//! [`SlapiPlugin3::task_handler`]: crate::plugin::SlapiPlugin3::task_handler

use crate::constants::LDAP_SUCCESS;
use crate::entry::EntryRef;
use crate::pblock::PblockRef;
use std::ffi::CString;
use std::os::raw::c_char;
use std::thread;
use std::time::Duration;

extern "C" {
    /// Allocate a new DS task object for the given entry NDN.
    ///
    /// `arg` is an opaque plugin-data pointer stored by DS and passed back to
    /// the task handler callback.  Returns a `*const Slapi_Task`.
    fn slapi_plugin_new_task(ndn: *const c_char, arg: *const libc::c_void) -> *const libc::c_void;

    /// Decrement the task reference count.
    ///
    /// When the count reaches zero DS frees the task object.
    fn slapi_task_dec_refcount(task: *const libc::c_void);

    /// Increment the task reference count.
    ///
    /// Prevents DS from freeing the task object while the plugin still holds a
    /// reference.
    fn slapi_task_inc_refcount(task: *const libc::c_void);

    /// Return the current task reference count.
    fn slapi_task_get_refcount(task: *const libc::c_void) -> i32;

    /// Signal that the task has started.
    ///
    /// `rc` is the initial result code (typically 1 to indicate in-progress).
    fn slapi_task_begin(task: *const libc::c_void, rc: i32);

    /// Signal that the task has finished.
    ///
    /// `rc` is the final LDAP result code (`LDAP_SUCCESS` = 0 on success).
    fn slapi_task_finish(task: *const libc::c_void, rc: i32);

    /// Register a task handler callback under the given `ident` name.
    ///
    /// DS calls `cb` when an entry is added under the plugin's task subtree.
    /// Returns 0 on success.
    fn slapi_plugin_task_register_handler(
        ident: *const c_char,
        cb: extern "C" fn(
            *const libc::c_void,
            *const libc::c_void,
            *const libc::c_void,
            *mut i32,
            *mut c_char,
            *const libc::c_void,
        ) -> i32,
        pb: *const libc::c_void,
    ) -> i32;

    /// Unregister a previously registered task handler callback.
    ///
    /// Returns 0 on success.
    fn slapi_plugin_task_unregister_handler(
        ident: *const c_char,
        cb: extern "C" fn(
            *const libc::c_void,
            *const libc::c_void,
            *const libc::c_void,
            *mut i32,
            *mut c_char,
            *const libc::c_void,
        ) -> i32,
    ) -> i32;

    /// Register a destructor callback that DS calls when the task is freed.
    fn slapi_task_set_destructor_fn(
        task: *const libc::c_void,
        cb: extern "C" fn(*const libc::c_void),
    );
}

/// A borrowed reference to a SLAPI task object.
///
/// Used to poll a task's state from outside the task thread (e.g. in the
/// handler that spawned it).  The underlying `Slapi_Task *` is managed by DS.
pub struct TaskRef {
    /// Raw `*const Slapi_Task` managed by DS.
    raw_task: *const libc::c_void,
}

/// An owned handle to a SLAPI task, running on a plugin thread.
///
/// Created by [`Task::new`].  The task reference count is incremented on
/// construction and decremented (via `slapi_task_dec_refcount`) on drop.
/// Call [`Task::success`] or [`Task::error`] to signal completion — both
/// consume `self` and call `slapi_task_finish`.
///
/// `Task` is `Send` so it can be moved into the worker thread that executes
/// the task.
pub struct Task {
    /// Inner borrowed reference sharing all task methods.
    value: TaskRef,
}

// Because raw pointers are not send, but we need to send the task to a thread
// as part of the task thread spawn, we need to convince the compiler this
// action is okay. It's probably not because C is terrible, BUT provided the
// server and framework only touch the ref count, we are okay.
unsafe impl Send for Task {}

/// Register a task handler callback with DS.
///
/// Calls `slapi_plugin_task_register_handler` with the given `ident` name and
/// `cb` function pointer using the supplied init pblock.
///
/// Called by the macro-generated init code when
/// [`SlapiPlugin3::has_task_handler`] returns `Some`.
///
/// # Panics
///
/// Panics if `ident` contains an interior NUL byte.
///
/// [`SlapiPlugin3::has_task_handler`]: crate::plugin::SlapiPlugin3::has_task_handler
pub fn task_register_handler_fn(
    ident: &'static str,
    cb: extern "C" fn(
        *const libc::c_void,
        *const libc::c_void,
        *const libc::c_void,
        *mut i32,
        *mut c_char,
        *const libc::c_void,
    ) -> i32,
    pb: &mut PblockRef,
) -> i32 {
    let cstr = CString::new(ident).expect("Invalid ident provided");
    unsafe { slapi_plugin_task_register_handler(cstr.as_ptr(), cb, pb.as_ptr()) }
}

/// Unregister a task handler callback from DS.
///
/// Calls `slapi_plugin_task_unregister_handler`.  Called by the
/// macro-generated `close` trampoline.
///
/// # Panics
///
/// Panics if `ident` contains an interior NUL byte.
pub fn task_unregister_handler_fn(
    ident: &'static str,
    cb: extern "C" fn(
        *const libc::c_void,
        *const libc::c_void,
        *const libc::c_void,
        *mut i32,
        *mut c_char,
        *const libc::c_void,
    ) -> i32,
) -> i32 {
    let cstr = CString::new(ident).expect("Invalid ident provided");
    unsafe { slapi_plugin_task_unregister_handler(cstr.as_ptr(), cb) }
}

impl Task {
    /// Create a new task object for the given entry, incrementing the ref count.
    ///
    /// `e` is the task entry that triggered the handler.  `arg` is an opaque
    /// pointer DS will pass back to the destructor callback.
    ///
    /// Calls `slapi_plugin_new_task` followed by `slapi_task_inc_refcount`.
    ///
    /// `arg` is an opaque task-data pointer managed by SLAPI — Rust never
    /// dereferences it, so the function is safe despite taking a raw pointer.
    // `arg` is an opaque task-data pointer managed by SLAPI — Rust never
    // dereferences it, so the function is safe despite taking a raw pointer.
    #[allow(clippy::not_unsafe_ptr_arg_deref)]
    #[must_use]
    pub fn new(e: &EntryRef, arg: *const libc::c_void) -> Self {
        let sdn = e.get_sdnref();
        let ndn = unsafe { sdn.as_ndnref() };
        let raw_task = unsafe { slapi_plugin_new_task(ndn.as_ptr(), arg) };
        unsafe { slapi_task_inc_refcount(raw_task) };
        Task {
            value: TaskRef { raw_task },
        }
    }

    /// Signal to DS that the task has begun processing.
    ///
    /// Calls `slapi_task_begin(task, 1)`.
    pub fn begin(&self) {
        // Indicate we begin
        unsafe { slapi_task_begin(self.value.raw_task, 1) }
    }

    /// Register a destructor function that DS will call when the task is freed.
    pub fn register_destructor_fn(&mut self, cb: extern "C" fn(*const libc::c_void)) {
        unsafe {
            slapi_task_set_destructor_fn(self.value.raw_task, cb);
        }
    }

    /// Signal successful completion and consume the task.
    ///
    /// Calls `slapi_task_finish(task, LDAP_SUCCESS)`.
    pub fn success(self) {
        unsafe {
            slapi_task_finish(self.value.raw_task, LDAP_SUCCESS);
        }
    }

    /// Signal failure with the given LDAP result code and consume the task.
    ///
    /// Calls `slapi_task_finish(task, rc)`.
    pub fn error(self, rc: i32) {
        unsafe { slapi_task_finish(self.value.raw_task, rc) };
    }
}

impl Drop for Task {
    /// Decrement the task reference count, allowing DS to free it eventually.
    fn drop(&mut self) {
        unsafe {
            slapi_task_dec_refcount(self.value.raw_task);
        }
    }
}

impl TaskRef {
    /// Wrap a raw DS task pointer in a `TaskRef`.
    #[must_use]
    pub fn new(raw_task: *const libc::c_void) -> Self {
        TaskRef { raw_task }
    }

    /// Block the calling thread until the task's reference count drops to zero.
    ///
    /// Polls `slapi_task_get_refcount` every 250 ms.  Intended for use in the
    /// handler thread that spawned the worker, not in the worker itself.
    pub fn block(&self) {
        // wait for the refcount to go to 0.
        let d = Duration::from_millis(250);
        loop {
            if unsafe { slapi_task_get_refcount(self.raw_task) } > 0 {
                thread::sleep(d);
            } else {
                return;
            }
        }
    }
}
