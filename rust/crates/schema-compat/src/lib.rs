// SPDX-License-Identifier: GPL-2.0-or-later
// 389-ds Schema Compatibility plugin
#![warn(clippy::pedantic)]
#![allow(clippy::not_unsafe_ptr_arg_deref)]

pub mod backend;
pub mod backend_shared;
pub mod format;
pub mod idview;
pub mod map;
pub mod nss;
pub mod pam;
pub mod sss_idmap;

use libc::{c_char, c_void};
use slapi_r_plugin::prelude::*;
use slapi_r_plugin::{log_error, log_error_ext, slapi_r_plugin_hooks};

struct SchemaCompatPlugin;

impl SlapiPlugin3 for SchemaCompatPlugin {
    type TaskData = ();

    fn start(_pb: &mut PblockRef) -> Result<(), PluginError> {
        Ok(())
    }

    fn close(_pb: &mut PblockRef) -> Result<(), PluginError> {
        Ok(())
    }

    fn has_pre_add() -> bool {
        false
    }
}

// Macro prefix "sch_compat" generates sch_compat_plugin_init.
// The #[no_mangle] wrapper below exposes the DS-facing symbol name
// "schema_compat_plugin_init" that matches the plugin config entry.
slapi_r_plugin_hooks!(sch_compat, SchemaCompatPlugin);

#[no_mangle]
pub extern "C" fn schema_compat_plugin_init(raw_pb: *const c_void) -> i32 {
    sch_compat_plugin_init(raw_pb)
}
