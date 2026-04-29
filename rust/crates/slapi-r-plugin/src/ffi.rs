// SPDX-License-Identifier: GPL-3.0-or-later
//
// Raw FFI declarations for the 389-ds SLAPI plugin API.
//
// All symbols are resolved at dlopen time from slapd (or a test shim).
// Plugin crates must NOT define their own extern "C" blocks for slapi_*
// functions — import from here instead.

#![allow(dead_code)]

use libc::{c_char, c_longlong, c_ulong, c_void, size_t};

extern "C" {
    // ── String / memory allocation ────────────────────────────────────────

    pub fn slapi_ch_malloc(size: size_t) -> *mut c_void;
    pub fn slapi_ch_calloc(n: size_t, size: size_t) -> *mut c_void;
    pub fn slapi_ch_free(ptr: *mut *mut c_void);
    pub fn slapi_ch_free_string(ptr: *mut *mut c_char);
    pub fn slapi_ch_strdup(src: *const c_char) -> *mut c_char;
    /// Allocate a formatted string.  Only the fmt argument is typed; pass
    /// any additional C-ABI arguments after it in an `unsafe` block.
    pub fn slapi_ch_smprintf(fmt: *const c_char, ...) -> *mut c_char;
    pub fn slapi_ch_array_free(array: *mut *mut c_char);

    // ── Entry attribute getters ────────────────────────────────────────────

    pub fn slapi_entry_get_sdn(entry: *const c_void) -> *const c_void;
    pub fn slapi_entry_get_sdn_const(entry: *const c_void) -> *const c_void;
    pub fn slapi_entry_get_dn_const(entry: *const c_void) -> *const c_char;

    pub fn slapi_entry_attr_get_charptr(
        entry: *const c_void,
        attrname: *const c_char,
    ) -> *mut c_char;
    pub fn slapi_entry_attr_get_int(entry: *const c_void, attrname: *const c_char) -> i32;
    pub fn slapi_entry_attr_get_ulong(entry: *const c_void, attrname: *const c_char) -> c_ulong;
    pub fn slapi_entry_attr_get_longlong(
        entry: *const c_void,
        attrname: *const c_char,
    ) -> c_longlong;
    pub fn slapi_entry_attr_get_bool(entry: *const c_void, attrname: *const c_char) -> i32;
    pub fn slapi_entry_attr_get_charray(
        entry: *const c_void,
        attrname: *const c_char,
    ) -> *mut *mut c_char;

    // ── Entry attribute setters / mutators ────────────────────────────────

    pub fn slapi_entry_attr_set_charptr(
        entry: *mut c_void,
        attrname: *const c_char,
        val: *const c_char,
    );
    pub fn slapi_entry_attr_set_ulong(entry: *mut c_void, attrname: *const c_char, val: c_ulong);
    /// Replace all values of an attribute in an entry with the provided
    /// `Slapi_Value**` array.
    ///
    /// DS takes ownership of the values in `vals`; the caller must not free them.
    /// Returns 0 on success, non-zero on error.
    pub fn slapi_entry_attr_replace_sv(
        entry: *mut c_void,
        attrtype: *const c_char,
        vals: *mut *mut c_void,
    ) -> i32;
    /// Set a long-integer attribute value on an entry, replacing any existing values.
    ///
    /// Stores the decimal string representation of `val`.
    /// Used e.g. to set `sambaPwdLastset`.
    pub fn slapi_entry_attr_set_long(
        entry: *mut c_void,
        attrtype: *const c_char,
        val: libc::c_long,
    );
    pub fn slapi_entry_attr_find(
        entry: *const c_void,
        attrname: *const c_char,
        attr: *mut *mut c_void,
    ) -> i32;
    pub fn slapi_entry_attr_hasvalue(
        entry: *const c_void,
        attrname: *const c_char,
        val: *const c_char,
    ) -> i32;
    pub fn slapi_entry_attr_has_syntax_value(
        entry: *const c_void,
        attrname: *const c_char,
        val: *const c_void,
    ) -> i32;
    pub fn slapi_entry_add_string(
        entry: *mut c_void,
        attrname: *const c_char,
        val: *const c_char,
    ) -> i32;
    pub fn slapi_entry_delete_string(
        entry: *mut c_void,
        attrname: *const c_char,
        val: *const c_char,
    ) -> i32;
    pub fn slapi_entry_dup(entry: *const c_void) -> *mut c_void;
    pub fn slapi_entry_free(entry: *mut c_void);

    // ── Entry lifecycle ───────────────────────────────────────────────────

    /// Allocate a new, empty `Slapi_Entry`.
    ///
    /// The caller is responsible for freeing the returned entry with
    /// `slapi_entry_free`.  Use `slapi_entry_set_sdn` to assign a DN before
    /// populating the entry.
    pub fn slapi_entry_alloc() -> *mut c_void;

    /// Set (or replace) the DN of `entry` to the `Slapi_DN` pointed to by `sdn`.
    ///
    /// DS copies `sdn`; the caller may free or reuse it after this call.
    pub fn slapi_entry_set_sdn(entry: *mut c_void, sdn: *const c_void);

    /// Return `1` when the entry already contains values for the attribute(s)
    /// named in its RDN, `0` otherwise.
    pub fn slapi_entry_rdn_values_present(e: *const c_void) -> i32;

    /// Ensure that the entry contains an attribute value for each component of
    /// its RDN.
    ///
    /// Returns 0 on success, non-zero on error.
    pub fn slapi_entry_add_rdn_values(e: *mut c_void) -> i32;

    /// Validate `e` against the directory schema.
    ///
    /// Returns 0 when the entry is schema-compliant, non-zero otherwise.
    /// Pass `NULL` for `pb` to skip access-control checks.
    pub fn slapi_entry_schema_check(pb: *mut c_void, e: *mut c_void) -> i32;

    /// Serialise `entry` as an LDIF string.
    ///
    /// Writes the string length (excluding the NUL terminator) into `*len`.
    /// The returned pointer is heap-allocated and must be freed with
    /// `slapi_ch_free` (i.e. cast to `*mut *mut c_void` and call
    /// `slapi_ch_free`).
    ///
    /// Used for the LDIF round-trip that de-duplicates values and expands
    /// object-class inheritance after entry synthesis.
    pub fn slapi_entry2str(entry: *const c_void, len: *mut i32) -> *mut c_char;

    /// Parse an LDIF string back into a `Slapi_Entry`.
    ///
    /// `flags` is a bitmask of `SLAPI_STR2ENTRY_*` constants:
    /// - `0x01` `REMOVEDUPVALS` — remove duplicate attribute values
    /// - `0x02` `ADDRDNVALS`   — add RDN attribute values
    /// - `0x04` `EXPAND_OBJECTCLASSES` — fill in inherited object classes
    /// - `0x400` `NOT_WELL_FORMED_LDIF` — tolerate imperfect LDIF
    ///
    /// The returned entry is heap-allocated and must be freed with
    /// `slapi_entry_free`.  Returns `NULL` on parse error.
    pub fn slapi_str2entry(s: *const c_char, flags: i32) -> *mut c_void;

    /// Merge an array of `Slapi_Value*` into the named attribute of `entry`.
    ///
    /// `vals` must be a `NULL`-terminated `Slapi_Value**` array.  DS takes
    /// ownership of the values; the caller must not free them.
    ///
    /// Returns 0 on success, non-zero on error.
    pub fn slapi_entry_merge_values_sv(
        entry: *mut c_void,
        attrtype: *const c_char,
        vals: *mut *mut c_void,
    ) -> i32;

    // ── SDN (Slapi_DN) functions ───────────────────────────────────────────

    pub fn slapi_sdn_get_dn(sdn: *const c_void) -> *const c_char;
    pub fn slapi_sdn_get_ndn(sdn: *const c_void) -> *const c_char;
    pub fn slapi_sdn_new() -> *mut c_void;
    pub fn slapi_sdn_new_dn_byval(dn: *const c_char) -> *mut c_void;
    pub fn slapi_sdn_new_dn_byref(dn: *const c_char) -> *mut c_void;
    pub fn slapi_sdn_free(sdn: *mut *mut c_void);
    pub fn slapi_sdn_dup(sdn: *const c_void) -> *mut c_void;
    pub fn slapi_sdn_compare(sdn1: *const c_void, sdn2: *const c_void) -> i32;
    pub fn slapi_sdn_get_parent(sdn: *const c_void, parent: *mut c_void);
    pub fn slapi_sdn_isempty(sdn: *const c_void) -> i32;
    pub fn slapi_sdn_issuffix(sdn: *const c_void, suffix: *const c_void) -> i32;
    /// Test whether `dn` is within `scope` of `base`.
    ///
    /// `scope` is one of `LDAP_SCOPE_BASE` (0), `LDAP_SCOPE_ONELEVEL` (1), or
    /// `LDAP_SCOPE_SUBTREE` (2).  Returns non-zero when the test passes.
    pub fn slapi_sdn_scope_test(dn: *const c_void, base: *const c_void, scope: i32) -> i32;
    pub fn slapi_sdn_set_rdn(sdn: *mut c_void, rdn: *const c_void);
    pub fn slapi_dn_isroot(dn: *const c_char) -> i32;

    /// Append the `Slapi_RDN` `rdn` to `sdn` and return `sdn`.
    ///
    /// `sdn` is mutated in place and also returned for convenience.  `rdn` is
    /// consumed by this call (do not free it separately).
    pub fn slapi_sdn_add_rdn(sdn: *mut c_void, rdn: *mut c_void) -> *mut c_void;

    // ── RDN (Slapi_RDN) functions ──────────────────────────────────────────

    pub fn slapi_rdn_new() -> *mut c_void;
    pub fn slapi_rdn_add(
        rdn: *mut c_void,
        type_: *const c_char,
        val: *const c_char,
    ) -> i32;
    pub fn slapi_rdn_free(rdn: *mut *mut c_void);
    pub fn slapi_rdn_set_dn(rdn: *mut c_void, dn: *const c_char);
    pub fn slapi_rdn_set_sdn(rdn: *mut c_void, sdn: *const c_void);
    pub fn slapi_rdn_done(rdn: *mut c_void);
    pub fn slapi_rdn_contains_attr(
        rdn: *mut c_void,
        attr: *const c_char,
        value: *mut *const c_char,
    ) -> i32;

    /// Allocate a `Slapi_RDN` and initialise it from the DN string `dn`.
    pub fn slapi_rdn_new_dn(dn: *const c_char) -> *mut c_void;

    /// Allocate a `Slapi_RDN` and initialise it from the `Slapi_DN` `sdn`.
    pub fn slapi_rdn_new_sdn(sdn: *const c_void) -> *mut c_void;

    /// Return the normalised RDN string for `rdn`.
    ///
    /// The returned pointer is owned by `rdn` and is valid until `rdn` is
    /// freed or mutated.  Returns `NULL` on error.
    pub fn slapi_rdn_get_nrdn(rdn: *const c_void) -> *const c_char;

    // ── Backend functions ──────────────────────────────────────────────────

    pub fn slapi_be_select(sdn: *const c_void) -> *const c_void;
    pub fn slapi_be_getsuffix(be: *const c_void, idx: i32) -> *const c_void;

    /// Return non-zero when a backend exists that could serve the DN `sdn`.
    ///
    /// Used by the search hook to decide whether to engage (skip searches
    /// for DNs that no backend handles).
    pub fn slapi_be_exist(sdn: *const c_void) -> i32;
    /// Returns the suffix `Slapi_DN*` for the backend that serves `dn` (not owned).
    pub fn slapi_get_suffix_by_dn(dn: *const c_void) -> *const c_void;

    // ── Backend transactions ───────────────────────────────────────────────

    pub fn slapi_back_transaction_begin(pb: *const c_void) -> i32;
    pub fn slapi_back_transaction_commit(pb: *const c_void) -> i32;
    pub fn slapi_back_transaction_abort(pb: *const c_void) -> i32;

    // ── Pblock functions ───────────────────────────────────────────────────

    pub fn slapi_pblock_new() -> *mut c_void;
    pub fn slapi_pblock_destroy(pb: *mut c_void);
    pub fn slapi_pblock_set(pb: *const c_void, arg: i32, value: *const c_void) -> i32;
    pub fn slapi_pblock_get(pb: *const c_void, arg: i32, value: *const c_void) -> i32;
    pub fn slapi_pblock_get_ssf(pb: *const c_void, ssf: *mut i32) -> i32;
    pub fn slapi_send_ldap_result(
        pb: *const c_void,
        err: i32,
        matched: *const c_char,
        text: *const c_char,
        nentries: i32,
        urls: *const *const c_void,
    );

    /// Internal 389-ds function that immediately sends the LDAP result PDU to
    /// the client on the wire.
    ///
    /// Unlike the public `slapi_send_ldap_result()` (which stores the result
    /// in the pblock and relies on the backend to flush it), this function
    /// sends directly.  Pre-search plugins that return −1 (suppressing the
    /// backend) **must** use this function so the client receives a response.
    /// This matches the approach in `back-sch.c` lines 1907-1919.
    ///
    /// # Safety
    ///
    /// The function is not part of the SLAPI public API but is exported from
    /// `libslapd.so` and used by the C schema-compat plugin.
    pub fn send_ldap_result(
        pb: *mut c_void,
        err: i32,
        matched: *const c_char,
        text: *const c_char,
        nentries: i32,
        urls: *const *const c_void,
    );

    /// Send one entry to the LDAP client during a pre-search hook.
    ///
    /// Used by virtual-entry plugins to inject synthesized entries into the
    /// search result stream.  `attrs` is a NULL-terminated list of attribute
    /// names to return (pass NULL for all), and `attrsonly` is 1 to return
    /// only attribute types without values.
    ///
    /// Returns 0 on success, −1 on error (client disconnected, etc.).
    pub fn slapi_send_ldap_search_entry(
        pb: *mut c_void,
        e: *mut c_void,
        controls: *const *mut c_void,
        attrs: *const *const c_char,
        attrsonly: i32,
    ) -> i32;

    /// Test whether `entry` matches the LDAP filter `f`.
    ///
    /// Returns 0 (`LDAP_SUCCESS`) if the entry matches, non-zero otherwise.
    /// When `verify_access` is non-zero, DS also checks whether the bound DN
    /// has read access to the entry and each matching attribute.
    pub fn slapi_filter_test(
        pb: *mut c_void,
        entry: *mut c_void,
        f: *mut c_void,
        verify_access: i32,
    ) -> i32;

    /// Return the filter choice tag (LDAP_FILTER_AND, LDAP_FILTER_EQUALITY, etc.)
    /// for the given filter node.  Returns -1 on error.
    pub fn slapi_filter_get_choice(f: *const c_void) -> i32;

    /// For an equality filter (LDAP_FILTER_EQUALITY), extract the attribute
    /// type string and the assertion berval.  `type_` and `bval` are set to
    /// point into DS-managed memory; the caller must not free them.
    /// Returns 0 on success, non-zero on error.
    pub fn slapi_filter_get_ava(
        f: *mut c_void,
        type_: *mut *mut c_char,
        bval: *mut *mut c_void,
    ) -> i32;

    /// Return the first sub-filter of an AND/OR compound filter.
    /// Returns NULL if `f` is not a compound filter or has no children.
    pub fn slapi_filter_list_first(f: *mut c_void) -> *mut c_void;

    /// Return the sub-filter following `fprev` within the same AND/OR compound
    /// filter.  Returns NULL when there are no more children.
    pub fn slapi_filter_list_next(f: *mut c_void, fprev: *mut c_void) -> *mut c_void;

    /// Attach a response control to the current LDAP operation result.
    ///
    /// DS includes all controls added via this function in the LDAP response
    /// sent to the client (alongside any `ExtendedResponse` value set via
    /// `SLAPI_EXT_OP_RET_VALUE`).  Use this to return keytab data as a
    /// server control, which is how the IPA keytab extended operations
    /// communicate their response to the client.
    ///
    /// # Arguments
    /// - `pb` — the operation pblock
    /// - `oid` — NUL-terminated control OID string
    /// - `val` — control value as a `struct berval *` (may be NULL for no value)
    /// - `iscritical` — 1 if the control is critical, 0 otherwise
    pub fn slapi_add_rescontrol(
        pb: *const c_void,
        oid: *const c_char,
        val: *mut c_void,
        iscritical: i32,
    ) -> i32;

    // ── Internal search ────────────────────────────────────────────────────

    pub fn slapi_search_internal_get_entry(
        sdn: *const c_void,
        attrs: *const *const c_char,
        entry: *mut *mut c_void,
        plugin_id: *const c_void,
    ) -> i32;
    pub fn slapi_search_internal_set_pb(
        pb: *mut c_void,
        base: *const c_char,
        scope: i32,
        filter: *const c_char,
        attrs: *const *const c_char,
        attrsonly: i32,
        controls: *const c_void,
        uniqueid: *const c_char,
        plugin_id: *const c_void,
        opflags: i32,
    );
    pub fn slapi_search_internal_pb(pb: *mut c_void) -> i32;
    pub fn slapi_free_search_results_internal(pb: *mut c_void);

    // ── Internal modify ────────────────────────────────────────────────────

    pub fn slapi_modify_internal_set_pb(
        pb: *const c_void,
        dn: *const c_char,
        mods: *const *const c_void,
        controls: *const c_void,
        unique_id: *const c_char,
        plugin_id: *const c_void,
        flags: i32,
    );
    pub fn slapi_modify_internal_pb(pb: *const c_void) -> i32;

    // ── Virtual attribute API ──────────────────────────────────────────────

    pub fn slapi_vattr_values_get(
        entry: *const c_void,
        attrname: *const c_char,
        results: *mut *mut c_void,
        type_name_disposition: *mut i32,
        actual_type_name: *mut *mut c_char,
        flags: i32,
        buffer_flags: *mut i32,
    ) -> i32;
    pub fn slapi_vattr_values_free(
        results: *mut *mut c_void,
        actual_type_name: *mut *mut c_char,
        buffer_flags: i32,
    );

    // ── Entry attribute iteration ──────────────────────────────────────────

    /// Iterate to the first attribute on an entry.
    ///
    /// Writes the attribute pointer into `*attr` and returns 0 on success,
    /// -1 when the entry has no attributes.
    pub fn slapi_entry_first_attr(entry: *const c_void, attr: *mut *mut c_void) -> i32;

    /// Advance to the next attribute.
    ///
    /// Writes the next attribute pointer into `*attr` and returns 0 on success,
    /// -1 when there are no more attributes.
    pub fn slapi_entry_next_attr(
        entry: *const c_void,
        attr: *const c_void,
        next_attr: *mut *mut c_void,
    ) -> i32;

    /// Return the type (attribute name) of `attr` as a borrowed C string.
    ///
    /// The string is owned by `attr`; do not free.
    pub fn slapi_attr_get_type(attr: *const c_void, type_: *mut *mut c_char) -> i32;

    /// Return a copy of all values in `attr` as a `Slapi_ValueSet *`.
    ///
    /// Caller must free the returned `Slapi_ValueSet *` with
    /// `slapi_valueset_free`.
    pub fn slapi_attr_get_valueset(attr: *const c_void, vs: *mut *mut c_void) -> i32;

    /// Delete attribute `type_` from `entry`.
    ///
    /// Returns 0 on success.
    pub fn slapi_entry_attr_delete(entry: *mut c_void, type_: *const c_char) -> i32;

    /// Add all values in `valueset` as values for attribute `type_` in `entry`.
    ///
    /// The `valueset` is consumed (freed) by this call.
    pub fn slapi_entry_add_valueset(
        entry: *mut c_void,
        type_: *const c_char,
        valueset: *mut c_void,
    ) -> i32;

    // ── Value / valueset functions ─────────────────────────────────────────

    pub fn slapi_valueset_new() -> *mut c_void;
    pub fn slapi_valueset_free(vs: *mut *mut c_void);
    pub fn slapi_valueset_add_value(vs: *mut c_void, val: *const c_void);
    pub fn slapi_valueset_first_value(vs: *const c_void, v: *mut *mut c_void) -> i32;
    pub fn slapi_value_get_string(v: *const c_void) -> *const c_char;
    /// Returns a `*const struct berval`; use `BerValRef::new()` to wrap.
    pub fn slapi_value_get_berval(v: *const c_void) -> *const c_void;
    pub fn slapi_value_new_string(str: *const c_char) -> *mut c_void;
    pub fn slapi_value_new_berval(bv: *const c_void) -> *mut c_void;
    pub fn slapi_value_free(val: *mut *mut c_void);
    pub fn slapi_attr_first_value(attr: *const c_void, val: *mut *const c_void) -> i32;
    /// Advance to the next value; returns -1 when exhausted.
    pub fn slapi_attr_next_value(
        attr: *const c_void,
        hint: i32,
        val: *mut *const c_void,
    ) -> i32;
    /// Compare two `Slapi_Value *` objects.
    ///
    /// Returns 0 if equal (per the attribute's matching rule), non-zero otherwise.
    pub fn slapi_value_compare(
        attr: *const c_void,
        v1: *const c_void,
        v2: *const c_void,
    ) -> i32;

    // ── Slapi_Mods API ─────────────────────────────────────────────────────

    pub fn slapi_mods_new() -> *mut c_void;
    pub fn slapi_mods_free(smods: *mut *mut c_void);
    pub fn slapi_mods_init_passin(smods: *mut c_void, mods: *mut *mut c_void);
    pub fn slapi_mods_get_first_smod(smods: *mut c_void, smod: *mut c_void) -> *mut c_void;
    pub fn slapi_mods_get_next_smod(smods: *mut c_void, smod: *mut c_void) -> *mut c_void;
    /// Iterate over mods as raw `LDAPMod*` pointers.  Returns the first mod or
    /// NULL when the list is empty.  Dereference through the local `LdapMod`
    /// repr(C) struct to read fields.
    pub fn slapi_mods_get_first_mod(smods: *mut c_void) -> *mut c_void;
    /// Returns the next mod after `slapi_mods_get_first_mod` / a previous call
    /// to this function, or NULL when the iteration is exhausted.
    pub fn slapi_mods_get_next_mod(smods: *mut c_void) -> *mut c_void;
    pub fn slapi_mods_get_ldapmods_passout(smods: *mut c_void) -> *mut *mut c_void;
    pub fn slapi_mods_get_ldapmods_byref(smods: *mut c_void) -> *const *const c_void;
    pub fn slapi_mods_add_string(
        smods: *mut c_void,
        modtype: i32,
        attrtype: *const c_char,
        value: *const c_char,
    );
    pub fn slapi_mods_add_ldapmod(smods: *mut c_void, mod_: *mut c_void);

    // ── Slapi_Mod (individual mod) API ─────────────────────────────────────

    pub fn slapi_mod_new() -> *mut c_void;
    pub fn slapi_mod_free(smod: *mut *mut c_void);
    pub fn slapi_mod_done(smod: *mut c_void);
    pub fn slapi_mod_init(smod: *mut c_void, num_values: i32);
    pub fn slapi_mod_get_type(smod: *const c_void) -> *const c_char;
    pub fn slapi_mod_get_operation(smod: *const c_void) -> i32;
    pub fn slapi_mod_get_num_values(smod: *const c_void) -> i32;
    /// Returns a `*const struct berval`; use `BerValRef::new()` to wrap.
    pub fn slapi_mod_get_first_value(smod: *mut c_void) -> *const c_void;
    pub fn slapi_mod_remove_value(smod: *mut c_void);
    pub fn slapi_mod_set_type(smod: *mut c_void, type_: *const c_char);
    pub fn slapi_mod_set_operation(smod: *mut c_void, op: i32);
    /// `bval` must point to a `struct berval`; use `OwnedBerVal::as_ptr()`.
    pub fn slapi_mod_add_value(smod: *mut c_void, bval: *const c_void);
    pub fn slapi_mod_get_ldapmod_passout(smod: *mut c_void) -> *mut c_void;

    // ── ACL ────────────────────────────────────────────────────────────────

    pub fn slapi_access_allowed(
        pb: *const c_void,
        entry: *const c_void,
        attr: *const c_char,
        val: *const c_void,
        access: i32,
    ) -> i32;

    // ── Password ───────────────────────────────────────────────────────────

    pub fn slapi_pw_find_sv(vals: *const *const c_void, pw: *const c_void) -> i32;
    /// Retrieve the clear-text password stashed in an entry extension by DS's
    /// internal password infrastructure (`slapi_pw_set_entry_ext`).
    ///
    /// On `LDAP_SUCCESS`, `*vals` is set to a null-terminated `Slapi_Value**`
    /// array whose first element holds the clear-text password.  The caller
    /// does **not** own these values and must not free them.
    pub fn slapi_pw_get_entry_ext(entry: *const c_void, vals: *mut *const *const c_void) -> i32;

    // ── Plugin / API broker registration ──────────────────────────────────

    pub fn slapi_apib_register(guid: *const c_char, api: *const *const c_void) -> i32;
    pub fn slapi_apib_unregister(guid: *const c_char) -> i32;
    pub fn slapi_register_plugin(
        plugintype: *const c_char,
        enabled: i32,
        initsymbol: *const c_char,
        initfunc: *const c_void,
        name: *const c_char,
        argv: *const *const c_char,
        group_identity: *const c_void,
    ) -> i32;
    pub fn slapi_register_supported_control(oid: *const c_char, ops: u32);
    pub fn slapi_register_object_extension(
        pluginname: *const c_char,
        objectname: *const c_char,
        constructor: extern "C" fn(*const c_void, *const c_void) -> *const c_void,
        destructor: extern "C" fn(*const c_void, *const c_void, *const c_void),
        object_type: *mut i32,
        handle: *mut i32,
    ) -> i32;
    pub fn slapi_get_object_extension(
        object_type: i32,
        object: *const c_void,
        handle: i32,
    ) -> *mut c_void;
    pub fn slapi_config_register_callback(
        operation: i32,
        level: i32,
        base: *const c_char,
        scope: i32,
        filter: *const c_char,
        fn_ptr: *const c_void,
        data: *const c_void,
    ) -> i32;
    pub fn slapi_config_remove_callback(
        operation: i32,
        level: i32,
        base: *const c_char,
        scope: i32,
        filter: *const c_char,
        fn_ptr: *const c_void,
    ) -> i32;

    // ── Misc ───────────────────────────────────────────────────────────────

    pub fn slapi_UTF8CASECMP(s1: *const c_char, s2: *const c_char) -> i32;
    pub fn slapi_new_uuid() -> *mut c_char;

    // ── Request-control helpers ────────────────────────────────────────────

    /// Check whether an LDAP control with the given OID is present in a
    /// `LDAPControl**` array obtained from `SLAPI_REQCONTROLS`.
    ///
    /// Returns non-zero when the control is found.  `val` and `iscritical` may
    /// both be `NULL` when only presence is needed.
    ///
    /// Signature from `<dirsrv/slapi-plugin.h>`:
    /// `int slapi_control_present(LDAPControl **controls, char *oid,
    ///                            struct berval **val, int *iscritical)`.
    pub fn slapi_control_present(
        controls: *mut *mut c_void,
        oid: *mut c_char,
        val: *mut *mut c_void,
        iscritical: *mut i32,
    ) -> i32;
}
