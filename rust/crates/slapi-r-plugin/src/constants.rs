//! SLAPI constants, pblock slot discriminants, and plugin type strings.
//!
//! This module is `pub(crate)` for [`PblockType`] (internal pblock slot IDs)
//! and `pub` for the types needed by plugin code: [`PluginFnType`],
//! [`PluginType`], [`PluginVersion`], [`FilterType`], and numeric constants
//! such as [`LDAP_SUCCESS`] and [`PLUGIN_DEFAULT_PRECEDENCE`].

use crate::error::RPluginError;
use std::convert::TryFrom;
use std::os::raw::c_char;

/// `LDAP_SUCCESS` — the LDAP result code indicating a successful operation.
pub const LDAP_SUCCESS: i32 = 0;

/// `LDAP_OPERATIONS_ERROR` — an internal or unexpected error occurred.
pub const LDAP_OPERATIONS_ERROR: i32 = 1;

/// `LDAP_PROTOCOL_ERROR` — the request does not follow the protocol.
pub const LDAP_PROTOCOL_ERROR: i32 = 2;

/// `LDAP_NO_SUCH_ATTRIBUTE` — the named attribute does not exist on the entry.
pub const LDAP_NO_SUCH_ATTRIBUTE: i32 = 16;

/// `LDAP_CONSTRAINT_VIOLATION` — the operation violates a constraint.
pub const LDAP_CONSTRAINT_VIOLATION: i32 = 19;

/// `LDAP_NO_SUCH_OBJECT` — the target entry does not exist.
pub const LDAP_NO_SUCH_OBJECT: i32 = 32;

/// `LDAP_INVALID_CREDENTIALS` — the supplied credentials are incorrect.
pub const LDAP_INVALID_CREDENTIALS: i32 = 49;

/// `LDAP_INSUFFICIENT_ACCESS` — the requestor lacks the required ACL access.
pub const LDAP_INSUFFICIENT_ACCESS: i32 = 50;

/// `LDAP_UNWILLING_TO_PERFORM` — the server is not willing to perform the operation.
pub const LDAP_UNWILLING_TO_PERFORM: i32 = 53;

/// `LDAP_CONFIDENTIALITY_REQUIRED` — the operation requires a secure (encrypted) connection.
pub const LDAP_CONFIDENTIALITY_REQUIRED: i32 = 13;

/// `SLAPI_ACL_READ` — read-access flag for `slapi_access_allowed`.
pub const SLAPI_ACL_READ: i32 = 0x04;

/// `SLAPI_ACL_WRITE` — write-access flag for `slapi_access_allowed`.
pub const SLAPI_ACL_WRITE: i32 = 0x08;

/// `SLAPI_ACL_ADD` — add-access flag for `slapi_access_allowed`.
pub const SLAPI_ACL_ADD: i32 = 0x02;

/// Default plugin precedence passed to `slapi_register_plugin_ext`.
///
/// Lower values are called earlier.  50 places a plugin in the middle of the
/// precedence range, matching the DS default for most plugin types.
pub const PLUGIN_DEFAULT_PRECEDENCE: i32 = 50;

/// `LDAP_SCOPE_BASE` — search the base entry only (no children).
pub const LDAP_SCOPE_BASE: i32 = 0;

/// `LDAP_SCOPE_SUBTREE` — search the base entry and all its descendants.
pub const LDAP_SCOPE_SUBTREE: i32 = 2;

// ── SLAPI operation type bits (passed to slapi_config_register_callback) ───

/// `SLAPI_OPERATION_BIND` — LDAP bind operation type bit; used when registering supported controls.
pub const SLAPI_OPERATION_BIND: u32 = 0x0000_0002;
/// `SLAPI_OPERATION_SEARCH` — LDAP search operation.
pub const SLAPI_OPERATION_SEARCH: i32 = 0x0000_0004;
/// `SLAPI_OPERATION_MODIFY` — LDAP modify operation.
pub const SLAPI_OPERATION_MODIFY: i32 = 0x0000_0008;
/// `SLAPI_OPERATION_DELETE` — LDAP delete operation.
pub const SLAPI_OPERATION_DELETE: i32 = 0x0000_0020;
/// `SLAPI_OPERATION_MODRDN` — LDAP `ModRDN` (rename) operation.
pub const SLAPI_OPERATION_MODRDN: i32 = 0x0000_0040;

// ── DSE callback level flags ─────────────────────────────────────────────────

/// `DSE_FLAG_PREOP` — callback fires before the DSE applies the change.
pub const DSE_FLAG_PREOP: i32 = 0x0001;
/// `DSE_FLAG_POSTOP` — callback fires after the DSE applies the change.
pub const DSE_FLAG_POSTOP: i32 = 0x0002;

/// `SLAPI_PLUGIN_EXTENDED_SENT_RESULT` — returned by extop handlers that have
/// already called `slapi_send_ldap_result` themselves.
pub const SLAPI_PLUGIN_EXTENDED_SENT_RESULT: i32 = -1;

/// `SLAPI_PLUGIN_EXTENDED_NOT_HANDLED` — returned by an extop handler when the
/// OID is not recognised; DS tries the next registered handler.
pub const SLAPI_PLUGIN_EXTENDED_NOT_HANDLED: i32 = -2;

/// Pblock slot discriminants for plugin function pointers.
///
/// Each variant maps to a `SLAPI_PLUGIN_*_FN` or `SLAPI_PLUGIN_EXT_OP_*`
/// constant from `slapi-plugin.h`.  Passed to `slapi_pblock_set` when
/// registering hook function pointers during plugin init.
///
/// The set of possible function handles we can register via the pblock. These
/// values correspond to slapi-plugin.h.
#[repr(i32)]
pub enum PluginFnType {
    /// `SLAPI_PLUGIN_DESTROY_FN`
    Destroy = 11,
    /// `SLAPI_PLUGIN_CLOSE_FN`
    Close = 210,
    /// `SLAPI_PLUGIN_START_FN`
    Start = 212,
    /// `SLAPI_PLUGIN_PRE_BIND_FN`
    PreBind = 401,
    /// `SLAPI_PLUGIN_PRE_UNBIND_FN`
    PreUnbind = 402,
    /// `SLAPI_PLUGIN_PRE_SEARCH_FN`
    PreSearch = 403,
    /// `SLAPI_PLUGIN_PRE_COMPARE_FN`
    PreCompare = 404,
    /// `SLAPI_PLUGIN_PRE_MODIFY_FN`
    PreModify = 405,
    /// `SLAPI_PLUGIN_PRE_MODRDN_FN`
    PreModRDN = 406,
    /// `SLAPI_PLUGIN_PRE_ADD_FN`
    PreAdd = 407,
    /// `SLAPI_PLUGIN_PRE_DELETE_FN`
    PreDelete = 408,
    /// `SLAPI_PLUGIN_PRE_ABANDON_FN`
    PreAbandon = 409,
    /// `SLAPI_PLUGIN_PRE_ENTRY_FN`
    PreEntry = 410,
    /// `SLAPI_PLUGIN_PRE_REFERRAL_FN`
    PreReferal = 411,
    /// `SLAPI_PLUGIN_PRE_RESULT_FN`
    PreResult = 412,
    /// `SLAPI_PLUGIN_PRE_EXTOP_FN`
    PreExtop = 413,
    /// `SLAPI_PLUGIN_INTERNAL_PRE_ADD_FN`
    InternalPreAdd = 420,
    /// `SLAPI_PLUGIN_INTERNAL_PRE_MODIFY_FN`
    InternalPreModify = 421,
    /// `SLAPI_PLUGIN_INTERNAL_PRE_MODRDN_FN`
    InternalPreModRDN = 422,
    /// `SLAPI_PLUGIN_INTERNAL_PRE_DELETE_FN`
    InternalPreDelete = 423,
    /// `SLAPI_PLUGIN_BE_PRE_ADD_FN` (bepreoperation)
    BePreAdd = 450,
    /// `SLAPI_PLUGIN_BE_PRE_MODIFY_FN` (bepreoperation)
    BePreModify = 451,
    /// `SLAPI_PLUGIN_BE_PRE_MODRDN_FN` (bepreoperation)
    BePreModRDN = 452,
    /// `SLAPI_PLUGIN_BE_PRE_DELETE_FN` (bepreoperation)
    BePreDelete = 453,
    /// `SLAPI_PLUGIN_BE_TXN_PRE_ADD_FN` (betxnpreoperation)
    BeTxnPreAdd = 460,
    /// `SLAPI_PLUGIN_BE_TXN_PRE_MODIFY_FN` (betxnpreoperation)
    BeTxnPreModify = 461,
    /// `SLAPI_PLUGIN_BE_TXN_PRE_MODRDN_FN`
    BeTxnPreModRDN = 462,
    /// `SLAPI_PLUGIN_BE_TXN_PRE_DELETE_FN`
    BeTxnPreDelete = 463,
    /// `SLAPI_PLUGIN_BE_TXN_PRE_DELETE_TOMBSTONE_FN`
    BeTxnPreDeleteTombstone = 464,
    /// `SLAPI_PLUGIN_POST_BIND_FN`
    PostBind = 501,
    /// `SLAPI_PLUGIN_POST_SEARCH_FN`
    PostSearch = 503,
    /// `SLAPI_PLUGIN_POST_MODIFY_FN`
    PostModify = 505,
    /// `SLAPI_PLUGIN_POST_MODRDN_FN`
    PostModRDN = 506,
    /// `SLAPI_PLUGIN_POST_ADD_FN`
    PostAdd = 507,
    /// `SLAPI_PLUGIN_POST_DELETE_FN`
    PostDelete = 508,
    /// `SLAPI_PLUGIN_INTERNAL_POST_ADD_FN`
    InternalPostAdd = 520,
    /// `SLAPI_PLUGIN_INTERNAL_POST_MODIFY_FN`
    InternalPostModify = 521,
    /// `SLAPI_PLUGIN_INTERNAL_POST_MODRDN_FN`
    InternalPostModRDN = 522,
    /// `SLAPI_PLUGIN_INTERNAL_POST_DELETE_FN`
    InternalPostDelete = 523,
    /// `SLAPI_PLUGIN_BE_POST_ADD_FN` (bepostoperation)
    BePostAdd = 550,
    /// `SLAPI_PLUGIN_BE_POST_MODIFY_FN` (bepostoperation)
    BePostModify = 551,
    /// `SLAPI_PLUGIN_BE_POST_MODRDN_FN` (bepostoperation)
    BePostModRDN = 552,
    /// `SLAPI_PLUGIN_BE_POST_DELETE_FN` (bepostoperation)
    BePostDelete = 553,
    /// `SLAPI_PLUGIN_BE_TXN_POST_ADD_FN` (betxnpostoperation)
    BeTxnPostAdd = 560,
    /// `SLAPI_PLUGIN_BE_TXN_POST_MODIFY_FN` (betxnpostoperation)
    BeTxnPostModify = 561,
    /// `SLAPI_PLUGIN_BE_TXN_POST_MODRDN_FN`
    BeTxnPostModRDN = 562,
    /// `SLAPI_PLUGIN_BE_TXN_POST_DELETE_FN`
    BeTxnPostDelete = 563,

    /// `SLAPI_PLUGIN_MR_FILTER_CREATE_FN`
    MRFilterCreate = 600,
    /// `SLAPI_PLUGIN_MR_INDEXER_CREATE_FN`
    MRIndexerCreate = 601,
    /// `SLAPI_PLUGIN_MR_FILTER_AVA`
    MRFilterAva = 618,
    /// `SLAPI_PLUGIN_MR_FILTER_SUB`
    MRFilterSub = 619,
    /// `SLAPI_PLUGIN_MR_VALUES2KEYS`
    MRValuesToKeys = 620,
    /// `SLAPI_PLUGIN_MR_ASSERTION2KEYS_AVA`
    MRAssertionToKeysAva = 621,
    /// `SLAPI_PLUGIN_MR_ASSERTION2KEYS_SUB`
    MRAssertionToKeysSub = 622,
    /// `SLAPI_PLUGIN_MR_COMPARE`
    MRCompare = 625,
    /// `SLAPI_PLUGIN_MR_NORMALIZE`
    MRNormalize = 626,

    /// `SLAPI_PLUGIN_SYNTAX_FILTER_AVA`
    SyntaxFilterAva = 700,
    /// `SLAPI_PLUGIN_SYNTAX_FILTER_SUB`
    SyntaxFilterSub = 701,
    /// `SLAPI_PLUGIN_SYNTAX_VALUES2KEYS`
    SyntaxValuesToKeys = 702,
    /// `SLAPI_PLUGIN_SYNTAX_ASSERTION2KEYS_AVA`
    SyntaxAssertion2KeysAva = 703,
    /// `SLAPI_PLUGIN_SYNTAX_ASSERTION2KEYS_SUB`
    SyntaxAssertion2KeysSub = 704,
    /// `SLAPI_PLUGIN_SYNTAX_FLAGS`
    SyntaxFlags = 707,
    /// `SLAPI_PLUGIN_SYNTAX_COMPARE`
    SyntaxCompare = 708,
    /// `SLAPI_PLUGIN_SYNTAX_VALIDATE`
    SyntaxValidate = 710,
    /// `SLAPI_PLUGIN_SYNTAX_NORMALIZE`
    SyntaxNormalize = 711,

    /// `SLAPI_PLUGIN_EXT_OP_FN`
    ExtOpFn = 300,
    /// `SLAPI_PLUGIN_EXT_OP_OIDLIST`
    ExtOpOidList = 301,
    /// `SLAPI_PLUGIN_EXT_OP_NAMELIST`
    ExtOpNameList = 302,
    /// `SLAPI_PLUGIN_PWD_STORAGE_SCHEME_ENC_FN`
    PwdStorageEncrypt = 800,
    /// `SLAPI_PLUGIN_PWD_STORAGE_SCHEME_CMP_FN`
    PwdStorageCompare = 802,
}

/// NUL-terminated byte strings for `SLAPI_PLUGIN_VERSION_*`.
static SV01: [u8; 3] = [b'0', b'1', b'\0'];
static SV02: [u8; 3] = [b'0', b'2', b'\0'];
static SV03: [u8; 3] = [b'0', b'3', b'\0'];

/// The DS plugin API version this plugin targets.
///
/// Passed to `slapi_pblock_set(SLAPI_PLUGIN_VERSION)` during plugin init.
/// Most plugins use [`PluginVersion::V03`].
pub enum PluginVersion {
    /// `SLAPI_PLUGIN_VERSION_01`
    V01,
    /// `SLAPI_PLUGIN_VERSION_02`
    V02,
    /// `SLAPI_PLUGIN_VERSION_03`
    V03,
}

impl PluginVersion {
    /// Return the NUL-terminated version string pointer for this version.
    #[must_use]
    pub fn to_char_ptr(&self) -> *const c_char {
        match self {
            PluginVersion::V01 => std::ptr::addr_of!(SV01).cast::<c_char>(),
            PluginVersion::V02 => std::ptr::addr_of!(SV02).cast::<c_char>(),
            PluginVersion::V03 => std::ptr::addr_of!(SV03).cast::<c_char>(),
        }
    }
}

/// NUL-terminated byte strings for DS plugin type names.
static SMATCHINGRULE: [u8; 13] = [
    b'm', b'a', b't', b'c', b'h', b'i', b'n', b'g', b'r', b'u', b'l', b'e', b'\0',
];

static SPREOPERATION: &[u8] = b"preoperation\0";
static SINTERNALPREOPERATION: &[u8] = b"internalpreoperation\0";
static SPOSTOPERATION: &[u8] = b"postoperation\0";
static SBEPREOPERATION: &[u8] = b"bepreoperation\0";
static SBEPOSTOPERATION: &[u8] = b"bepostoperation\0";
static SBETXNPREOPERATION: &[u8] = b"betxnpreoperation\0";
static SBETXNPOSTOPERATION: &[u8] = b"betxnpostoperation\0";
static SINTERNALPOSTOPERATION: &[u8] = b"internalpostoperation\0";
static SEXTENDEDOP: &[u8] = b"extendedop\0";
static SPREEXTENDEDOP: &[u8] = b"preextendedop\0";

/// DS plugin type, used as the `plugintype` string in `nsslapd-pluginType`.
///
/// Passed to [`register_plugin_ext`] / [`register_plugin_ext_group`] to
/// identify which class of hooks the sub-plugin provides.
///
/// [`register_plugin_ext`]: crate::plugin::register_plugin_ext
/// [`register_plugin_ext_group`]: crate::plugin::register_plugin_ext_group
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PluginType {
    /// `"matchingrule"` — LDAP matching rule plugin.
    MatchingRule,
    /// `"preoperation"` — external pre-operation hooks (`PRE_BIND`, `PRE_ADD`, …)
    PreOperation,
    /// `"internalpreoperation"` — internal pre-operation hooks (`INTERNAL_PRE_ADD`, `INTERNAL_PRE_MODIFY`, …)
    InternalPreOperation,
    /// `"postoperation"` — external post-operation hooks (`POST_BIND`, `POST_ADD`, …)
    PostOperation,
    /// `"bepreoperation"` — backend pre-operation hooks (`BE_PRE_ADD`, `BE_PRE_MODIFY`, …)
    BePreOperation,
    /// `"bepostoperation"` — backend post-operation hooks (`BE_POST_ADD`, `BE_POST_MODIFY`, …)
    BePostOperation,
    /// `"betxnpreoperation"` — backend-transaction pre-operation hooks
    BeTxnPreOperation,
    /// `"betxnpostoperation"` — backend-transaction post-operation hooks
    BeTxnPostOperation,
    /// `"extendedop"` — LDAP extended operation handler
    ExtendedOp,
    /// `"internalpostoperation"` — internal post-operation hooks (`INTERNAL_POST_ADD`, `INTERNAL_POST_MODIFY`, …)
    InternalPostOperation,
    /// `"preextendedop"` — pre-extended-operation hook (`SLAPI_PLUGIN_PRE_EXTOP_FN`, slot 413)
    ///
    /// This type must be used (not `PreOperation`) when registering a hook for
    /// `SLAPI_PLUGIN_PRE_EXTOP_FN`.  389-ds enforces `plg_type ==
    /// SLAPI_PLUGIN_PREEXTOPERATION` for slot 413 set/get operations.
    PreExtendedOp,
}

impl PluginType {
    /// Return the NUL-terminated type string pointer for this plugin type.
    ///
    /// The returned pointer points to a `'static` byte array.
    #[must_use]
    pub fn to_char_ptr(&self) -> *const c_char {
        match self {
            PluginType::MatchingRule => std::ptr::addr_of!(SMATCHINGRULE).cast::<c_char>(),
            PluginType::PreOperation => SPREOPERATION.as_ptr().cast::<c_char>(),
            PluginType::InternalPreOperation => SINTERNALPREOPERATION.as_ptr().cast::<c_char>(),
            PluginType::PostOperation => SPOSTOPERATION.as_ptr().cast::<c_char>(),
            PluginType::BePreOperation => SBEPREOPERATION.as_ptr().cast::<c_char>(),
            PluginType::BePostOperation => SBEPOSTOPERATION.as_ptr().cast::<c_char>(),
            PluginType::BeTxnPreOperation => SBETXNPREOPERATION.as_ptr().cast::<c_char>(),
            PluginType::BeTxnPostOperation => SBETXNPOSTOPERATION.as_ptr().cast::<c_char>(),
            PluginType::ExtendedOp => SEXTENDEDOP.as_ptr().cast::<c_char>(),
            PluginType::InternalPostOperation => SINTERNALPOSTOPERATION.as_ptr().cast::<c_char>(),
            PluginType::PreExtendedOp => SPREEXTENDEDOP.as_ptr().cast::<c_char>(),
        }
    }
}

/// Pblock slot discriminants for `slapi_pblock_get` / `slapi_pblock_set`.
///
/// Each variant corresponds to a `SLAPI_*` constant in `slapi-plugin.h`.
/// This enum is used internally by [`PblockRef`] getters and setters; plugin
/// code does not interact with it directly.
///
/// data types that we can get or retrieve from the pblock. This is only
/// used internally.
///
/// [`PblockRef`]: crate::pblock::PblockRef
#[repr(i32)]
pub(crate) enum PblockType {
    /// `SLAPI_PLUGIN_PRIVATE`
    _PrivateData = 4,
    /// `SLAPI_PLUGIN_VERSION`
    Version = 8,
    /// `SLAPI_PLUGIN_DESCRIPTION`
    _Description = 12,
    /// `SLAPI_PLUGIN_IDENTITY`
    Identity = 13,
    /// `SLAPI_PLUGIN_INTOP_RESULT`
    OpResult = 15,
    /// `SLAPI_TARGET_SDN` (shared by `SLAPI_BIND_TARGET_SDN`, `SLAPI_MODIFY_TARGET_SDN`, etc.)
    TargetSdn = 47,
    /// `SLAPI_REQCONTROLS` — request controls sent by the client (`LDAPControl**`).
    ReqControls = 51,
    /// `SLAPI_ENTRY_PRE_OP` / `SLAPI_PLUGIN_CONFIG_ENTRY` (slot 52, dual use)
    ConfigEntry = 52,
    /// `SLAPI_ENTRY_POST_OP` — the committed entry after a successful operation.
    /// Set in `POST_ADD`, `POST_MODIFY`, `POST_DELETE`, `POST_MODRDN` hooks.
    EntryPostOp = 53,
    /// `SLAPI_ADD_ENTRY`
    AddEntry = 60,
    /// `SLAPI_BIND_METHOD` — authentication method for BIND operations (e.g. `LDAP_AUTH_SIMPLE`).
    BindMethod = 70,
    /// `SLAPI_BIND_CREDENTIALS` — credentials berval supplied by the BIND client (`*const ol_berval`).
    BindCredentials = 71,
    /// `SLAPI_MODIFY_MODS`
    ModifyMods = 90,
    /// `SLAPI_ORIGINAL_TARGET` / `SLAPI_ORIGINAL_TARGET_DN`
    OriginalTarget = 109,
    /// `SLAPI_SEARCH_SCOPE` — LDAP scope for search operations (0 = base, 1 = onelevel, 2 = subtree).
    SearchScope = 110,
    /// `SLAPI_SEARCH_FILTER` — parsed `Slapi_Filter *` for the search.
    SearchFilter = 114,
    /// `SLAPI_SEARCH_ATTRSONLY` — non-zero when only attribute types are requested (117).
    SearchAttrsOnly = 117,
    /// `SLAPI_BACKEND`
    Backend = 130,
    /// `SLAPI_OPERATION` — the raw `Slapi_Operation *` for the current request.
    ///
    /// Retrieved with `slapi_pblock_get(pb, SLAPI_OPERATION, &op)`.
    /// Used with `ffi::slapi_get_object_extension` to access per-operation
    /// plugin data stored by a pre-operation hook.
    Operation = 132,
    /// `SLAPI_REQUESTOR_ISROOT`
    RequestorIsRoot = 133,
    /// `SLAPI_IS_REPLICATED_OPERATION`
    IsReplicationOperation = 142,
    /// `SLAPI_CONN_DN`
    ConnDn = 143,
    /// `SLAPI_EXT_OP_REQ_OID`
    ExtOpReqOid = 160,
    /// `SLAPI_EXT_OP_REQ_VALUE`
    ExtOpReqValue = 161,
    /// `SLAPI_EXT_OP_RET_OID`
    ExtOpRetOid = 162,
    /// `SLAPI_EXT_OP_RET_VALUE`
    ExtOpRetValue = 163,
    /// `SLAPI_PLUGIN_MR_NAMES`
    MRNames = 624,
    /// `SLAPI_CONN_AUTHMETHOD`
    ConnAuthMethod = 746,
    /// `SLAPI_OPERATION_SSF` — Security Strength Factor of the current connection.
    OpSsf = 750,
    /// `SLAPI_PLUGIN_SYNTAX_NAMES`
    SyntaxNames = 705,
    /// `SLAPI_PLUGIN_SYNTAX_OID`
    SyntaxOid = 706,
    /// `SLAPI_PLUGIN_PWD_STORAGE_SCHEME_NAME`
    PwdStorageSchemeName = 810,
    /// `SLAPI_RESULT_CODE` — LDAP result code returned to the client.
    ResultCode = 881,
}

/// LDAP filter type discriminants from RFC 4511 / `ldaprot.h`.
///
/// Values correspond to the BER tag bytes used in LDAP filter encodings.
/// Obtained via `TryFrom<i32>` when decoding a filter type discriminant
/// returned by `slapi_filter_get_choice`.
///
/// See ./ldap/include/ldaprot.h
#[derive(PartialEq)]
pub enum FilterType {
    /// `&` filter — all sub-filters must match.
    And = 0xa0,
    /// `|` filter — at least one sub-filter must match.
    Or = 0xa1,
    /// `!` filter — the sub-filter must not match.
    Not = 0xa2,
    /// `attr=value` equality filter.
    Equality = 0xa3,
    /// `attr=*sub*` substring filter.
    Substring = 0xa4,
    /// `attr>=value` greater-or-equal ordering filter.
    Ge = 0xa5,
    /// `attr<=value` less-or-equal ordering filter.
    Le = 0xa6,
    /// `attr=*` presence filter.
    Present = 0x87,
    /// `attr~=value` approximate-match filter.
    Approx = 0xa8,
    /// Extensible-match filter.
    Extended = 0xa9,
}

impl TryFrom<i32> for FilterType {
    type Error = RPluginError;

    /// Convert a raw BER tag byte to a [`FilterType`].
    ///
    /// Returns `Err(RPluginError::FilterType)` for unrecognised values.
    fn try_from(value: i32) -> Result<Self, Self::Error> {
        match value {
            0xa0 => Ok(FilterType::And),
            0xa1 => Ok(FilterType::Or),
            0xa2 => Ok(FilterType::Not),
            0xa3 => Ok(FilterType::Equality),
            0xa4 => Ok(FilterType::Substring),
            0xa5 => Ok(FilterType::Ge),
            0xa6 => Ok(FilterType::Le),
            0x87 => Ok(FilterType::Present),
            0xa8 => Ok(FilterType::Approx),
            0xa9 => Ok(FilterType::Extended),
            _ => Err(RPluginError::FilterType),
        }
    }
}
