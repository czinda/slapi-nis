fn main() {
    // Link against libpam so that pam_start / pam_authenticate / pam_acct_mgmt
    // / pam_end / pam_strerror resolve at dlopen time.  When the test
    // wrappers.so is LD_PRELOAD'd those symbols are overridden; otherwise
    // the real libpam handles authentication.
    println!("cargo:rustc-link-lib=pam");
}
