#!/usr/bin/env bash
# local-ci.sh — run the CI pipeline locally, mirroring .forgejo/workflows/ci.yml
#
# Usage:
#   ./local-ci.sh all                    # run all standard jobs
#   ./local-ci.sh c-build rust-test      # run specific jobs
#   ./local-ci.sh bench                  # run benchmark (needs ns-slapd)
#   ./local-ci.sh integration            # run integration tests (needs ns-slapd)
#   ./local-ci.sh --list                 # print available job names
#   ./local-ci.sh --no-color all         # disable ANSI colours
#
# Environment:
#   CARGO_TARGET_DIR   Redirect Cargo build output to an isolated directory.
#   SLAPD_DYLIB_DIR    Path to ns-slapd's lib dir for dynamic linking (optional).
#   BENCH_ARGS         Extra arguments forwarded to bench.sh (e.g. --users 2000).

if [ "${BASH_VERSINFO:-0}" -lt 4 ]; then
    echo "error: bash 4 or later is required (you have ${BASH_VERSION:-unknown})" >&2
    exit 1
fi

set -euo pipefail

# ── Colour helpers ────────────────────────────────────────────────────────────
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

if [[ "${NO_COLOR:-}" == "1" ]]; then
    RED=''; GREEN=''; YELLOW=''; BLUE=''; CYAN=''; BOLD=''; NC=''
fi

# ── Flag parsing ──────────────────────────────────────────────────────────────
NO_DEPS=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --no-color) RED=''; GREEN=''; YELLOW=''; BLUE=''; CYAN=''; BOLD=''; NC=''; shift ;;
        --no-deps)  NO_DEPS=1; shift ;;
        *) break ;;
    esac
done

# ── Locate repo root ──────────────────────────────────────────────────────────
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
RUST_DIR="$REPO_ROOT/rust"

if [[ ! -f "$REPO_ROOT/configure.ac" ]]; then
    echo "error: must be run from inside the repository (configure.ac not found)" >&2
    exit 1
fi

cd "$REPO_ROOT"

# ── Optional isolated Cargo target directory ──────────────────────────────────
if [[ -n "${CARGO_TARGET_DIR:-}" ]]; then
    export CARGO_TARGET_DIR
    echo -e "${CYAN}Using CARGO_TARGET_DIR=${CARGO_TARGET_DIR}${NC}"
fi

export CARGO_TERM_COLOR=always
export RUSTDOCFLAGS="-D warnings"

# ── Tool detection ────────────────────────────────────────────────────────────
has_autoconf=0; has_make=0; has_gcc=0
has_cargo=0; has_rustfmt=0; has_clippy=0
has_actionlint=0; has_yamllint=0
has_slapd=0; has_ldap_clients=0; has_python3=0

detect_tools() {
    echo -e "${BOLD}${CYAN}Tool availability:${NC}"

    for tool_check in \
        "autoconf:has_autoconf:$(autoconf --version 2>/dev/null | head -1)" \
        "make:has_make:$(make --version 2>/dev/null | head -1)" \
        "gcc:has_gcc:$(gcc --version 2>/dev/null | head -1)"
    do
        local name var ver
        IFS=: read -r name var ver <<< "$tool_check"
        if command -v "$name" >/dev/null 2>&1; then
            printf -v "$var" 1
            echo -e "  ${GREEN}✓${NC} $name"
        else
            echo -e "  ${YELLOW}○${NC} $name (needed for c-build / c-test)"
        fi
    done

    if command -v cargo >/dev/null 2>&1; then
        has_cargo=1
        echo -e "  ${GREEN}✓${NC} cargo $(cargo --version | cut -d' ' -f2)"
    else
        echo -e "  ${YELLOW}○${NC} cargo (install from https://rustup.rs/)"
    fi

    if cargo fmt --version >/dev/null 2>&1; then
        has_rustfmt=1
        echo -e "  ${GREEN}✓${NC} rustfmt"
    else
        echo -e "  ${YELLOW}○${NC} rustfmt (rustup component add rustfmt)"
    fi

    if cargo clippy --version >/dev/null 2>&1; then
        has_clippy=1
        echo -e "  ${GREEN}✓${NC} clippy"
    else
        echo -e "  ${YELLOW}○${NC} clippy (rustup component add clippy)"
    fi

    if command -v ns-slapd >/dev/null 2>&1; then
        has_slapd=1
        echo -e "  ${GREEN}✓${NC} ns-slapd (needed for bench / integration)"
    else
        echo -e "  ${YELLOW}○${NC} ns-slapd (needed for bench / integration)"
    fi

    if command -v ldapadd >/dev/null 2>&1; then
        has_ldap_clients=1
        echo -e "  ${GREEN}✓${NC} ldapadd (needed for bench / integration)"
    else
        echo -e "  ${YELLOW}○${NC} ldapadd (needed for bench / integration)"
    fi

    if command -v python3 >/dev/null 2>&1; then
        has_python3=1
        echo -e "  ${GREEN}✓${NC} python3 (needed for bench / integration)"
    else
        echo -e "  ${YELLOW}○${NC} python3 (needed for bench / integration)"
    fi

    if command -v actionlint >/dev/null 2>&1; then
        has_actionlint=1
        echo -e "  ${GREEN}✓${NC} actionlint"
    else
        echo -e "  ${YELLOW}○${NC} actionlint (optional)"
    fi

    if command -v yamllint >/dev/null 2>&1; then
        has_yamllint=1
        echo -e "  ${GREEN}✓${NC} yamllint"
    else
        echo -e "  ${YELLOW}○${NC} yamllint (optional, pip install yamllint)"
    fi

    echo ""
}

if [[ "${1:-}" != "--list" && "${1:-}" != "--help" && "${1:-}" != "-h" && $# -gt 0 ]]; then
    detect_tools
fi

# ── Job tracking ──────────────────────────────────────────────────────────────
declare -A JOB_STATUS=()
declare -A JOB_SECS=()
FAILED_JOBS=()

# Standard jobs run by 'all'; bench and integration require a live server and
# are only run when explicitly named.
ALL_JOBS=(c-build c-test rust-build rust-fmt lint-workflows rust-clippy rust-doc rust-test)

declare -A JOB_DEPS=(
    [c-test]="c-build"
    [rust-clippy]="rust-build"
    [rust-doc]="rust-build"
    [rust-test]="rust-build"
    [bench]="c-build rust-build"
    [integration]="rust-build"
)

# ── Utilities ─────────────────────────────────────────────────────────────────
step() { echo -e "\n${BOLD}${BLUE}▶ $*${NC}"; }
ok()   { echo -e "${GREEN}✔  $*${NC}"; }
fail() { echo -e "${RED}✘  $*${NC}"; }
warn() { echo -e "${YELLOW}!  $*${NC}"; }

run_job() {
    local name="$1"; shift

    if [[ "$NO_DEPS" == "0" ]]; then
        local dep
        for dep in ${JOB_DEPS[$name]:-}; do
            if [[ -z "${JOB_STATUS[$dep]:-}" ]]; then
                dispatch_job "$dep"
            fi
            if [[ "${JOB_STATUS[$dep]}" != "PASS" ]]; then
                JOB_STATUS[$name]="SKIP"
                warn "[$name] skipped — '$dep' did not pass"
                return 0
            fi
        done
    fi

    local t0; t0=$(date +%s)
    step "[$name]"
    if "$@"; then
        local t1; t1=$(date +%s)
        JOB_STATUS[$name]="PASS"
        JOB_SECS[$name]=$((t1 - t0))
        ok "[$name] passed (${JOB_SECS[$name]}s)"
    else
        local t1; t1=$(date +%s)
        JOB_STATUS[$name]="FAIL"
        JOB_SECS[$name]=$((t1 - t0))
        FAILED_JOBS+=("$name")
        fail "[$name] FAILED (${JOB_SECS[$name]}s)"
    fi
}

# ── Individual job implementations ────────────────────────────────────────────

job_c_build() {
    if [[ "$has_autoconf" -eq 0 || "$has_make" -eq 0 || "$has_gcc" -eq 0 ]]; then
        fail "c-build requires autoconf, make, and gcc"
        return 1
    fi
    echo "Running autogen.sh..."
    ./autogen.sh
    echo "Configuring..."
    ./configure
    echo "Building C plugin..."
    make
}

job_c_test() {
    if [[ "$has_make" -eq 0 ]]; then
        fail "c-test requires make"
        return 1
    fi
    echo "Running C unit tests..."
    make check
}

job_rust_build() {
    if [[ "$has_cargo" -eq 0 ]]; then
        fail "cargo is required but not found (install from https://rustup.rs/)"
        return 1
    fi
    echo "Building Rust workspace (debug, all targets)..."
    (cd "$RUST_DIR" && cargo build --workspace --all-targets)
}

job_rust_fmt() {
    if [[ "$has_cargo" -eq 0 ]]; then fail "cargo not found"; return 1; fi
    if [[ "$has_rustfmt" -eq 0 ]]; then
        fail "rustfmt required (rustup component add rustfmt)"
        return 1
    fi
    echo "Checking Rust formatting..."
    (cd "$RUST_DIR" && cargo fmt --all -- --check)
}

job_lint_workflows() {
    echo "Validating Forgejo Actions workflow files..."

    local workflows=()
    while IFS= read -r -d '' f; do
        workflows+=("$f")
    done < <(find .forgejo/workflows -name '*.yml' -o -name '*.yaml' 2>/dev/null | \
             sort | tr '\n' '\0')

    if [[ ${#workflows[@]} -eq 0 ]]; then
        warn "No workflow files found in .forgejo/workflows/"
        return 0
    fi

    echo "Found ${#workflows[@]} workflow file(s)"

    if [[ "$has_actionlint" -eq 1 ]]; then
        actionlint "${workflows[@]}"
        return
    fi

    warn "actionlint not found — falling back to yamllint"
    if [[ "$has_yamllint" -eq 1 ]]; then
        yamllint \
            -d "{extends: default, rules: {truthy: disable, line-length: {max: 120}}}" \
            "${workflows[@]}"
    else
        warn "yamllint not found — skipping workflow validation"
        return 0
    fi
}

job_rust_clippy() {
    if [[ "$has_cargo" -eq 0 ]]; then fail "cargo not found"; return 1; fi
    if [[ "$has_clippy" -eq 0 ]]; then
        fail "clippy required (rustup component add clippy)"
        return 1
    fi
    echo "Running Clippy..."
    (cd "$RUST_DIR" && cargo clippy --all-targets -- -D warnings)
}

job_rust_doc() {
    if [[ "$has_cargo" -eq 0 ]]; then fail "cargo not found"; return 1; fi
    echo "Building Rust documentation..."
    (cd "$RUST_DIR" && RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps)
}

job_rust_test() {
    if [[ "$has_cargo" -eq 0 ]]; then fail "cargo not found"; return 1; fi
    echo "Running Rust test suite..."
    (cd "$RUST_DIR" && cargo test --workspace --all-targets)
}

job_bench() {
    if [[ "$has_slapd" -eq 0 || "$has_ldap_clients" -eq 0 || "$has_python3" -eq 0 ]]; then
        fail "bench requires ns-slapd, ldapadd/ldapsearch, and python3"
        return 1
    fi
    echo "Running benchmark (standard CI dataset)..."
    # shellcheck disable=SC2086
    bash "$REPO_ROOT/rust/tests/bench/bench.sh" \
        --users 200 --groups 40 --members 10 \
        --update-clients 2 --source-readers 2 \
        --compat-readers 2 --nss-readers 2 \
        --duration 30 \
        ${BENCH_ARGS:-}
}

job_integration() {
    if [[ "$has_slapd" -eq 0 || "$has_ldap_clients" -eq 0 ]]; then
        fail "integration requires ns-slapd and openldap-clients"
        return 1
    fi
    echo "Running integration test suite..."
    bash "$REPO_ROOT/rust/tests/integration/run.sh"
}

# ── Dispatch table ────────────────────────────────────────────────────────────
dispatch_job() {
    case "$1" in
        c-build)        run_job c-build        job_c_build ;;
        c-test)         run_job c-test         job_c_test ;;
        rust-build)     run_job rust-build     job_rust_build ;;
        rust-fmt)       run_job rust-fmt       job_rust_fmt ;;
        lint-workflows) run_job lint-workflows job_lint_workflows ;;
        rust-clippy)    run_job rust-clippy    job_rust_clippy ;;
        rust-doc)       run_job rust-doc       job_rust_doc ;;
        rust-test)      run_job rust-test      job_rust_test ;;
        bench)          run_job bench          job_bench ;;
        integration)    run_job integration    job_integration ;;
        *)
            echo "Unknown job: $1" >&2
            echo "Run '$0 --list' for available jobs." >&2
            exit 1 ;;
    esac
}

# ── Summary ───────────────────────────────────────────────────────────────────
print_summary() {
    local total_start="$1"
    local total_end; total_end=$(date +%s)

    echo
    echo -e "${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo -e "${BOLD}CI Summary${NC}"
    echo -e "${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"

    local display_jobs=("${ALL_JOBS[@]}" bench integration)
    local job
    for job in "${display_jobs[@]}"; do
        local status="${JOB_STATUS[$job]:-}"
        [[ -z "$status" ]] && continue
        local secs="${JOB_SECS[$job]:-0}"
        if   [[ "$status" == "PASS" ]]; then
            printf "  ${GREEN}%-20s PASS${NC}  (%ds)\n" "$job" "$secs"
        elif [[ "$status" == "FAIL" ]]; then
            printf "  ${RED}%-20s FAIL${NC}  (%ds)\n" "$job" "$secs"
        else
            printf "  ${YELLOW}%-20s SKIP${NC}  (dep failed)\n" "$job"
        fi
    done

    echo -e "${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo -e "Total time: $((total_end - total_start))s"

    if [[ ${#FAILED_JOBS[@]} -gt 0 ]]; then
        echo -e "${RED}${BOLD}FAILED: ${FAILED_JOBS[*]}${NC}"
        return 1
    else
        echo -e "${GREEN}${BOLD}All jobs passed.${NC}"
        return 0
    fi
}

# ── Help ──────────────────────────────────────────────────────────────────────
print_help() {
    cat <<EOF
Usage: $(basename "$0") [--no-color] [--no-deps] <job> [job ...]

Run CI jobs locally, mirroring .forgejo/workflows/ci.yml.

Special targets:
  all          Run every standard job in order (excludes bench and integration)

Standard jobs (run by 'all'):
$(printf '  %s\n' "${ALL_JOBS[@]}")

Extended jobs (require a live 389-ds server, not run by 'all'):
  bench        Run the LDAP load benchmark (200 users, 30 s)
  integration  Run the full integration test suite

Options:
  --list       Print available job names and exit
  --no-color   Disable ANSI colour output (also: NO_COLOR=1)
  --no-deps    Skip dependency job auto-runs (used inside CI where
               'needs:' enforces ordering)

Environment:
  CARGO_TARGET_DIR   Redirect Cargo build output to an isolated directory
  SLAPD_DYLIB_DIR    Path to ns-slapd lib dir for dynamic linking (optional)
  BENCH_ARGS         Extra arguments forwarded to bench.sh

Examples:
  $(basename "$0") all
  $(basename "$0") c-build rust-test
  $(basename "$0") --no-color all
  $(basename "$0") bench
  BENCH_ARGS="--users 2000 --duration 60" $(basename "$0") bench
  CARGO_TARGET_DIR=/tmp/sc-target $(basename "$0") rust-build
EOF
}

# ── Entry point ───────────────────────────────────────────────────────────────
if [[ $# -eq 0 ]]; then
    print_help
    exit 0
fi

case "${1:-}" in
    --list)  printf '%s\n' all "${ALL_JOBS[@]}" bench integration; exit 0 ;;
    --help|-h) print_help; exit 0 ;;
esac

REQUESTED_JOBS=()
for arg in "$@"; do
    if [[ "$arg" == "all" ]]; then
        REQUESTED_JOBS+=("${ALL_JOBS[@]}")
    else
        REQUESTED_JOBS+=("$arg")
    fi
done

T0=$(date +%s)

for job in "${REQUESTED_JOBS[@]}"; do
    dispatch_job "$job"
done

print_summary "$T0"
