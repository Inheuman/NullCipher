#!/usr/bin/env bash
# Compiles the generated UniFFI Kotlin bindings plus tools/BindingsSmoke.kt and runs
# them on the host JVM against libironvault_core.so. Proves the FFI layer end-to-end
# without an Android device.
#
# Needs: cargo (RUSTUP/CARGO env like usual), kotlinc (KOTLINC or PATH), JNA jar
# (JNA_JAR) and org.json jar (JSON_JAR) - the jars are fetched from Maven Central
# into a temp dir when not provided.
#
# Usage:  tools/run_bindings_smoke.sh [path/to/golden.json]
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
CORE="$(cd "$HERE/.." && pwd)"          # native/ironvault-core
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# --- jars ---
get_jar() { # get_jar <env-value> <group> <artifact> <version>
    local val="$1" g="$2" a="$3" v="$4"
    local p="$WORK/$a-$v.jar" u="https://repo1.maven.org/maven2"
    if [ -n "$val" ]; then echo "$val"; return; fi
    if [ -f "$HOME/.m2/repository/$g/$a/$v/$a-$v.jar" ]; then
        echo "$HOME/.m2/repository/$g/$a/$v/$a-$v.jar"; return
    fi
    echo "downloading $a-$v.jar ..." >&2
    curl -fsS -o "$p" "$u/$g/$a/$v/$a-$v.jar"
    echo "$p"
}
JNA_JAR=$(get_jar "${JNA_JAR:-}" net/java/dev/jna jna 5.14.0)
JSON_JAR=$(get_jar "${JSON_JAR:-}" org/json json 20231013)

# --- kotlinc ---
if [ -n "${KOTLINC:-}" ]; then
    KOTLINC_BIN="$KOTLINC/bin/kotlinc"; KOTLINC_LIB="$KOTLINC/lib"
elif command -v kotlinc >/dev/null 2>&1; then
    KOTLINC_BIN="$(command -v kotlinc)"; KOTLINC_LIB="$(dirname "$(dirname "$KOTLINC_BIN")")/lib"
else echo "kotlinc not found: set KOTLINC=/path/to/kotlinc or put kotlinc on PATH" >&2; exit 1; fi

# --- rust: build the cdylib and (re)generate the bindings ---
if command -v cargo >/dev/null 2>&1; then CARGO=cargo
elif [ -n "${CARGO_HOME:-}" ] && [ -x "$CARGO_HOME/bin/cargo" ]; then CARGO="$CARGO_HOME/bin/cargo"
else echo "cargo not found" >&2; exit 1; fi

echo "building libironvault_core (release) ..."
(cd "$CORE" && "$CARGO" build --release --features bindgen -q)
(cd "$CORE" && "$CARGO" run -q --features bindgen --bin uniffi-bindgen -- \
    generate --library "$CORE/target/release/libironvault_core.so" \
    --language kotlin --out-dir "$CORE/bindings/kotlin")

echo "compiling bindings + smoke test ..."
"$KOTLINC_BIN" \
    "$CORE"/bindings/kotlin/com/ironvault/core/*.kt "$HERE/BindingsSmoke.kt" \
    -cp "$JNA_JAR:$JSON_JAR" -d "$WORK/classes" 2>&1 | grep -E "error:|warning: " | head -20 || true
if [ ! -d "$WORK/classes" ]; then echo "COMPILATION FAILED" >&2; exit 1; fi

VECTORS="${1:-$CORE/vectors/golden.json}"
echo "running smoke test against $VECTORS ..."
java -cp "$WORK/classes:$KOTLINC_LIB/kotlin-stdlib.jar:$JNA_JAR:$JSON_JAR" \
    -Djna.library.path="$CORE/target/release" \
    BindingsSmokeKt "$VECTORS"
