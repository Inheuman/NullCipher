#!/usr/bin/env bash
# Regenerates vectors/golden.json - the shared Kotlin<->Rust test fixture - from the
# Kotlin reference implementation (the app's own crypto code, plus a tiny JVM shim for
# the SecretKeys object that normally lives next to the Android Keystore code).
#
# Needs: kotlinc (KOTLINC env var pointing at the kotlinc dir, or on PATH) and the
# org.json + BouncyCastle jars (JSON_JAR / BCPROV_JAR, or they are fetched from Maven
# Central into a temp dir).
#
# Usage:  vectors/gen/run.sh
set -euo pipefail

GEN="$(cd "$(dirname "$0")" && pwd)"
CORE="$(cd "$GEN/../.." && pwd)"        # native/ironvault-core
ROOT="$(cd "$CORE/../.." && pwd)"       # repo root
SRC="$ROOT/app/src/main/java/com/ironvault/app"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# --- kotlinc ---
if [ -n "${KOTLINC:-}" ]; then
    KOTLINC_BIN="$KOTLINC/bin/kotlinc"; KOTLINC_LIB="$KOTLINC/lib"
elif command -v kotlinc >/dev/null 2>&1; then
    KOTLINC_BIN="$(command -v kotlinc)"; KOTLINC_LIB="$(dirname "$(dirname "$KOTLINC_BIN")")/lib"
else echo "kotlinc not found: set KOTLINC=/path/to/kotlinc or put kotlinc on PATH" >&2; exit 1; fi

# --- jars ---
get_jar() { # get_jar <env-value> <group> <artifact> <version> -> path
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
JSON_JAR=$(get_jar "${JSON_JAR:-}" org/json json 20231013)
BCPROV_JAR=$(get_jar "${BCPROV_JAR:-}" org/bouncycastle bcprov-jdk18on 1.78.1)

# --- JVM shim for SecretKeys (the real one is in DeviceSecret.kt with Keystore code) ---
cat > "$WORK/SecretKeysShim.kt" <<'EOF'
package com.ironvault.app

/** JVM shim: the real one lives in DeviceSecret.kt next to the Android Keystore code. */
object SecretKeys {
    const val LENGTH = 20
    fun generate(): ByteArray = VaultCrypto.randomBytes(LENGTH)
    fun format(sk: ByteArray): String = Totp.encodeBase32(sk).chunked(4).joinToString("-")
    fun parse(text: String): ByteArray? {
        val cleaned = text.uppercase().filter { it.isLetterOrDigit() }
        if (cleaned.length != 32) return null
        val bytes = Totp.decodeBase32(cleaned) ?: return null
        return if (bytes.size == LENGTH) bytes else null
    }
}
EOF

echo "compiling ..."
"$KOTLINC_BIN" \
    "$SRC/VaultCrypto.kt" "$SRC/VaultStore.kt" "$SRC/Models.kt" "$SRC/Totp.kt" \
    "$SRC/KitCrypto.kt" "$SRC/AutofillMatch.kt" \
    "$WORK/SecretKeysShim.kt" "$GEN/VectorGen.kt" \
    -cp "$JSON_JAR:$BCPROV_JAR" -d "$WORK/classes" 2>&1 | grep -E "error:|warning: " | head -30 || true

if [ ! -d "$WORK/classes" ]; then echo "COMPILATION FAILED" >&2; exit 1; fi

echo "generating vectors/golden.json ..."
java -cp "$WORK/classes:$KOTLINC_LIB/kotlin-stdlib.jar:$JSON_JAR:$BCPROV_JAR" \
    com.ironvault.app.VectorGen "$CORE/vectors/golden.json"
echo "done."
