-dontwarn org.bouncycastle.**

# ---- native Rust core (UniFFI + JNA) ----
# JNA builds native proxies by reflection; the generated bindings (com.ironvault.core)
# pass structs by reflection too. Keep both or R8 strips them and every FFI call fails
# in release builds only.
-keep class com.sun.jna.** { *; }
-keep class com.ironvault.core.** { *; }
-dontwarn com.sun.jna.**
