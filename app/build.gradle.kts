import java.io.File
import java.util.Properties

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

val ksPath: String? = System.getenv("KEYSTORE_PATH")

// ---- native Rust core (native/ironvault-core) ----
val coreDir = "../native/ironvault-core"
val coreJniLibsDir = layout.buildDirectory.dir("ironvault-core-jniLibs")
val coreAbis = mapOf(
    "arm64-v8a" to "aarch64-linux-android",
    "armeabi-v7a" to "armv7-linux-androideabi",
    "x86_64" to "x86_64-linux-android",
    "x86" to "i686-linux-android",
)
// cargo-ndk finds the NDK itself via ANDROID_NDK_HOME or <sdk>/ndk; the sdk.dir from
// local.properties (used by Android Studio builds without ANDROID_HOME) is respected too
val sdkDirFromLocalProperties: String? = rootProject.file("local.properties").takeIf { it.exists() }?.let {
    val p = Properties()
    it.inputStream().use { s -> p.load(s) }
    p.getProperty("sdk.dir")
}
val ndkDir: File? = sequenceOf(
    System.getenv("ANDROID_NDK_HOME"),
    System.getenv("ANDROID_HOME")?.let { "$it/ndk" },
    sdkDirFromLocalProperties?.let { "$it/ndk" },
)
    .filterNotNull()
    .map { File(it) }
    .firstOrNull { it.isDirectory && (it.list()?.isNotEmpty() == true || it.name.endsWith("ndk-bundle")) }

android {
    namespace = "com.ironvault.app"
    compileSdk = 35

    // Dependency locking (batch 3, supply-chain): once a lockfile is generated
    // (`gradle dependencies --write-locks`), every build resolves against the pinned
    // versions exactly - a transitive dependency that drifts (or a hijacked
    // repository that serves something else) breaks the build instead of shipping.
    // The lockfile is committed alongside verification-metadata.xml.
    dependencyLocking {
        lockAllConfigurations()
    }

    sourceSets.getByName("main") {
        // UniFFI-generated Kotlin bindings for the native core live in
        // app/src/main/java/com/ironvault/core/ironvault_core.kt (copied from
        // native/ironvault-core/bindings/kotlin; regenerate with
        // native/ironvault-core/tools/run_bindings_smoke.sh when the crate API changes)
        // .so files produced by the buildIronvaultCoreNative task below
        jniLibs.srcDir(coreJniLibsDir)
    }

    defaultConfig {
        applicationId = "com.ironvault.app"
        minSdk = 30
        targetSdk = 35
        versionCode = 8
        versionName = "1.7"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    signingConfigs {
        if (ksPath != null) {
            create("release") {
                storeFile = file(ksPath)
                storePassword = System.getenv("KEYSTORE_PASSWORD")
                keyAlias = System.getenv("KEY_ALIAS")
                keyPassword = System.getenv("KEY_PASSWORD")
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            isDebuggable = false
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            if (ksPath != null) {
                signingConfig = signingConfigs.getByName("release")
            }
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
    buildFeatures {
        compose = true
    }
    packaging {
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
            excludes += "/META-INF/versions/**"
        }
    }

    lint {
        // Android Lint is a CI gate: lintDebug must pass for the build to be green.
        abortOnError = true
        checkReleaseBuilds = true
        warningsAsErrors = false
        // UniFFI-generated bindings use java.lang.ref.Cleaner (API 33+) guarded by a
        // Class.forName runtime check with a JNA fallback - a NewApi false positive we
        // cannot annotate (generated file). The baseline records exactly those findings;
        // every NEW lint issue in our own code still fails the build.
        baseline = file("lint-baseline.xml")
        // dependency-age checks are Dependabot's job (see .github/dependabot.yml)
        disable += "GradleDependency"
        disable += "NewerVersionAvailable"
        enable += "StopShip"
    }
}

dependencies {
    implementation(platform("androidx.compose:compose-bom:2024.12.01"))
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.foundation:foundation")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-core")
    implementation("androidx.activity:activity-compose:1.9.3")
    implementation("androidx.fragment:fragment-ktx:1.8.5")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
    implementation("androidx.core:core-ktx:1.15.0")
    // Inline autofill: builds the v1 suggestion slices the keyboard renders in its
    // suggestion bar (the Gboard chip flow). Platform inline classes alone can't build them.
    implementation("androidx.autofill:autofill:1.3.0")
    // Credential Manager: the passkey provider surface (services + PendingIntentHandler).
    // Provider classes are API-34+; the service is inert on older Android versions.
    implementation("androidx.credentials:credentials:1.3.0")
    implementation("androidx.biometric:biometric:1.1.0")
    implementation("androidx.camera:camera-core:1.4.1")
    implementation("androidx.camera:camera-camera2:1.4.1")
    implementation("androidx.camera:camera-lifecycle:1.7.0")
    implementation("androidx.camera:camera-view:1.4.1")
    implementation("com.google.zxing:core:3.5.3")

    testImplementation("junit:junit:4.13.2")
    // real JSON implementation for unit tests (Android's own is only a stub on a normal JVM)
    testImplementation("org.json:json:20231013")
    implementation("org.bouncycastle:bcprov-jdk18on:1.79")
    // UniFFI runtime for the native Rust core (com.ironvault.core bindings)
    implementation("net.java.dev.jna:jna:5.14.0@aar")

    // ---- instrumented tests (androidTest) ----
    // Compose UI tests + a real emulator run in CI (connectedDebugAndroidTest):
    // these are what exercise Keystore, biometrics, autofill and the screens themselves.
    androidTestImplementation(platform("androidx.compose:compose-bom:2024.12.01"))
    androidTestImplementation("androidx.compose.ui:ui-test-junit4")
    androidTestImplementation("androidx.test.ext:junit:1.2.1")
    androidTestImplementation("androidx.test:runner:1.6.2")
    androidTestImplementation("androidx.test:rules:1.6.1")
    androidTestImplementation("androidx.test:core:1.6.1")
    androidTestImplementation("androidx.test.espresso:espresso-core:3.6.1")
    debugImplementation("androidx.compose.ui:ui-test-manifest")
}

// the vault tests run Argon2 (64 MiB each), so give the test JVM some room
tasks.withType<Test>().configureEach {
    maxHeapSize = "1g"
}

// ---- native core build (cargo-ndk) ----
//
// Builds libironvault_core.so for all four Android ABIs and puts them into a generated
// jniLibs folder (see the sourceSets block above). The task SKIPS ITSELF (with a log
// message, never an error) when a Rust toolchain, cargo-ndk or the Android NDK is not
// available - the app then runs on the pure-Kotlin crypto implementations, which are the
// golden-vector-tested reference. CI installs the toolchain in the release build job, so
// release APKs from CI always carry the native core.
val buildIronvaultCoreNative = tasks.register("buildIronvaultCoreNative") {
    group = "build"
    description = "Builds libironvault_core.so for all Android ABIs with cargo-ndk (skipped when Rust is unavailable)"
    outputs.dir(coreJniLibsDir)
    outputs.upToDateWhen { false } // cargo caching makes re-runs cheap; correctness first

    fun toolAvailable(vararg cmd: String): Boolean = try {
        ProcessBuilder(*cmd).redirectErrorStream(true).start().waitFor() == 0
    } catch (e: Exception) {
        false
    }

    onlyIf {
        val ok = toolAvailable("cargo", "--version") &&
            toolAvailable("rustup", "--version") &&
            toolAvailable("cargo", "ndk", "--version") &&
            ndkDir != null
        if (!ok) {
            logger.lifecycle(
                "IronVault: skipping the native core build (cargo / cargo-ndk / rustup / Android NDK not found) - " +
                    "the APK will use the pure-Kotlin crypto implementations."
            )
        }
        ok
    }

    doLast {
        val ndk = ndkDir ?: throw GradleException("Android NDK not found")
        exec {
            workingDir(coreDir)
            commandLine("rustup", "target", "add", *coreAbis.values.toTypedArray())
        }
        exec {
            workingDir(coreDir)
            environment("ANDROID_NDK_HOME", ndk.absolutePath)
            commandLine(
                "cargo", "ndk", "--platform", "30",
                "-t", "arm64-v8a", "-t", "armeabi-v7a", "-t", "x86_64", "-t", "x86",
                "build", "--release",
            )
        }
        for ((abi, triple) in coreAbis) {
            val so = file("$coreDir/target/$triple/release/libironvault_core.so")
            if (!so.exists()) throw GradleException("native core library missing for $triple")
            copy { from(so); into(coreJniLibsDir.get().asFile.resolve(abi)) }
        }
        logger.lifecycle("IronVault: native core built for "+coreAbis.keys.joinToString(", "))
    }
}

tasks.matching { it.name == "preBuild" }.configureEach {
    dependsOn(buildIronvaultCoreNative)
}
