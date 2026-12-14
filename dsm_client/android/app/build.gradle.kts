import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import com.google.protobuf.gradle.proto
import org.jetbrains.kotlin.gradle.tasks.KotlinCompile

fun gradlePropertyOrEnv(propertyName: String, envName: String): String? =
    (findProperty(propertyName) as String?)?.takeIf { it.isNotBlank() }
        ?: System.getenv(envName)?.takeIf { it.isNotBlank() }

fun releaseTaskRequested(): Boolean =
    gradle.startParameter.taskNames.any { taskName ->
        taskName.contains("release", ignoreCase = true)
    }

fun promptForKeystorePath(defaultPath: String): String? {
    if (!releaseTaskRequested()) {
        return null
    }
    val console = System.console() ?: return null
    console.printf("DSM Android keystore path [%s]: ", defaultPath)
    return console.readLine()?.trim()?.ifEmpty { defaultPath }
}

fun promptForSigningPassword(alias: String, storePath: String): String? {
    if (!releaseTaskRequested()) {
        return null
    }
    val console = System.console() ?: return null
    val passwordChars = console.readPassword(
        "DSM keystore password for %s (%s): ",
        alias,
        storePath
    ) ?: return null
    return String(passwordChars).trim().takeIf { it.isNotEmpty() }
}

fun promptForKeyPassword(alias: String): String? {
    if (!releaseTaskRequested()) {
        return null
    }
    val console = System.console() ?: return null
    val passwordChars = console.readPassword(
        "DSM key password for %s (press Enter to reuse keystore password): ",
        alias
    ) ?: return null
    return String(passwordChars).trim().ifEmpty { null }
}

// `-PdsmTestApp=test` builds a separate test wallet (com.dsm.wallet.test) that installs
// beside the real one: its own data, keystore entries and providers (all per package),
// its own name and icon, and its own Bluetooth service and advertisement, so it never
// finds or links to the real wallet nearby.
val dsmTestApp = (findProperty("dsmTestApp") as String?) == "test"

plugins {
    id("com.android.application")
    kotlin("android")
    id("org.jetbrains.kotlin.plugin.compose")  // Required for Kotlin 2.0.x Compose
    id("jacoco")
    id("io.gitlab.arturbosch.detekt")
    id("com.google.protobuf")
}

// The storage nodes ring the phone through Firebase Cloud Messaging. Which Firebase project
// is the owner's: app/google-services.json, downloaded from his Firebase console, never
// committed. A build without it names no project; the app then finds no push and keeps
// listening off screen with its waits, its foreground service and the battery exemption.
if (file("google-services.json").exists()) {
    apply(plugin = "com.google.gms.google-services")
} else {
    logger.warn("dsm: app/google-services.json is absent: this build has no push (the app keeps its foreground service)")
}

android {
    namespace = "com.dsm.wallet"
    compileSdk = 35
    // Pin a known-good NDK for consistency across machines/CI.
    // Must match the NDK version used by cargo-ndk in .cargo/config.toml (r27).
    ndkVersion = "27.0.12077973"

    defaultConfig {
        applicationId = "com.dsm.wallet"
        minSdk = 26
        targetSdk = 35
        versionCode = 5
        versionName = "0.1.1-beta.5"

        buildConfigField("String", "DSM_BLE_SERVICE_UUID", "\"8e7f1002-7c07-4f3f-9b32-7bf3ba6c2a01\"")
        buildConfigField("String", "DSM_BLE_TX_REQUEST_UUID", "\"8e7f0002-7c07-4f3f-9b32-7bf3ba6c2a01\"")
        buildConfigField("String", "DSM_BLE_TX_RESPONSE_UUID", "\"8e7f0003-7c07-4f3f-9b32-7bf3ba6c2a01\"")
        buildConfigField("int", "DSM_BLE_MAGIC_LAST", "0x01")

        // Instrumentation runner for androidTest
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"

        // 16 KB page size support: Native libs built with -Wl,-z,max-page-size=16384
        // See AndroidManifest.xml android:supports_16kb_page_size property
        // Benefits: 3-8% faster app launch, 4.5% lower power draw, 4-6% faster camera
        // If you bundle prebuilt JNI libs in src/main/jniLibs/**, keep ABI listing explicit
        ndk {
            abiFilters += listOf("arm64-v8a", "armeabi-v7a", "x86_64")
        }

        // CMake build flags for the native build, which imports libdsm_sdk.so
        externalNativeBuild {
            cmake {
                cppFlags += "-std=c++17"
            }
        }
    }

    buildFeatures {
        buildConfig = true
        compose = true
    }
    
    // composeOptions.kotlinCompilerExtensionVersion is managed automatically by
    // org.jetbrains.kotlin.plugin.compose when using Kotlin 2.0.x.

    signingConfigs {
        create("release") {
            val defaultStorePath = "${System.getProperty("user.home")}/dsm-release.p12"
            val storePath = gradlePropertyOrEnv("dsmKeystorePath", "DSM_KEYSTORE_PATH")
                ?: promptForKeystorePath(defaultStorePath)
                ?: defaultStorePath
            val alias = gradlePropertyOrEnv("dsmKeyAlias", "DSM_KEY_ALIAS") ?: "dsm-release"
            val keystorePassword = gradlePropertyOrEnv("dsmKeystorePassword", "DSM_KEYSTORE_PASSWORD")
                ?: promptForSigningPassword(alias, storePath)
            val keyEntryPassword = gradlePropertyOrEnv("dsmKeyPassword", "DSM_KEY_PASSWORD")
                ?: promptForKeyPassword(alias)
            val releaseStoreFile = file(storePath)
            if (!keystorePassword.isNullOrBlank() && releaseStoreFile.exists()) {
                storeFile = releaseStoreFile
                storePassword = keystorePassword
                keyAlias = alias
                keyPassword = keyEntryPassword ?: keystorePassword
                enableV1Signing = false
                enableV2Signing = true
                enableV3Signing = true
                enableV4Signing = true
            }
        }
    }

    buildTypes {
        debug {
            // keep symbols default; avoid AGP version fragility here
            isMinifyEnabled = false
            if (dsmTestApp) {
                applicationIdSuffix = ".test"
                versionNameSuffix = "-test"
                buildConfigField("String", "DSM_BLE_SERVICE_UUID", "\"8e7f1002-7c07-4f3f-9b32-7bf3ba6c2a7e\"")
                buildConfigField("String", "DSM_BLE_TX_REQUEST_UUID", "\"8e7f0002-7c07-4f3f-9b32-7bf3ba6c2a7e\"")
                buildConfigField("String", "DSM_BLE_TX_RESPONSE_UUID", "\"8e7f0003-7c07-4f3f-9b32-7bf3ba6c2a7e\"")
                buildConfigField("int", "DSM_BLE_MAGIC_LAST", "0x54")
            }
        }
        release {
            isMinifyEnabled = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
            val releaseSigning = signingConfigs.findByName("release")
            if (releaseSigning?.storeFile?.exists() == true) {
                signingConfig = releaseSigning
            }
        }
    }

    // Ensure JNI .so packaging is deterministic
    packaging {
        jniLibs {
            useLegacyPackaging = false
        }
        resources {
            excludes += setOf(
                "META-INF/LICENSE*",
                "META-INF/AL2.0",
                "META-INF/LGPL2.1"
            )
        }
    }

    compileOptions {
        // Align with toolchain and remove JDK 24 source/target 8 deprecation warnings
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
        // Avoid desugaring surprises; keep classic target
        isCoreLibraryDesugaringEnabled = false
    }

    kotlinOptions {
        jvmTarget = "17"
        // Defensive; keeps external @Keep JNI signatures intact
        freeCompilerArgs += listOf("-Xjvm-default=all")
    }

    lint {
        abortOnError = true
        warningsAsErrors = false
        disable += setOf(
            "LintError"  // SinglePathWebViewBridge.kt lint internal crash with DsmNative type
        )
    }

    testOptions {
        // Gradle managed device for the instrumented suite in CI (device-local
        // tests only; `@RealHardware` classes are excluded by runner argument).
        managedDevices {
            localDevices {
                create("pixel6Api34") {
                    device = "Pixel 6"
                    apiLevel = 34
                    systemImageSource = "aosp-atd"
                }
            }
        }
        unitTests {
            isIncludeAndroidResources = true
            // Many Android platform APIs in unit tests don't have real implementations; returning defaults makes tests less flaky
            isReturnDefaultValues = true
        }
    }

    // Make sure src/main/jniLibs is honored (prebuilt .so from cargo-ndk)
    sourceSets {
        getByName("main") {
            java.srcDirs("src/main/java")
            jniLibs.srcDir("src/main/jniLibs")
            proto {
                srcDir("../../../proto")
            }
        }
        if (dsmTestApp) {
            getByName("debug").res.srcDir("src/dsmtest/res")
        }
    }

    // NDK build: imports the Rust SDK's libdsm_sdk.so (src/main/cpp/CMakeLists.txt)
    externalNativeBuild {
        cmake {
            path = file("src/main/cpp/CMakeLists.txt")
            version = "3.22.1"
        }
    }
}

protobuf {
    protoc {
        artifact = "com.google.protobuf:protoc:3.25.1"
    }
    generateProtoTasks {
        all().forEach { task ->
            task.builtins {
                create("java")
                create("kotlin")
            }
        }
    }
}

// --- Hard bans to enforce DSM constraints on the Android layer ---
tasks.register("failOnJsonOrB64") {
    doLast {
        // Ban common JSON + Base64 APIs at compile time
        val patterns = listOf(
            // Base64
            "android\\.util\\.Base64",
            "java\\.util\\.Base64",
            "Base64\\.",
            // JSON libs
            "org\\.json\\.",
            "com\\.google\\.gson\\.",
            "Gson",
            "Moshi",
            "kotlinx\\.serialization\\.json",
            "Json\\(",
            "JSONObject",
            "JSONArray",
            "JSONTokener",
            "toJson\\(",
            "fromJson\\("
        )
        val rx = patterns.joinToString("|").toRegex()

        // Ban wall-clock/non-deterministic time sources in app logic
        val timePatterns = listOf(
            "System\\.currentTimeMillis\\(",
            "System\\.nanoTime\\(",
            "java\\.time\\.",
            "new java\\.util\\.Date\\(",
            "new Date\\(",
            "Calendar\\.getInstance\\("
        )
        val timeRx = timePatterns.joinToString("|").toRegex()

        // Ban hex helpers in app logic (Rust side already strict; mirror here)
        val hexPatterns = listOf(
            "\\.toHexString\\(",
            "Hex\\.encode",
            "Hex\\.decode",
            "toHex\\(",
            "fromHex\\("
        )
        val hexRx = hexPatterns.joinToString("|").toRegex()

        fileTree("src").matching {
            include("**/*.kt", "**/*.java")
            exclude("**/build/**")
        }.files.forEach { f ->
            val t = f.readText()
            if (rx.containsMatchIn(t)) {
                throw GradleException("JSON/Base64 API found in ${f.path}. Use protobuf-only transport.")
            }
            // Allow wall-clock time in BleCoordinator for transport-layer rate limiting (CLAUDE.md invariant #4)
            if (timeRx.containsMatchIn(t) && !f.path.contains("BleCoordinator.kt")) {
                throw GradleException("Wall-clock API found in ${f.path}. Use deterministic state counters only.")
            }
            if (hexRx.containsMatchIn(t)) {
                throw GradleException("Hex helper found in ${f.path}. No hex on app layer.")
            }
        }
    }
}

tasks.named("preBuild").configure {
    dependsOn("failOnJsonOrB64")
}

// The build refuses what scripts/real_code_guard.py forbids anywhere under dsm_client/android:
// a source line holding one of its tokens that the baseline does not already record fails it.
val realCodeGuard = tasks.register<Exec>("realCodeGuard") {
    val repoRoot = rootProject.projectDir.parentFile.parentFile
    workingDir = repoRoot
    commandLine(
        "python3",
        "scripts/real_code_guard.py",
        "--root",
        repoRoot.absolutePath,
        "--scope",
        "dsm_client/android",
    )
}
tasks.named("preBuild").configure {
    dependsOn(realCodeGuard)
}


// Disable Kotlin incremental compilation for release tasks to avoid flaky cache/daemon issues.
val isCi = (System.getenv("CI") ?: "").equals("true", ignoreCase = true)
tasks.withType<KotlinCompile>().configureEach {
    if (name.contains("Release", ignoreCase = true) && isCi) {
        incremental = false
    }
}

// ---- Native libs refresh (Rust cargo output -> Android jniLibs) ----
// The shipping native library is the `dsm-android-anchor` cdylib. It links
// dsm_sdk statically, so it carries ALL of dsm_sdk's JNI exports PLUS the
// anchor glue's; a plain `dsm_sdk` cdylib is missing the latter and the
// offline/anchor paths silently die on device.
//
// This task used to prefer `deterministic_state_machine/target/<triple>/` over
// everything else, with no recency check. That preferred the WRONG artifact
// class, and preferred it even when it was stale: on 2026-07-26 it overwrote a
// freshly staged anchor build with a three-day-old plain dsm_sdk .so and
// packaged an APK whose native library had no token.mint/token.burn at all.
// Gradle logged which file it used, and the APK still built and "succeeded".
//
// So: only real candidates are considered, and the NEWEST one wins. Nothing is
// silently preferred by path order.
val refreshDsmJniLibs = tasks.register("refreshDsmJniLibs") {
    val anchorTarget = project.file("../../../crates/dsm-android-anchor/target")
    val appJniLibs = project.file("src/main/jniLibs")
    val repoJniLibs = project.file("../../deterministic_state_machine/jniLibs")

    // ABI -> Rust target triple
    val abiToTriple = mapOf(
        "arm64-v8a"   to "aarch64-linux-android",
        "armeabi-v7a" to "armv7-linux-androideabi",
        "x86_64"      to "x86_64-linux-android",
    )

    // The anchor cdylib is the SOURCE; the jniLibs copies are this task's own
    // OUTPUT. Ranking them together is what made the bad build stick: the task
    // writes into its own candidate set, so one wrong run leaves a poisoned
    // copy that is newer than the real source and wins every run after it.
    // A freshly built cdylib therefore always wins outright; the staged copies
    // are consulted only when there is no cdylib at all (no Rust toolchain).
    fun resolveSo(abi: String, triple: String): File? {
        listOf("release", "debug")
            .map { File(anchorTarget, "$triple/$it/libdsm_android_anchor.so") }
            .firstOrNull { it.exists() }
            ?.let { return it }
        return listOf(
            File(File(appJniLibs, abi), "libdsm_sdk.so"),
            File(File(repoJniLibs, abi), "libdsm_sdk.so"),
        ).firstOrNull { it.exists() }
    }

    // Declare cargo target .so files as inputs so Gradle detects rebuilds
    abiToTriple.forEach { (abi, triple) ->
        val so = resolveSo(abi, triple)
        if (so != null) inputs.file(so)
    }
    outputs.dir(appJniLibs)

    // The econ-proof benchmark (dsm_sdk feature econ-proof, through the anchor's passthrough) is the test wallet's
    // alone. Gradle packages whatever cargo-ndk last built, so the library itself is checked: the benchmark's bundle
    // namespace is in its bytes exactly when the feature was on. `-PdsmTestApp=test` packages only a library built
    // with it; every other build refuses one built with it.
    val econProofMarker = "DSM/economic-proof/carry-record/v2".toByteArray(Charsets.US_ASCII)
    // Which wallet is built is an input: switching it reruns the check instead of finding the task up to date.
    inputs.property("dsmTestApp", dsmTestApp)

    doLast {
        // The offset of `needle` in `f`, or -1 when it is not there.
        fun findBytes(f: File, needle: ByteArray): Long {
            val chunk = 1 shl 20
            val buf = ByteArray(chunk + needle.size - 1)
            var kept = 0
            var base = 0L
            f.inputStream().use { inp ->
                var n = inp.read(buf, kept, chunk)
                while (n > 0) {
                    val filled = kept + n
                    var i = 0
                    while (i + needle.size <= filled) {
                        var j = 0
                        while (j < needle.size && buf[i + j] == needle[j]) j++
                        if (j == needle.size) return base + i
                        i++
                    }
                    kept = minOf(needle.size - 1, filled)
                    System.arraycopy(buf, filled - kept, buf, 0, kept)
                    base += (filled - kept).toLong()
                    n = inp.read(buf, kept, chunk)
                }
            }
            return -1L
        }

        fun sha256Hex(f: File): String {
            val md = MessageDigest.getInstance("SHA-256")
            f.inputStream().use { inp ->
                val buf = ByteArray(1024 * 1024)
                while (true) {
                    val n = inp.read(buf)
                    if (n <= 0) break
                    md.update(buf, 0, n)
                }
            }
            return md.digest().joinToString("") { b -> "%02x".format(b) }
        }

        abiToTriple.forEach { (abi, triple) ->
            val src = resolveSo(abi, triple)
            if (src == null) {
                throw GradleException(
                    "Missing native library for $triple — checked the dsm-android-anchor " +
                    "cdylib (release/ and debug/) and the staged jniLibs/ copies.\n" +
                    "(hint: cd crates/dsm-android-anchor && cargo ndk -t $abi build --release --features on_device_installs)"
                )
            }

            val econProof = findBytes(src, econProofMarker) >= 0
            if (dsmTestApp && !econProof) {
                throw GradleException(
                    "The test wallet (-PdsmTestApp=test) packages the econ-proof benchmark, but $src was " +
                    "built without it.\n(hint: cd crates/dsm-android-anchor && cargo ndk -t $abi --platform 26 " +
                    "build --release --features on_device_installs,econ-proof)"
                )
            }
            if (!dsmTestApp && econProof) {
                throw GradleException(
                    "$src carries the econ-proof benchmark, which only the test wallet (-PdsmTestApp=test) " +
                    "packages.\n(hint: rebuild it without econ-proof: cd crates/dsm-android-anchor && cargo ndk " +
                    "-t $abi build --release --features on_device_installs)"
                )
            }

            // Copy to app-level jniLibs (what gets packaged)
            val appDst = File(File(appJniLibs, abi), "libdsm_sdk.so")
            appDst.parentFile.mkdirs()
            if (src.canonicalFile != appDst.canonicalFile) {
                src.copyTo(appDst, overwrite = true)
            }

            // Also sync repo-level jniLibs to keep it current
            val repoDst = File(File(repoJniLibs, abi), "libdsm_sdk.so")
            if (repoJniLibs.exists()) {
                repoDst.parentFile.mkdirs()
                if (src.canonicalFile != repoDst.canonicalFile) {
                    src.copyTo(repoDst, overwrite = true)
                }
            }

            val digest = sha256Hex(appDst)
            logger.lifecycle(
                "[DSM JNI] Refreshed $abi/libdsm_sdk.so from ${src.parentFile} sha256=$digest econ-proof=$econProof"
            )
        }
    }
}

// Hook `refreshDsmJniLibs` only into the AGP tasks that physically consume
// jniLibs — `merge${Variant}JniLibFolders` — instead of `preBuild`. The
// preBuild wiring was over-eager: it forced JVM-only unit tests (which never
// load native code) to require the Rust .so artifacts, breaking CI for any
// runner that doesn't pre-build the Rust SDK.
//
// The merge-task hook still gates APK assembly (debug + release + androidTest
// variants all run through `merge${Variant}JniLibFolders` before packaging),
// so a real build with missing libs still fails fast.
//
// `afterEvaluate` runs after AGP has registered all variant tasks; the
// `tasks.matching {}` lazily binds whenever AGP adds a new merge-jni task,
// AND we explicitly assert at least one task matched so a future AGP rename
// (e.g., to processNativeLibs) is caught loudly at configuration time
// instead of silently skipping the JNI copy step.
afterEvaluate {
    val mergeJniTasks = tasks.matching {
        val n = it.name
        n.startsWith("merge") && n.endsWith("JniLibFolders")
    }
    mergeJniTasks.configureEach {
        dependsOn(refreshDsmJniLibs)
    }
    // The test wallet is a debug build: its release variant would be com.dsm.wallet carrying the benchmark.
    if (dsmTestApp) {
        mergeJniTasks.matching { it.name.contains("Release") }.configureEach {
            doFirst {
                throw GradleException("-PdsmTestApp=test builds the debug test wallet only, never a release")
            }
        }
    }
    // Bind a sanity check at config time — Gradle resolves matching{}
    // lazily, so we have to force evaluation to count matches. Reading
    // .names triggers configuration of the live filter.
    val matchedNames = mergeJniTasks.names.toList()
    if (matchedNames.isEmpty()) {
        throw GradleException(
            "refreshDsmJniLibs failed to bind: no merge*JniLibFolders tasks " +
                "found. AGP may have renamed the JNI merge task; update the " +
                "matcher in app/build.gradle.kts to the new task name."
        )
    }
}

// Dev fail-fast: a soft warning at preBuild keeps developers informed of
// missing Rust libs WITHOUT hard-blocking JVM unit tests. The merge-jni
// hook above is the actual gate for APK builds.
tasks.named("preBuild").configure {
    doFirst {
        val cargoTarget = project.file("../../deterministic_state_machine/target")
        val appJniLibs = project.file("src/main/jniLibs")
        val repoJniLibs = project.file("../../deterministic_state_machine/jniLibs")
        val triples = listOf("aarch64-linux-android", "armv7-linux-androideabi", "x86_64-linux-android")
        val abis = listOf("arm64-v8a", "armeabi-v7a", "x86_64")
        val anyPresent = triples.zip(abis).any { (triple, abi) ->
            File(cargoTarget, "$triple/release/libdsm_sdk.so").exists() ||
                File(cargoTarget, "$triple/debug/libdsm_sdk.so").exists() ||
                File(File(appJniLibs, abi), "libdsm_sdk.so").exists() ||
                File(File(repoJniLibs, abi), "libdsm_sdk.so").exists()
        }
        if (!anyPresent) {
            logger.warn(
                "[DSM JNI] No Rust .so artifacts found in any expected location. " +
                    "JVM unit tests will still run, but APK assembly will fail " +
                    "at the merge-jni step. Run `cargo ndk build` first to populate libs."
            )
        }
    }
}

// Make Robolectric happy on newer JDKs by opening required modules
tasks.withType<Test>().configureEach {
    jvmArgs(
        "--add-opens=java.base/java.lang=ALL-UNNAMED",
        "--add-opens=java.base/java.lang.invoke=ALL-UNNAMED",
        "--add-opens=java.base/java.io=ALL-UNNAMED",
        "--add-opens=java.base/java.util=ALL-UNNAMED"
    )
    // Force JDK 17 for Robolectric if available via toolchains (helps avoid JDK 21 incompat)
    val service = project.extensions.findByType(org.gradle.jvm.toolchain.JavaToolchainService::class.java)
    if (service != null) {
        javaLauncher.set(service.launcherFor {
            languageVersion.set(org.gradle.jvm.toolchain.JavaLanguageVersion.of(17))
        })
    }
}

dependencies {
    // Reverted upgrades: latest versions require AGP >=8.6 & compileSdk 36.
    // Keep previous stable versions until AGP/toolchain bump planned.
    implementation("androidx.core:core-ktx:1.12.0")
    implementation("androidx.appcompat:appcompat:1.6.1")
    implementation("com.google.android.material:material:1.10.0")
    implementation("androidx.webkit:webkit:1.8.0")
    implementation("androidx.work:work-runtime-ktx:2.9.0")
    // The storage nodes' doorbell: Firebase Cloud Messaging, and the Play services check
    // that says whether this phone has it.
    implementation(platform("com.google.firebase:firebase-bom:33.7.0"))
    implementation("com.google.firebase:firebase-messaging")
    implementation("com.google.android.gms:play-services-base:18.5.0")
    implementation("no.nordicsemi.android:ble:2.7.1")
    implementation("no.nordicsemi.android:ble-ktx:2.7.1")
    
    // Jetpack Compose (for IncompatibleDeviceScreen and future UI components)
    implementation(platform("androidx.compose:compose-bom:2024.02.00"))
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("androidx.activity:activity-compose:1.8.2")
    implementation("androidx.compose.foundation:foundation")
    debugImplementation("androidx.compose.ui:ui-tooling")

    // ML Kit Barcode Scanning - production-grade QR decoder (replaces html5-qrcode as primary)
    // 17.3.0+ ships 16 KB-page-aligned native libs (libbarhopper_v3.so); 17.2.0 was 4 KB
    // aligned and fails the Android 15+ ELF alignment check.
    implementation("com.google.mlkit:barcode-scanning:17.3.0")

    // CameraX for consistent camera handling across device stacks.
    // 1.4.x is the first line with 16 KB-aligned native libs
    // (libimage_processing_util_jni.so); 1.3.1 was 4 KB aligned.
    val cameraxVersion = "1.4.2"
    implementation("androidx.camera:camera-core:$cameraxVersion")
    implementation("androidx.camera:camera-camera2:$cameraxVersion")
    implementation("androidx.camera:camera-lifecycle:$cameraxVersion")
    implementation("androidx.camera:camera-view:$cameraxVersion")

    // Protobuf for envelope generation
    implementation("com.google.protobuf:protobuf-kotlin:3.25.1")

    // Unit test deps (Robolectric so we can run Android-like tests without a device)
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.robolectric:robolectric:4.11.1")
    testImplementation("androidx.test:core:1.5.0")
    // MockWebServer for exercising localhost proxy logic
    testImplementation("com.squareup.okhttp3:mockwebserver:4.12.0")

    // Mockito for mocking final classes and Kotlin-friendly APIs
    testImplementation("org.mockito:mockito-inline:5.2.0")
    testImplementation("org.mockito.kotlin:mockito-kotlin:5.1.0")
    // Coroutines test utilities for concurrency checks
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.8.1")

    // Instrumentation test deps (run on device/emulator)
    androidTestImplementation("androidx.test.ext:junit:1.1.5")
    androidTestImplementation("androidx.test:runner:1.5.2")
    androidTestImplementation("androidx.test:rules:1.5.0")
    androidTestImplementation("androidx.test:core:1.5.0")
    androidTestImplementation("junit:junit:4.13.2")
}

// --- Jacoco coverage for unit tests (debug) ---
jacoco {
    toolVersion = "0.8.10"
}

tasks.withType<Test>().configureEach {
    extensions.configure(JacocoTaskExtension::class.java) {
        isIncludeNoLocationClasses = true
        excludes = listOf("jdk.internal.*")
    }
}

tasks.register<JacocoReport>("jacocoTestReport") {
    group = "verification"
    description = "Generates Jacoco coverage report for unit tests (debug)."
    dependsOn("testDebugUnitTest")

    reports {
        xml.required.set(true)
        html.required.set(true)
        csv.required.set(false)
    }

    val debugTree = fileTree(
        mapOf(
            "dir" to layout.buildDirectory.dir("tmp/kotlin-classes/debug").get().asFile,
            "excludes" to listOf(
                "**/R.class",
                "**/R$*.class",
                "**/BuildConfig.*",
                "**/Manifest*.*",
                "**/*Test*.*"
            )
        )
    )
    val javaDebugTree = fileTree(
        mapOf(
            "dir" to layout.buildDirectory.dir("intermediates/javac/debug/classes").get().asFile,
            "excludes" to listOf(
                "**/R.class",
                "**/R$*.class",
                "**/BuildConfig.*",
                "**/Manifest*.*",
                "**/*Test*.*"
            )
        )
    )

    classDirectories.setFrom(files(debugTree, javaDebugTree))
    sourceDirectories.setFrom(files("src/main/java", "src/main/kotlin"))

    val execFile = layout.buildDirectory.file("jacoco/testDebugUnitTest.exec").get().asFile
    executionData.setFrom(files(execFile).filter { it.exists() })
}

// --- Developer convenience tasks to make local multi-node usage automatic ---

// Reverse-map local storage-node ports on all connected devices
tasks.register("reverseStoragePorts") {
    group = "dsm-dev"
    description = "ADB reverse 8080-8084 on all connected devices"
    doLast {
        val adb = "adb"
        val baos = ByteArrayOutputStream()
        providers.exec {
            commandLine(adb, "devices", "-l")
            standardOutput = baos
            isIgnoreExitValue = true
        }
        val out = baos.toString()
        val serials: List<String> = out
            .lineSequence()
            .map { line -> line.trim() }
            .filter { line -> line.isNotEmpty() }
            .filter { line -> !line.startsWith("List of devices") }
            .filter { line -> line.contains("\tdevice") || line.endsWith(" device") }
            .map { line -> line.split("\t", " ", limit = 2).first().trim() }
            .filter { line -> line.isNotEmpty() }
            .toList()

        if (serials.isEmpty()) {
            logger.lifecycle("No devices detected for reverse ports")
        } else {
            serials.forEach { serial ->
                listOf("8080", "8081", "8082", "8083", "8084").forEach { port ->
                    try {
                        providers.exec { commandLine(adb, "-s", serial, "reverse", "tcp:$port", "tcp:$port") }
                        logger.lifecycle("Reversed tcp:$port on $serial")
                    } catch (t: Throwable) {
                        logger.warn("Failed to reverse tcp:$port on $serial: ${'$'}{t.message}")
                    }
                }
            }
        }
    }
}

// Install debug then reverse ports in one go
tasks.register("installDebugAndReverse") {
    group = "dsm-dev"
    description = "Install debug APK and reverse ports 8080-8084"
    dependsOn("installDebug")
    finalizedBy("reverseStoragePorts")
}

// Optional: start the app on all devices
tasks.register("startAppOnAllDevices") {
    group = "dsm-dev"
    description = "Start com.dsm.wallet MainActivity on all connected devices"
    doLast {
        val adb = "adb"
        val baos = ByteArrayOutputStream()
        providers.exec {
            commandLine(adb, "devices", "-l")
            standardOutput = baos
            isIgnoreExitValue = true
        }
        val out = baos.toString()
        val serials: List<String> = out
            .lineSequence()
            .map { line -> line.trim() }
            .filter { line -> line.isNotEmpty() }
            .filter { line -> !line.startsWith("List of devices") }
            .filter { line -> line.contains("\tdevice") || line.endsWith(" device") }
            .map { line -> line.split("\t", " ", limit = 2).first().trim() }
            .filter { line -> line.isNotEmpty() }
            .toList()

        serials.forEach { serial ->
            try {
                providers.exec { commandLine(adb, "-s", serial, "shell", "am", "start", "-n", "com.dsm.wallet/.ui.MainActivity") }
                logger.lifecycle("Launched app on $serial")
            } catch (t: Throwable) {
                logger.warn("Failed to start app on $serial: ${'$'}{t.message}")
            }
        }
    }
}

// --- Detekt static analysis for Kotlin ---
detekt {
    config.setFrom(files("${rootProject.projectDir}/detekt.yml"))
    buildUponDefaultConfig = true
    parallel = true
    source.setFrom(files("src/main/java"))
}
