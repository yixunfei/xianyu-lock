import org.gradle.api.GradleException
import com.android.build.api.artifact.SingleArtifact
import com.android.build.api.variant.FilterConfiguration
import com.flutter.gradle.FlutterPluginConstants
import com.flutter.gradle.tasks.CopyFlutterJniLibsTask
import java.util.Properties
import java.io.FileInputStream
import java.nio.file.Path
import java.util.zip.ZipFile

plugins {
    id("com.android.application")
    // The Flutter Gradle Plugin must be applied after the Android and Kotlin Gradle plugins.
    id("dev.flutter.flutter-gradle-plugin")
}

// A failed native-assets hook can leave a Flutter intermediate directory
// containing only the engine. Every application ABI also needs the Rust core.
tasks.withType<CopyFlutterJniLibsTask>().configureEach {
    doLast {
        if (intermediateDir.isPresent) {
            for (platform in targetPlatforms.get()) {
                val abi = FlutterPluginConstants.PLATFORM_ARCH_MAP.getValue(platform)
                val core = destinationDir.file("$abi/libcipher_vault_crypto_core.so").get().asFile
                check(core.isFile && core.length() > 0) { "Missing Rust core for $abi: $core" }
            }
        }
    }
}

val releaseKeystoreProperties = Properties()
val releaseKeystorePropertiesFile = rootProject.file("key.properties")
if (releaseKeystorePropertiesFile.exists()) {
    releaseKeystorePropertiesFile.inputStream().use { releaseKeystoreProperties.load(it) }
	//keystoreProperties.load(FileInputStream(keystorePropertiesFile))
}

fun releaseSigningValue(propertyName: String, environmentName: String): String? {
    val propertyValue = releaseKeystoreProperties.getProperty(propertyName)?.trim()
    if (!propertyValue.isNullOrEmpty()) {
        return propertyValue
    }
    return System.getenv(environmentName)?.trim()?.takeIf { it.isNotEmpty() }
}

fun isAndroidReleaseTask(): Boolean {
    return gradle.startParameter.taskNames.any { taskName ->
        val normalized = taskName.lowercase()
        normalized == "build" ||
            normalized.endsWith(":build") ||
            (
                normalized.contains("release") &&
                    listOf("assemble", "bundle", "package", "publish", "install").any {
                        normalized.contains(it)
                    }
                )
    }
}

val releaseStoreFilePath = releaseSigningValue("storeFile", "CVT_ANDROID_KEYSTORE")
val releaseStorePassword = releaseSigningValue("storePassword", "CVT_ANDROID_KEYSTORE_PASSWORD")
val releaseKeyAlias = releaseSigningValue("keyAlias", "CVT_ANDROID_KEY_ALIAS")
val releaseKeyPassword = releaseSigningValue("keyPassword", "CVT_ANDROID_KEY_PASSWORD")
val releaseStoreFile = releaseStoreFilePath?.let { rootProject.file(it) }
val releaseSigningProblems = buildList {
    if (releaseStoreFilePath.isNullOrEmpty()) add("storeFile/CVT_ANDROID_KEYSTORE")
    if (releaseStorePassword.isNullOrEmpty()) add("storePassword/CVT_ANDROID_KEYSTORE_PASSWORD")
    if (releaseKeyAlias.isNullOrEmpty()) add("keyAlias/CVT_ANDROID_KEY_ALIAS")
    if (releaseKeyPassword.isNullOrEmpty()) add("keyPassword/CVT_ANDROID_KEY_PASSWORD")
    if (releaseStoreFilePath?.isNotEmpty() == true && releaseStoreFile?.isFile != true) {
        add("storeFile path not found: $releaseStoreFilePath")
    }
}
val releaseSigningConfigured = releaseSigningProblems.isEmpty()

// Flutter integration tests uninstall their APK at teardown. Keep this suite
// in a separate Android UID so the installed application's data and keys survive.
val integrationTestTarget = providers.gradleProperty("target").orNull?.let {
    val target = Path.of(it)
    val repository = rootProject.projectDir.parentFile.toPath()
    val absolute = (if (target.isAbsolute) target else repository.resolve(target)).normalize()
    absolute.takeIf { it.parent == repository.resolve("integration_test").normalize() }?.fileName?.toString()
}
val secureCommunicationIntegrationTarget =
    integrationTestTarget == "secure_communication_android_runtime_gate_test.dart"
val interactionIntegrationTarget = integrationTestTarget in setOf(
    "fingerprint_mapping_test.dart",
    "recovery_transfer_test.dart",
    "content_paste_platform_test.dart",
    "android_memory_vault_test.dart",
    "controlled_picker_cancel_platform_test.dart",
    "file_crypto_android_source_access_test.dart",
)
val secureCommunicationInstrumentation = providers.gradleProperty(
    "android.testInstrumentationRunnerArguments.class",
).orNull?.split(',')?.any {
    it.substringBefore('#') in setOf(
        "app.vocabulary.cipher_vault_toolbox.AttachmentSourceLifecycleTest",
        "app.vocabulary.cipher_vault_toolbox.SecureCommunicationPairingTest",
        "app.vocabulary.cipher_vault_toolbox.SecureCommunicationRevealTest",
        "app.vocabulary.cipher_vault_toolbox.SecureCommunicationStoreFilesTest",
    )
} == true
val outputSourceInstrumentation =
    providers.gradleProperty("cvtOutputSourceTest").orNull == "true" ||
        providers.gradleProperty("android.testInstrumentationRunnerArguments.class")
            .orNull?.substringBefore('#') == "app.vocabulary.cipher_vault_toolbox.SavedOutputSourceDeviceTest"
val secureCommunicationRuntimeTest =
    providers.gradleProperty("cvtCommunicationRuntimeTest").orNull == "true"

if (isAndroidReleaseTask() && !releaseSigningConfigured) {
    throw GradleException(
        "Android release signing is required. Configure android/key.properties " +
            "(storeFile, storePassword, keyAlias, keyPassword) or environment variables " +
            "CVT_ANDROID_KEYSTORE, CVT_ANDROID_KEYSTORE_PASSWORD, CVT_ANDROID_KEY_ALIAS, " +
            "CVT_ANDROID_KEY_PASSWORD. Missing: ${releaseSigningProblems.joinToString(", ")}"
    )
}

val flutterTargetAbis = (providers.gradleProperty("target-platform").orNull?.split(',')
    ?: FlutterPluginConstants.DEFAULT_PLATFORMS)
    .map { FlutterPluginConstants.PLATFORM_ARCH_MAP.getValue(it) }.toSet()

android {
    namespace = "app.vocabulary.cipher_vault_toolbox"
    compileSdk = flutter.compileSdkVersion
    ndkVersion = flutter.ndkVersion

    // Flutter defaults to all supported ABIs even for a single-platform APK.
    // Plugin and CMake libraries alone make Android accept an APK without an
    // engine for that device. Splits already have their own ABI selection.
    if (!splits.abi.isEnable) {
        defaultConfig.ndk {
            abiFilters.clear()
            abiFilters.addAll(flutterTargetAbis)
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    defaultConfig {
        // TODO: Specify your own unique Application ID (https://developer.android.com/studio/build/application-id.html).
        applicationId = "app.vocabulary.cipher_vault_toolbox"
        // You can update the following values to match your application needs.
        // For more information, see: https://flutter.dev/to/review-gradle-config.
        minSdk = flutter.minSdkVersion
        targetSdk = flutter.targetSdkVersion
        versionCode = flutter.versionCode
        versionName = flutter.versionName
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        testInstrumentationRunnerArguments["disableAnalytics"] = "true"

        externalNativeBuild {
            cmake {
                cppFlags += listOf(
                    "-std=c++20",
                    "-fno-exceptions",
                    "-fno-rtti",
                    "-fstack-protector-strong",
                )
            }
        }
    }

    signingConfigs {
        if (releaseSigningConfigured) {
            create("release") {
                storeFile = releaseStoreFile
                storePassword = releaseStorePassword
                keyAlias = releaseKeyAlias
                keyPassword = releaseKeyPassword
            }
        }
    }

    //signingConfigs {
    //    create("release") {
    //        keyAlias = keystoreProperties["keyAlias"] as String?
    //        keyPassword = keystoreProperties["keyPassword"] as String?
    //        storeFile = keystoreProperties["storeFile"]?.let { file(it) }
    //        storePassword = keystoreProperties["storePassword"] as String?
    //    }
    //}

    buildTypes {
        maybeCreate("profile").apply {
            if (secureCommunicationRuntimeTest) {
                applicationIdSuffix = ".communication_test"
            } else if (interactionIntegrationTarget) {
                applicationIdSuffix = ".interaction_test"
            }
        }
        getByName("debug") {
            if (outputSourceInstrumentation) {
                applicationIdSuffix = ".output_test"
            } else if (secureCommunicationRuntimeTest || secureCommunicationIntegrationTarget || secureCommunicationInstrumentation) {
                applicationIdSuffix = ".communication_test"
            } else if (interactionIntegrationTarget) {
                applicationIdSuffix = ".interaction_test"
            }
        }
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
            //signingConfig = signingConfigs.getByName("release")
            if (releaseSigningConfigured) {
                signingConfig = signingConfigs.getByName("release")
            }
        }
    }

    externalNativeBuild {
        cmake {
            path = file("src/main/cpp/CMakeLists.txt")
        }
    }
}

// Verify the packaged files, including libraries contributed by dependencies.
// Read AGP's current outputs so stale APKs from earlier builds are ignored.
androidComponents.onVariants { variant ->
    val suffix = variant.name.replaceFirstChar { it.uppercase() }
    // The native QR endpoint reports unsupported. A Flutter plugin can add
    // providers and runtime SDKs even when no Dart code imports the plugin.
    variant.runtimeConfiguration.resolutionStrategy.eachDependency {
        val blocked = when (requested.group) {
            "com.google.mlkit", "com.google.android.datatransport" -> true
            "com.google.android.gms" -> requested.name.startsWith("play-services-mlkit-") ||
                requested.name.startsWith("play-services-measurement") ||
                requested.name.startsWith("play-services-analytics")
            "com.google.firebase" -> requested.name.startsWith("firebase-analytics")
            else -> false
        }
        check(!blocked) { "Unexpected scanner or analytics dependency: $requested" }
    }
    val mergedManifest = variant.artifacts.get(SingleArtifact.MERGED_MANIFEST)
    val verifyPrivacy = tasks.register("verify${suffix}AppPrivacy") {
        inputs.file(mergedManifest)
        doLast {
            val manifest = mergedManifest.get().asFile.readText()
            for (entry in listOf(
                "android.permission.CAMERA", "android.hardware.camera",
                "com.google.android.gms.permission.AD_ID", "com.google.mlkit.",
                "com.google.android.datatransport.", "com.google.android.gms.measurement.",
                "com.google.firebase.analytics.",
            )) {
                check(entry !in manifest) { "Unexpected merged manifest entry: $entry" }
            }
        }
    }
    tasks.matching { it.name == "assemble$suffix" || it.name == "bundle$suffix" }
        .configureEach { dependsOn(verifyPrivacy) }

    val apkDir = variant.artifacts.get(SingleArtifact.APK)
    val loader = variant.artifacts.getBuiltArtifactsLoader()
    val targets = flutterTargetAbis
    val required = buildList {
        add("libflutter.so")
        add("libcipher_vault_crypto_core.so")
        add("libcvt_secure_file_transaction.so")
        if (variant.buildType != "debug") add("libapp.so")
    }
    val verify = tasks.register("verify${suffix}ApkNativeLibraries") {
        inputs.dir(apkDir)
        doLast {
            val outputs = checkNotNull(loader.load(apkDir.get())) { "Missing APK output metadata" }
            val covered = mutableSetOf<String>()
            for (output in outputs.elements) {
                val split = output.filters.singleOrNull {
                    it.filterType == FilterConfiguration.FilterType.ABI
                }?.identifier
                val expected = if (split == null) targets else setOf(split)
                ZipFile(output.outputFile).use { apk ->
                    val actual = apk.entries().asSequence().map { it.name }
                        .filter { it.startsWith("lib/") && it.endsWith(".so") }
                        .map { it.substringAfter('/').substringBefore('/') }.toSet()
                    check(actual == expected) { "${apk.name}: expected ABIs $expected, found $actual" }
                    for (abi in actual) {
                        for (library in required) {
                            val path = "lib/$abi/$library"
                            check((apk.getEntry(path)?.size ?: 0L) > 0L) { "${apk.name}: missing $path" }
                        }
                    }
                    covered.addAll(actual)
                }
            }
            check(covered == targets) { "Expected APKs for $targets, found $covered" }
        }
    }
    tasks.matching { it.name == "assemble$suffix" }.configureEach { dependsOn(verify) }
}

kotlin {
    compilerOptions {
        jvmTarget = org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17
    }
}

flutter {
    source = "../.."
}

dependencies {
    constraints {
        debugImplementation("com.google.guava:guava:33.8.0-android")
        // Keep the versions previously selected via the scanner's transitive
        // dependencies, without adding those libraries to a variant on our own.
        implementation("androidx.exifinterface:exifinterface:1.4.2")
        implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.11.0")
    }
    implementation("androidx.appcompat:appcompat:1.8.0")
    implementation("androidx.biometric:biometric:1.1.0")
    debugImplementation("androidx.test:core:1.7.0")
    debugImplementation("androidx.test:runner:1.7.0")
    testImplementation("junit:junit:4.13.2")
    androidTestImplementation("androidx.test.ext:junit:1.3.0")
    androidTestImplementation("androidx.test:runner:1.7.0")
}
