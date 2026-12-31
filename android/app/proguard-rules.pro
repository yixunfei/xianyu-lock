# Flutter / embedding keep rules. R8 full mode is enabled in release builds
# (isMinifyEnabled + isShrinkResources) to strip and obfuscate the Android/Kotlin
# layer; the Flutter engine and plugin registrant must be preserved.
-keep class io.flutter.app.** { *; }
-keep class io.flutter.plugin.** { *; }
-keep class io.flutter.util.** { *; }
-keep class io.flutter.view.** { *; }
-keep class io.flutter.** { *; }
-keep class io.flutter.plugins.** { *; }
-keep class io.flutter.embedding.** { *; }

# Keep annotations and signatures used via reflection by some plugins.
-keepattributes *Annotation*
-keepattributes Signature
-keepattributes InnerClasses

# Suppress warnings for optional/desugared references.
-dontwarn io.flutter.embedding.**

# These plugin classes log file metadata, storage namespaces, or entry names.
# Scope removal to release builds and these classes. R8 9.5.29 strips the
# two-argument Log calls here, but retains Log.e(tag, message, throwable).
# Exception messages and traces can still contain paths or entry names.
-maximumremovedandroidloglevel 6 class com.mr.flutter.plugin.filepicker.FileUtils* { *; }
-maximumremovedandroidloglevel 6 class com.it_nomads.fluttersecurestorage.FlutterSecureStorage { *; }
-maximumremovedandroidloglevel 6 class com.it_nomads.fluttersecurestorage.FlutterSecureStorageConfig { *; }
-maximumremovedandroidloglevel 6 class com.it_nomads.fluttersecurestorage.MigrationBackup { *; }
-maximumremovedandroidloglevel 6 class com.it_nomads.fluttersecurestorage.ciphers.LegacyNamespaceKeyRecovery { *; }

# Rust calls this exact callback by JNI name/signature. Neither the callback
# class nor the native entrypoint may be renamed in a minified release.
-keep class app.vocabulary.cipher_vault_toolbox.SecureCommunicationAndroidDeviceKeyStore { *; }
-keep class app.vocabulary.cipher_vault_toolbox.SecureCommunicationDeviceKeyNative { *; }
-keep class app.vocabulary.cipher_vault_toolbox.PasswordVaultRollbackAnchorPlugin { *; }
-keep class app.vocabulary.cipher_vault_toolbox.SecureCommunicationCheckpointNative { *; }
-keep class app.vocabulary.cipher_vault_toolbox.SecureCommunicationEncryptedStoreNative { *; }
