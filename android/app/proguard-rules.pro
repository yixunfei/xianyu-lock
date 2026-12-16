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

# Rust calls this exact callback by JNI name/signature. Neither the callback
# class nor the native entrypoint may be renamed in a minified release.
-keep class app.vocabulary.cipher_vault_toolbox.SecureCommunicationAndroidDeviceKeyStore { *; }
-keep class app.vocabulary.cipher_vault_toolbox.SecureCommunicationDeviceKeyNative { *; }
-keep class app.vocabulary.cipher_vault_toolbox.PasswordVaultRollbackAnchorPlugin { *; }
-keep class app.vocabulary.cipher_vault_toolbox.SecureCommunicationCheckpointNative { *; }
-keep class app.vocabulary.cipher_vault_toolbox.SecureCommunicationEncryptedStoreNative { *; }
