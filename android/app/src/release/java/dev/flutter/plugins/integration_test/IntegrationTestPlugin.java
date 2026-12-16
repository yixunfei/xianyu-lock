package dev.flutter.plugins.integration_test;

import androidx.annotation.NonNull;

import io.flutter.embedding.engine.plugins.FlutterPlugin;

/**
 * Release-only inert replacement for Flutter's integration-test plugin.
 *
 * Flutter 3.44.1 still emits the dev-only plugin into the shared generated
 * registrant while its Gradle plugin correctly removes the implementation
 * from the release classpath. Keeping this shim in the release source set
 * makes that generated reference inert without shipping test channels or
 * adding the real integration-test implementation to production builds.
 */
public final class IntegrationTestPlugin implements FlutterPlugin {
    @Override
    public void onAttachedToEngine(@NonNull FlutterPluginBinding binding) {
        // Integration-test functionality is intentionally absent in release.
    }

    @Override
    public void onDetachedFromEngine(@NonNull FlutterPluginBinding binding) {
        // No release resources or channels are registered.
    }
}
