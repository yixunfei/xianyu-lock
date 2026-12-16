import Flutter

enum RunnerSecurityPluginRegistry {
  private static let secureKeyboardSignalPlugin = SecureKeyboardSignalPlugin()

  static func register(
    with registry: FlutterPluginRegistry,
    checkpointStore: PasswordVaultRollbackAnchorStore
  ) {
    registry.registerRunnerPlugin("PasswordDerivationBiometricPlugin") {
      PasswordDerivationBiometricPlugin.register(with: $0)
    }
    registry.registerRunnerPlugin("SecureSecretInputPlugin") {
      SecureSecretInputPlugin.register(with: $0)
    }
    registry.registerRunnerPlugin("SecureCommunicationPlatformSecurityPlugin") {
      SecureCommunicationPlatformSecurityPlugin.register(
        with: $0,
        checkpointStore: checkpointStore
      )
    }
    registry.registerRunnerPlugin("PasswordVaultBiometricBindingPlugin") {
      PasswordVaultBiometricBindingPlugin.register(with: $0)
    }
    registry.registerRunnerPlugin("SecureKeyboardSignalPlugin") {
      secureKeyboardSignalPlugin.register(binaryMessenger: $0.messenger())
    }
  }
}

extension FlutterPluginRegistry {
  // A missing registrar leaves just that channel unavailable. Other host
  // protections still need to register independently.
  func registerRunnerPlugin(
    _ name: String,
    install: (FlutterPluginRegistrar) -> Void
  ) {
    guard let pluginRegistrar = registrar(forPlugin: name) else { return }
    install(pluginRegistrar)
  }
}
