import 'dart:io';

import 'package:flutter/services.dart';
import 'package:path/path.dart' as path;
import 'package:path_provider/path_provider.dart';

final class ToolboxVeraCryptWorkspacePlatformCapabilities {
  const ToolboxVeraCryptWorkspacePlatformCapabilities({
    required this.providerKind,
    required this.rootPath,
    required this.supportsExternalEditing,
    required this.supportsProviderNotifications,
  });

  final String providerKind;
  final String? rootPath;
  final bool supportsExternalEditing;
  final bool supportsProviderNotifications;

  bool get isAvailable => rootPath != null && rootPath!.isNotEmpty;
}

/// Small platform boundary for exposing only app-private staged files.
///
/// No VeraCrypt credential, key material, or container path crosses this
/// channel. Native providers receive a workspace id and display metadata only.
final class ToolboxVeraCryptWorkspacePlatform {
  ToolboxVeraCryptWorkspacePlatform({MethodChannel? channel})
    : _channel = channel ?? const MethodChannel(_channelName);

  static const String _channelName =
      'app.vocabulary.cipher_vault_toolbox/veracrypt_workspace';
  static const int _protocolVersion = 1;

  final MethodChannel _channel;
  Future<ToolboxVeraCryptWorkspacePlatformCapabilities>? _capabilitiesFuture;

  Future<ToolboxVeraCryptWorkspacePlatformCapabilities> capabilities() {
    return _capabilitiesFuture ??= _loadCapabilities();
  }

  Future<Directory> rootDirectory() async {
    final capabilities = await this.capabilities();
    final rootPath = capabilities.rootPath;
    if (rootPath != null && _isAbsoluteSafePath(rootPath)) {
      return Directory(rootPath);
    }
    final cache = await getTemporaryDirectory();
    return Directory(path.join(cache.path, 'veracrypt_workspaces'));
  }

  Future<bool> publishWorkspace({
    required String workspaceId,
    required String displayName,
    required String mimeType,
    required String stageFileName,
    required int expiresMicrosUtc,
  }) async {
    final result = await _invokeMap('publishWorkspace', <String, Object?>{
      'protocolVersion': _protocolVersion,
      'workspaceId': workspaceId,
      'displayName': displayName,
      'mimeType': mimeType,
      'stageFileName': stageFileName,
      'expiresMicrosUtc': expiresMicrosUtc,
    });
    return result['published'] == true;
  }

  Future<void> notifyWorkspaceChanged(String workspaceId) async {
    await _invokeVoid('notifyWorkspaceChanged', <String, Object?>{
      'protocolVersion': _protocolVersion,
      'workspaceId': workspaceId,
    });
  }

  Future<bool> openExternalEditor({required String workspaceId}) async {
    final result = await _invokeMap('openExternalEditor', <String, Object?>{
      'protocolVersion': _protocolVersion,
      'workspaceId': workspaceId,
    });
    return result['opened'] == true;
  }

  /// Reveals the staged plaintext in the host platform's file manager.
  ///
  /// Only the opaque workspace id crosses the method channel. Desktop
  /// platforms without a native plugin use the already validated staged file
  /// path and launch the platform file manager without a shell.
  Future<bool> revealWorkspaceLocation({
    required String workspaceId,
    required File stageFile,
  }) async {
    final result = await _invokeMap(
      'revealWorkspaceLocation',
      <String, Object?>{
        'protocolVersion': _protocolVersion,
        'workspaceId': workspaceId,
      },
    );
    if (result['revealed'] == true) {
      return true;
    }
    if (!_isDesktop || !await stageFile.exists()) {
      return false;
    }
    final target = path.normalize(stageFile.absolute.path);
    try {
      if (Platform.isWindows) {
        await Process.start('explorer.exe', <String>[
          '/select,$target',
        ], mode: ProcessStartMode.detached);
      } else if (Platform.isMacOS) {
        await Process.start('open', <String>[
          '-R',
          target,
        ], mode: ProcessStartMode.detached);
      } else {
        await Process.start('xdg-open', <String>[
          path.dirname(target),
        ], mode: ProcessStartMode.detached);
      }
      return true;
    } on Object {
      return false;
    }
  }

  Future<void> revokeWorkspace(String workspaceId) async {
    await _invokeVoid('revokeWorkspace', <String, Object?>{
      'protocolVersion': _protocolVersion,
      'workspaceId': workspaceId,
    });
  }

  Future<ToolboxVeraCryptWorkspacePlatformCapabilities>
  _loadCapabilities() async {
    try {
      final result = await _channel.invokeMethod<Object?>('getCapabilities', {
        'protocolVersion': _protocolVersion,
      });
      final map = _map(result);
      final protocolVersion = map['protocolVersion'];
      if (protocolVersion is! int || protocolVersion != _protocolVersion) {
        return _fallbackCapabilities();
      }
      final rootPath = map['rootPath'];
      return ToolboxVeraCryptWorkspacePlatformCapabilities(
        providerKind: map['providerKind'] as String? ?? 'none',
        rootPath: rootPath is String && _isAbsoluteSafePath(rootPath)
            ? rootPath
            : null,
        supportsExternalEditing: map['supportsExternalEditing'] == true,
        supportsProviderNotifications:
            map['supportsProviderNotifications'] == true,
      );
    } on MissingPluginException {
      return _fallbackCapabilities();
    } on PlatformException {
      return _fallbackCapabilities();
    } on Object {
      return _fallbackCapabilities();
    }
  }

  Future<void> _invokeVoid(
    String method,
    Map<String, Object?> arguments,
  ) async {
    try {
      await _channel.invokeMethod<void>(method, arguments);
    } on MissingPluginException {
      return;
    } on PlatformException {
      return;
    } on Object {
      return;
    }
  }

  Future<Map<String, Object?>> _invokeMap(
    String method,
    Map<String, Object?> arguments,
  ) async {
    try {
      return _map(await _channel.invokeMethod<Object?>(method, arguments));
    } on MissingPluginException {
      return const <String, Object?>{};
    } on PlatformException {
      return const <String, Object?>{};
    } on Object {
      return const <String, Object?>{};
    }
  }

  Map<String, Object?> _map(Object? value) {
    if (value is Map) {
      return value.map<String, Object?>(
        (key, value) => MapEntry(key.toString(), value),
      );
    }
    return const <String, Object?>{};
  }

  ToolboxVeraCryptWorkspacePlatformCapabilities _fallbackCapabilities() {
    return const ToolboxVeraCryptWorkspacePlatformCapabilities(
      providerKind: 'app-private',
      rootPath: null,
      supportsExternalEditing: false,
      supportsProviderNotifications: false,
    );
  }

  bool _isAbsoluteSafePath(String value) {
    if (value.isEmpty || value.length > 4096 || value.contains('\u0000')) {
      return false;
    }
    return path.isAbsolute(value) && path.normalize(value) == value;
  }

  bool get _isDesktop =>
      !Platform.isAndroid && !Platform.isIOS && !Platform.isFuchsia;
}
