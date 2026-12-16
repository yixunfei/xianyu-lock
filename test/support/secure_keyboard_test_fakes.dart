import 'dart:async';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_input_models.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_input_session.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_keyboard_challenge.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_keyboard_layout.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_keyboard_models.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_keyboard_policy.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_keyboard_signal.dart';
import 'package:flutter/foundation.dart';

final class FakeSecureInputSession implements SecureInputSession {
  FakeSecureInputSession({this.onDispose, this.submitError, this.clearError});

  final VoidCallback? onDispose;
  final Object? submitError;
  final Object? clearError;
  final FakeCredentialHandle submittedHandle = FakeCredentialHandle();
  final List<int> insertedScalars = <int>[];
  SecureInputSnapshot _snapshot = const SecureInputSnapshot(
    utf8Length: 0,
    utf16Length: 0,
    unicodeScalarLength: 0,
    cursorScalarOffset: 0,
    epoch: 0,
    protection: CryptoNativeMemoryProtection.locked,
    lifecycle: SecureInputSessionLifecycle.active,
  );

  @override
  SensitiveValueKind get kind => SensitiveValueKind.masterPassword;

  @override
  int get maximumUtf8Bytes => 64;

  @override
  SecureInputSnapshot get snapshot => _snapshot;

  @override
  bool get isActive =>
      _snapshot.lifecycle == SecureInputSessionLifecycle.active;

  @override
  int get opaqueHandleForPlatformUse => 1;

  @override
  void insertScalar(int scalar) {
    _requireActive();
    insertedScalars.add(scalar);
    _snapshot = _activeSnapshot(
      length: _snapshot.unicodeScalarLength + 1,
      cursor: _snapshot.cursorScalarOffset + 1,
    );
  }

  @override
  void deleteRange(int startScalarOffset, int endScalarOffset) {
    _requireActive();
    final removed = endScalarOffset - startScalarOffset;
    _snapshot = _activeSnapshot(
      length: _snapshot.unicodeScalarLength - removed,
      cursor: startScalarOffset,
    );
  }

  @override
  void backspace() {
    _requireActive();
    if (_snapshot.cursorScalarOffset > 0) {
      deleteRange(
        _snapshot.cursorScalarOffset - 1,
        _snapshot.cursorScalarOffset,
      );
    }
  }

  @override
  void moveCursor(int scalarOffset) {
    _requireActive();
    _snapshot = _activeSnapshot(
      length: _snapshot.unicodeScalarLength,
      cursor: scalarOffset,
    );
  }

  @override
  void clear() {
    _requireActive();
    final error = clearError;
    if (error != null) {
      throw error;
    }
    if (_snapshot.unicodeScalarLength > 0) {
      deleteRange(0, _snapshot.unicodeScalarLength);
    }
  }

  @override
  void synchronizeExternalEdit(SecureInputExternalEdit edit) {
    _requireActive();
    _snapshot = SecureInputSnapshot(
      utf8Length: edit.utf8Length,
      utf16Length: edit.utf16Length,
      unicodeScalarLength: edit.unicodeScalarLength,
      cursorScalarOffset: edit.cursorScalarOffset,
      epoch: _snapshot.epoch + 1,
      protection: _snapshot.protection,
      lifecycle: SecureInputSessionLifecycle.active,
    );
  }

  @override
  void synchronizeNativeEditResult(SecureInputNativeEditResult edit) {
    throw UnsupportedError(
      'Fake keyboard mappings edit the fake session directly.',
    );
  }

  @override
  CryptoNativeCredentialHandle submit({required bool allowEmpty}) {
    _requireActive();
    final failure = submitError;
    if (failure != null) {
      throw failure;
    }
    if (!allowEmpty && _snapshot.isEmpty) {
      throw StateError('empty credential');
    }
    _snapshot = _copy(lifecycle: SecureInputSessionLifecycle.submitted);
    return submittedHandle;
  }

  @override
  void cancel() => dispose();

  @override
  void dispose() {
    if (!isActive) {
      return;
    }
    _snapshot = _copy(lifecycle: SecureInputSessionLifecycle.disposed);
    onDispose?.call();
  }

  void _requireActive() {
    if (!isActive) {
      throw StateError('secure input session is not active');
    }
  }

  SecureInputSnapshot _activeSnapshot({
    required int length,
    required int cursor,
  }) {
    return SecureInputSnapshot(
      utf8Length: length,
      utf16Length: length,
      unicodeScalarLength: length,
      cursorScalarOffset: cursor,
      epoch: _snapshot.epoch + 1,
      protection: _snapshot.protection,
      lifecycle: SecureInputSessionLifecycle.active,
    );
  }

  SecureInputSnapshot _copy({required SecureInputSessionLifecycle lifecycle}) {
    return SecureInputSnapshot(
      utf8Length: _snapshot.utf8Length,
      utf16Length: _snapshot.utf16Length,
      unicodeScalarLength: _snapshot.unicodeScalarLength,
      cursorScalarOffset: _snapshot.cursorScalarOffset,
      epoch: _snapshot.epoch + 1,
      protection: _snapshot.protection,
      lifecycle: lifecycle,
    );
  }
}

final class FakeCredentialHandle implements CryptoNativeCredentialHandle {
  @override
  int get handleForNativePlatformUse => 1;

  @override
  int get utf8Length => 1;

  @override
  int get utf16Length => 1;

  @override
  int get unicodeScalarLength => 1;

  @override
  CryptoNativeMemoryProtection get protection =>
      CryptoNativeMemoryProtection.locked;

  @override
  CryptoNativeCredentialHandle duplicate() => FakeCredentialHandle();

  @override
  bool equals(CryptoNativeCredentialHandle other) => identical(this, other);

  @override
  void dispose() {}
}

final class RecordingKeyboardMapping implements SecureKeyboardMapping {
  RecordingKeyboardMapping(this.target, this.configuration, {this.onDispose}) {
    activatePage(configuration.initialPage);
  }

  final SecureInputSession target;
  final SecureKeyboardLayoutConfiguration configuration;
  final VoidCallback? onDispose;
  final Map<int, int> _scalarsByToken = <int, int>{};
  List<SecureKeyboardKey> _keys = const <SecureKeyboardKey>[];
  SecureKeyboardPage _page = SecureKeyboardPage.digits;
  int refreshCount = 0;
  int disposeCount = 0;

  @override
  SecureKeyboardPage get currentPage => _page;

  @override
  List<SecureKeyboardKey> get keys => _keys;

  @override
  void activatePage(SecureKeyboardPage page) {
    _page = page;
    _keys = _buildKeys(_labelsFor(page));
  }

  @override
  void refreshCurrentPage() {
    refreshCount += 1;
    activatePage(_page);
  }

  @override
  void insertToken(int token) {
    final scalar = _scalarsByToken[token];
    if (scalar == null) {
      throw ArgumentError.value(token, 'token');
    }
    target.insertScalar(scalar);
  }

  @override
  void dispose() {
    disposeCount += 1;
    onDispose?.call();
  }

  List<SecureKeyboardKey> _buildKeys(List<String> labels) {
    _scalarsByToken.clear();
    final pageLayerCount = configuration.layerCountFor(_page);
    return List<SecureKeyboardKey>.generate(labels.length, (slot) {
      final glyphs = <SecureKeyboardGlyph>[];
      for (var layer = 0; layer < pageLayerCount; layer += 1) {
        final label = pageLayerCount > 1
            ? labels[(slot + layer) % labels.length]
            : labels[slot];
        final token = layer == 0
            ? label.codeUnitAt(0)
            : 100000 + layer * 1000 + slot;
        _scalarsByToken[token] = label.codeUnitAt(0);
        glyphs.add(SecureKeyboardGlyph(label: label, token: token));
      }
      return SecureKeyboardKey(
        label: glyphs.first.label,
        token: glyphs.first.token,
        layers: pageLayerCount > 1
            ? List<SecureKeyboardGlyph>.unmodifiable(glyphs)
            : const <SecureKeyboardGlyph>[],
      );
    }, growable: false);
  }

  List<String> _labelsFor(SecureKeyboardPage page) {
    return switch (page) {
      SecureKeyboardPage.digits => digitSecureKeyboardLabels,
      SecureKeyboardPage.lowercase => lowercaseLetterSecureKeyboardLabels,
      SecureKeyboardPage.uppercase => uppercaseLetterSecureKeyboardLabels,
      SecureKeyboardPage.symbols => symbolSecureKeyboardLabels,
    };
  }
}

final class RecordingMappingFactory {
  RecordingKeyboardMapping? latest;
  SecureKeyboardLayoutConfiguration? latestConfiguration;

  SecureKeyboardMapping call({
    required SecureInputSession target,
    required SecureKeyboardLayoutConfiguration configuration,
  }) {
    latestConfiguration = configuration;
    return latest = RecordingKeyboardMapping(target, configuration);
  }
}

final class FakeSecureKeyboardSignalEmitter
    implements SecureKeyboardSignalEmitter {
  FakeSecureKeyboardSignalEmitter({
    this.capability = const SecureKeyboardSignalCapability(
      channel: SecureKeyboardSignalChannel.haptic,
      available: true,
      supportsAmplitudeControl: true,
    ),
  });

  SecureKeyboardSignalCapability capability;
  SecureKeyboardSignalException? probeException;
  SecureKeyboardSignalException? emitException;
  Completer<void>? probeBarrier;
  Completer<void>? emitBarrier;
  final List<SecureKeyboardSideChannelConfig> probedConfigs =
      <SecureKeyboardSideChannelConfig>[];
  final List<SecureKeyboardChallenge> challenges = <SecureKeyboardChallenge>[];
  int disposeCount = 0;

  @override
  Future<SecureKeyboardSignalCapability> probe(
    SecureKeyboardSideChannelConfig config,
  ) async {
    probedConfigs.add(config);
    await probeBarrier?.future;
    final failure = probeException;
    if (failure != null) {
      throw failure;
    }
    return capability;
  }

  @override
  Future<void> emit(
    SecureKeyboardChallenge challenge,
    SecureKeyboardSideChannelConfig config,
  ) async {
    challenges.add(challenge);
    await emitBarrier?.future;
    final failure = emitException;
    if (failure != null) {
      throw failure;
    }
  }

  @override
  Future<void> dispose() async {
    disposeCount += 1;
  }
}
