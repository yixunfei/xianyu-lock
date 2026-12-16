import 'dart:ffi';

import 'package:ffi/ffi.dart';

import '../crypto_native/crypto_native_bindings.dart';
import '../crypto_native/crypto_native_models.dart';
import 'secure_input_models.dart';
import 'secure_input_session.dart';
import 'secure_keyboard_layout.dart';
import 'secure_keyboard_models.dart';

SecureKeyboardMapping createSecureKeyboardMapping({
  required SecureInputSession target,
  required SecureKeyboardLayoutConfiguration configuration,
}) {
  configuration.validate();
  return _FfiSecureKeyboardMapping(
    target: target,
    configuration: configuration,
  );
}

final class _FfiSecureKeyboardMapping implements SecureKeyboardMapping {
  _FfiSecureKeyboardMapping({
    required this.target,
    required this.configuration,
  }) {
    configuration.validate();
    activatePage(configuration.initialPage);
  }

  static const int _maxSlots = 40;
  static const int _maxLayers = 4;
  static const int _capacity = _maxSlots * _maxLayers;

  final SecureInputSession target;
  final SecureKeyboardLayoutConfiguration configuration;
  final Map<SecureKeyboardPage, _FfiKeyboardPage> _pages =
      <SecureKeyboardPage, _FfiKeyboardPage>{};
  SecureKeyboardPage _currentPage = SecureKeyboardPage.digits;
  bool _disposed = false;

  _FfiKeyboardPage get _current {
    _ensureActive();
    final value = _pages[_currentPage];
    if (value == null) {
      throw StateError('Secure keyboard mapping is not active.');
    }
    return value;
  }

  void _ensureActive() {
    if (_disposed) {
      throw StateError('Secure keyboard mapping is disposed.');
    }
  }

  @override
  SecureKeyboardPage get currentPage {
    _ensureActive();
    return _currentPage;
  }

  @override
  List<SecureKeyboardKey> get keys => _current.keys;

  @override
  void activatePage(SecureKeyboardPage page) {
    _ensureActive();
    _pages[page] ??= _createPage(page);
    _currentPage = page;
  }

  _FfiKeyboardPage _createPage(SecureKeyboardPage page) {
    final pageLayerCount = configuration.layerCountFor(page);
    final outputHandle = calloc<Uint64>();
    final outputCount = calloc<IntPtr>();
    final outputScalars = calloc<Uint32>(_capacity);
    final outputTokens = calloc<Uint64>(_capacity);
    _FfiKeyboardHandle? createdHandle;
    try {
      _check(
        cvtCryptoSecureKeyboardCreate(
          target.opaqueHandleForPlatformUse,
          page.index,
          configuration.randomizedFor(page) ? 1 : 0,
          pageLayerCount,
          outputHandle,
          outputCount,
          outputScalars,
          outputTokens,
          _capacity,
        ),
        'secure_keyboard_create',
      );
      final nativeHandle = outputHandle.value;
      final count = outputCount.value;
      if (nativeHandle == 0 || count <= 0 || count > _maxSlots) {
        throw const CryptoNativeException(
          operation: 'secure_keyboard_layout_length',
          code: 5,
        );
      }
      createdHandle = _FfiKeyboardHandle(nativeHandle);
      _validatePageOutput(
        page,
        count,
        pageLayerCount,
        outputScalars,
        outputTokens,
      );
      final keys = List<SecureKeyboardKey>.unmodifiable(<SecureKeyboardKey>[
        for (var slot = 0; slot < count; slot += 1)
          _buildKey(outputScalars, outputTokens, slot, pageLayerCount),
      ]);
      final result = _FfiKeyboardPage(handle: createdHandle, keys: keys);
      createdHandle = null;
      return result;
    } finally {
      try {
        createdHandle?.dispose();
      } on Object {
        // The finalizer remains attached when native destruction is retryable.
      }
      for (var index = 0; index < _capacity; index += 1) {
        outputScalars[index] = 0;
        outputTokens[index] = 0;
      }
      outputHandle.value = 0;
      outputCount.value = 0;
      calloc.free(outputHandle);
      calloc.free(outputCount);
      calloc.free(outputScalars);
      calloc.free(outputTokens);
    }
  }

  void _validatePageOutput(
    SecureKeyboardPage page,
    int count,
    int layerCount,
    Pointer<Uint32> scalars,
    Pointer<Uint64> tokens,
  ) {
    final expected = switch (page) {
      SecureKeyboardPage.digits => digitSecureKeyboardLabels,
      SecureKeyboardPage.lowercase => lowercaseLetterSecureKeyboardLabels,
      SecureKeyboardPage.uppercase => uppercaseLetterSecureKeyboardLabels,
      SecureKeyboardPage.symbols => symbolSecureKeyboardLabels,
    };
    if (count != expected.length) {
      throw const CryptoNativeException(
        operation: 'secure_keyboard_layout_schema',
        code: 5,
      );
    }
    final expectedContent = expected.toSet();
    final entryCount = count * layerCount;
    if (entryCount > _capacity) {
      throw const CryptoNativeException(
        operation: 'secure_keyboard_layout_capacity',
        code: 5,
      );
    }
    final seenTokens = <int>{};
    for (var slot = 0; slot < count; slot += 1) {
      final visibleScalars = <int>{
        for (var layer = 0; layer < layerCount; layer += 1)
          scalars[slot * layerCount + layer],
      };
      if (layerCount > 1 && visibleScalars.length != layerCount) {
        throw const CryptoNativeException(
          operation: 'secure_keyboard_layer_collision',
          code: 5,
        );
      }
    }
    for (var index = entryCount; index < _capacity; index += 1) {
      if (scalars[index] != 0 || tokens[index] != 0) {
        throw const CryptoNativeException(
          operation: 'secure_keyboard_layout_tail',
          code: 5,
        );
      }
    }
    for (var layer = 0; layer < layerCount; layer += 1) {
      final actualContent = <String>{};
      for (var slot = 0; slot < count; slot += 1) {
        final index = slot * layerCount + layer;
        final token = tokens[index];
        final label = String.fromCharCode(scalars[index]);
        if (token <= 0 || !seenTokens.add(token)) {
          throw const CryptoNativeException(
            operation: 'secure_keyboard_token_schema',
            code: 5,
          );
        }
        actualContent.add(label);
      }
      if (layerCount == 1 && String.fromCharCode(scalars[count - 1]) != ' ') {
        throw const CryptoNativeException(
          operation: 'secure_keyboard_space_schema',
          code: 5,
        );
      }
      if (actualContent.length != expectedContent.length ||
          !actualContent.containsAll(expectedContent)) {
        throw const CryptoNativeException(
          operation: 'secure_keyboard_charset_schema',
          code: 5,
        );
      }
    }
  }

  SecureKeyboardKey _buildKey(
    Pointer<Uint32> outputScalars,
    Pointer<Uint64> outputTokens,
    int slot,
    int layerCount,
  ) {
    final glyphs = List<SecureKeyboardGlyph>.unmodifiable(<SecureKeyboardGlyph>[
      for (var layer = 0; layer < layerCount; layer += 1)
        SecureKeyboardGlyph(
          label: String.fromCharCode(outputScalars[slot * layerCount + layer]),
          token: outputTokens[slot * layerCount + layer],
        ),
    ]);
    return SecureKeyboardKey(
      label: glyphs.first.label,
      token: glyphs.first.token,
      layers: layerCount > 1 ? glyphs : const <SecureKeyboardGlyph>[],
    );
  }

  @override
  void insertToken(int token) {
    _ensureActive();
    if (!target.isActive) {
      throw StateError('Secure input session is not active.');
    }
    final outputUtf16Length = calloc<IntPtr>();
    final outputScalarLength = calloc<IntPtr>();
    final outputCursor = calloc<IntPtr>();
    try {
      final cursor = target.snapshot.cursorScalarOffset;
      _check(
        cvtCryptoSecureKeyboardApply(
          _current.handle.value,
          token,
          cursor,
          cursor,
          outputUtf16Length,
          outputScalarLength,
          outputCursor,
        ),
        'secure_keyboard_apply',
      );
      target.synchronizeNativeEditResult(
        SecureInputNativeEditResult(
          utf16Length: outputUtf16Length.value,
          unicodeScalarLength: outputScalarLength.value,
          cursorScalarOffset: outputCursor.value,
        ),
      );
    } finally {
      outputUtf16Length.value = 0;
      outputScalarLength.value = 0;
      outputCursor.value = 0;
      calloc.free(outputUtf16Length);
      calloc.free(outputScalarLength);
      calloc.free(outputCursor);
    }
  }

  @override
  void refreshCurrentPage() {
    _ensureActive();
    final replacement = _createPage(_currentPage);
    final previous = _pages[_currentPage];
    try {
      previous?.dispose();
    } on Object catch (error, stackTrace) {
      try {
        replacement.dispose();
      } on Object {
        // Both handles retain finalizers when deterministic teardown fails.
      }
      Error.throwWithStackTrace(error, stackTrace);
    }
    _pages[_currentPage] = replacement;
  }

  @override
  void dispose() {
    if (_disposed && _pages.isEmpty) {
      return;
    }
    _disposed = true;
    Object? firstError;
    StackTrace? firstStackTrace;
    for (final entry in _pages.entries.toList(growable: false)) {
      try {
        entry.value.dispose();
        _pages.remove(entry.key);
      } on Object catch (error, stackTrace) {
        firstError ??= error;
        firstStackTrace ??= stackTrace;
      }
    }
    if (firstError != null) {
      Error.throwWithStackTrace(firstError, firstStackTrace!);
    }
  }
}

final class _FfiKeyboardPage {
  _FfiKeyboardPage({required this.handle, required this.keys}) {
    if (handle.value == 0) {
      throw StateError('Secure keyboard page received an invalid handle.');
    }
  }

  final _FfiKeyboardHandle handle;
  final List<SecureKeyboardKey> keys;

  void dispose() => handle.dispose();
}

final class _FfiKeyboardHandle {
  _FfiKeyboardHandle(this.value) {
    _finalizer.attach(this, value, detach: this);
  }

  static final Finalizer<int> _finalizer = Finalizer<int>(
    cvtCryptoSecureKeyboardDestroy,
  );

  int value;

  void dispose() {
    final current = value;
    if (current == 0) {
      return;
    }
    final code = cvtCryptoSecureKeyboardDestroy(current);
    if (code != 0 && code != 9) {
      throw CryptoNativeException(
        operation: 'secure_keyboard_dispose',
        code: code,
      );
    }
    value = 0;
    _finalizer.detach(this);
  }
}

void _check(int code, String operation) {
  if (code != 0) {
    throw CryptoNativeException(operation: operation, code: code);
  }
}
