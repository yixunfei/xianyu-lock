import 'dart:async';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:path/path.dart' as path;

import '../../../core/io/document_source_failure.dart';
import '../../../services/crypto_native/crypto_native.dart';
import '../../../services/toolbox_crypto_service.dart';
import '../../../services/toolbox_picker_interaction.dart';
import 'crypto_open_picker.dart';

const String _securePrivateKeyPickerChannelName =
    'app.vocabulary.cipher_vault_toolbox/secure_private_key_picker';
const int _securePrivateKeyPickerProtocolVersion = 1;
const int securePrivateKeyMaximumBytes = 96 * 1024;
const Duration _securePrivateKeyCancelTimeout = Duration(seconds: 2);

int _securePrivateKeyRequestSequence = 0;

typedef SecurePrivateKeyPathPickerForTesting =
    Future<CryptoPickedPathFile?> Function();

typedef _PrivateKeySelection = ({bool selected, CryptoPickedPathFile? file});

Future<CryptoPickedPathFile?> pickSecurePrivateKeyPathPurposeBound({
  required ToolboxPickerInteractionCoordinator interactionCoordinator,
  required String purpose,
  Duration pickerTimeout = cryptoKeyFilePickerTimeout,
  Duration adoptionTimeout = cryptoKeyFilePickerAdoptionTimeout,
  SecurePrivateKeyPathPickerForTesting? pickerForTesting,
}) async {
  if (pickerTimeout <= Duration.zero ||
      pickerTimeout > cryptoKeyFilePickerTimeout) {
    throw ArgumentError.value(pickerTimeout, 'pickerTimeout');
  }
  if (adoptionTimeout <= Duration.zero ||
      adoptionTimeout > cryptoKeyFilePickerTimeout) {
    throw ArgumentError.value(adoptionTimeout, 'adoptionTimeout');
  }
  late final ToolboxPickerInteraction interaction;
  try {
    interaction = interactionCoordinator.begin(purpose: purpose);
  } on StateError {
    return null;
  }
  final requestId = pickerForTesting == null
      ? _nextSecurePrivateKeyRequestId()
      : null;
  final pickerFuture = Future<_PrivateKeySelection>.sync(() async {
    if (pickerForTesting != null) {
      final file = await pickerForTesting();
      return (selected: file != null, file: file);
    }
    return (selected: await _pickAndroidPrivateKey(requestId!), file: null);
  });
  CryptoPickedPathFile? picked;
  var adopted = false;
  try {
    final selection = await Future.any<_PrivateKeySelection?>([
      pickerFuture,
      interaction.whenCancelled.then((_) => null),
    ]).timeout(pickerTimeout);
    if (selection == null) {
      _disposeLatePrivateKeyPickerResult(
        pickerFuture.then((value) => value.file),
      );
      return null;
    }
    picked = selection.file;
    if (!interactionCoordinator.markPickerReturned(interaction)) {
      return null;
    }
    final adoptable = await interactionCoordinator.waitUntilAdoptable(
      interaction,
      timeout: adoptionTimeout,
    );
    if (!adoptable ||
        !interactionCoordinator.beginProviderMaterialization(interaction)) {
      return null;
    }
    if (selection.selected) {
      picked ??= await _readAndroidPrivateKey(
        requestId!,
        interaction,
        timeout: pickerTimeout,
      );
      if (picked == null) return null;
      await _validatePickedPrivateKey(picked);
    }
    adopted = interactionCoordinator.complete(interaction);
    return adopted ? picked : null;
  } on Object catch (error) {
    if (interaction.isCancelled) return null;
    if (error is TimeoutException) {
      interactionCoordinator.cancel(
        interaction,
        reason: ToolboxPickerCancellationReason.pickerTimedOut,
      );
      _disposeLatePrivateKeyPickerResult(
        pickerFuture.then((value) => value.file),
      );
      throw const ToolboxCryptoException(
        'Private key picker exceeded its safe interaction deadline.',
      );
    }
    rethrow;
  } finally {
    if (!adopted) {
      interactionCoordinator.cancel(interaction);
      if (requestId != null) await _cancelAndroidPrivateKey(requestId);
      if (picked != null) await disposeSecurePrivateKeyFile(picked);
    }
  }
}

Future<bool> _pickAndroidPrivateKey(int requestId) async {
  if (!Platform.isAndroid) {
    throw const ToolboxCryptoException(
      'A native private-key picker is unavailable on this platform.',
    );
  }
  final response = await _invokePrivateKeyPicker(
    'pickPrivateKeyFile',
    requestId,
    <String, Object?>{'maxBytes': securePrivateKeyMaximumBytes},
  );
  return switch (response['status']) {
    'cancelled' => false,
    'ready' => true,
    'busy' => throw DocumentSourceFailure.pickerBusy,
    'unavailable' => throw DocumentSourceFailure.pickerUnavailable,
    'invalid' => throw DocumentSourceFailure.invalidSelection,
    _ => throw const ToolboxCryptoException(
      'Native private key selection is unavailable.',
    ),
  };
}

Future<CryptoPickedPathFile?> _readAndroidPrivateKey(
  int requestId,
  ToolboxPickerInteraction interaction, {
  required Duration timeout,
}) async {
  final materialization = _materializeAndroidPrivateKey(requestId);
  try {
    final file = await Future.any<CryptoPickedPathFile?>([
      materialization,
      interaction.whenCancelled.then((_) => null),
    ]).timeout(timeout);
    if (file == null && interaction.isCancelled) {
      _disposeLatePrivateKeyPickerResult(materialization);
    }
    return file;
  } on Object {
    _disposeLatePrivateKeyPickerResult(materialization);
    rethrow;
  }
}

Future<Map<Object?, Object?>> _invokePrivateKeyPicker(
  String method,
  int requestId, [
  Map<String, Object?> arguments = const {},
]) async {
  final response = await const MethodChannel(_securePrivateKeyPickerChannelName)
      .invokeMethod<Object?>(method, <String, Object?>{
        'protocolVersion': _securePrivateKeyPickerProtocolVersion,
        'requestId': requestId,
        ...arguments,
      });
  if (response is! Map<Object?, Object?> ||
      response['protocolVersion'] is! int ||
      response['protocolVersion'] != _securePrivateKeyPickerProtocolVersion ||
      response['requestId'] is! int ||
      response['requestId'] != requestId) {
    throw const ToolboxCryptoException(
      'Private key picker response is invalid.',
    );
  }
  return response;
}

Future<CryptoPickedPathFile?> _materializeAndroidPrivateKey(
  int requestId,
) async {
  final response = await _invokePrivateKeyPicker(
    'readPrivateKeyFile',
    requestId,
  );
  final status = response['status'];
  switch (status) {
    case 'cancelled':
      return null;
    case 'permissionDenied':
      throw DocumentSourceFailure.documentAccessDenied;
    case 'cacheUnavailable':
      throw DocumentSourceFailure.cacheUnavailable;
    case 'readFailed':
    case 'unavailable':
      throw DocumentSourceFailure.readFailed;
    case 'empty':
      throw DocumentSourceFailure.empty;
    case 'tooLarge':
      throw DocumentSourceFailure.tooLarge;
    case 'invalid':
      throw DocumentSourceFailure.invalidSelection;
    case 'wrongType':
      throw const ToolboxCryptoException('Selected file extension is invalid.');
    case 'selected':
      break;
    default:
      throw const ToolboxCryptoException(
        'Private key picker response is invalid.',
      );
  }
  final filePath = response['path'];
  final name = response['name'];
  final length = response['length'];
  if (filePath is! String ||
      name is! String ||
      length is! int ||
      response['ownedByApp'] != true) {
    throw const ToolboxCryptoException(
      'Private key picker response is invalid.',
    );
  }
  final extension = path.extension(name);
  if (extension.length < 2) {
    throw const ToolboxCryptoException(
      'Private key picker response is invalid.',
    );
  }
  return CryptoPickedPathFile(
    name: name,
    path: await _ownedPrivateKeyPath(filePath),
    length: length,
    extension: extension.substring(1).toLowerCase(),
    ownedByApp: true,
  );
}

Future<String> _ownedPrivateKeyPath(String selectedPath) async {
  final cache = await cryptoTemporaryDirectory();
  final cachePath = await cache.resolveSymbolicLinks();
  final name = path.basename(selectedPath);
  final directory = Directory(
    path.join(cachePath, 'secure_private_key_import'),
  );
  if (!path.isAbsolute(selectedPath) ||
      path.normalize(selectedPath) != selectedPath ||
      !RegExp(r'^\.private-key-[0-9a-f]{32}\.tmp$').hasMatch(name) ||
      await FileSystemEntity.type(directory.path, followLinks: false) !=
          FileSystemEntityType.directory ||
      await Directory(path.dirname(selectedPath)).resolveSymbolicLinks() !=
          directory.path) {
    throw const ToolboxCryptoException('Private key cache path is invalid.');
  }
  final file = path.join(directory.path, name);
  if (await FileSystemEntity.type(file, followLinks: false) !=
      FileSystemEntityType.file) {
    throw const ToolboxCryptoException('Private key cache file is invalid.');
  }
  return file;
}

int _nextSecurePrivateKeyRequestId() {
  if (_securePrivateKeyRequestSequence == 0x7fffffff) {
    _securePrivateKeyRequestSequence = 1;
  } else {
    _securePrivateKeyRequestSequence += 1;
  }
  return _securePrivateKeyRequestSequence;
}

Future<void> _cancelAndroidPrivateKey(int requestId) async {
  if (!Platform.isAndroid) return;
  try {
    await const MethodChannel(_securePrivateKeyPickerChannelName)
        .invokeMethod<Object?>('cancelPrivateKeyFile', <String, Object?>{
          'protocolVersion': _securePrivateKeyPickerProtocolVersion,
          'requestId': requestId,
        })
        .timeout(_securePrivateKeyCancelTimeout);
  } on Object {
    // The original picker future still owns late-result disposal when the
    // platform channel is shutting down or cancellation cannot be delivered.
  }
}

Future<void> _validatePickedPrivateKey(CryptoPickedPathFile picked) async {
  ToolboxCryptoService.validateKeyFileNameResource(picked.name);
  if (picked.extension != 'pem' && picked.extension != 'key') {
    throw const ToolboxCryptoException('Selected file extension is invalid.');
  }
  if (!picked.ownedByApp ||
      picked.length <= 0 ||
      picked.length > securePrivateKeyMaximumBytes ||
      await FileSystemEntity.type(picked.path, followLinks: false) !=
          FileSystemEntityType.file ||
      await File(picked.path).length() != picked.length) {
    throw const ToolboxCryptoException('Selected private key file is invalid.');
  }
}

void _disposeLatePrivateKeyPickerResult(
  Future<CryptoPickedPathFile?> pickerFuture,
) {
  unawaited(
    pickerFuture.then((picked) async {
      if (picked != null) await disposeSecurePrivateKeyFile(picked);
    }, onError: (_) {}),
  );
}

Future<void> disposeSecurePrivateKeyFile(CryptoPickedPathFile picked) async {
  if (!picked.ownedByApp) return;
  try {
    if (await FileSystemEntity.type(picked.path, followLinks: false) !=
        FileSystemEntityType.file) {
      return;
    }
    CryptoNative.secureOverwriteFile(picked.path, deleteAfterOverwrite: true);
  } on Object {
    await picked.dispose();
  }
}
