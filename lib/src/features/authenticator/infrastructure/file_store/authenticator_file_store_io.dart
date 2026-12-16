import 'dart:async';
import 'dart:io';
import 'dart:math' as math;
import 'dart:typed_data';

import '../../../../core/security/sensitive_bytes.dart';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_sha256.dart';
import 'package:meta/meta.dart';

import 'authenticator_file_store_base.dart';
import 'authenticator_file_store_contracts.dart';
import 'authenticator_file_store_internal.dart';
import 'authenticator_file_store_validation.dart';

@internal
mixin AuthenticatorFileStoreIo on AuthenticatorFileStoreValidation {
  Future<ToolboxAuthenticatorRepositoryAuthenticatedFile> authFileReadSnapshot(
    File file, {
    AuthenticatorRecoveryScanBudget? recoveryBudget,
  }) async {
    RandomAccessFile? reader;
    Uint8List? output;
    try {
      final initialType = await FileSystemEntity.type(
        file.path,
        followLinks: false,
      );
      if (initialType == FileSystemEntityType.notFound) {
        throw const ToolboxAuthenticatorRepositoryFileStoreException(
          ToolboxAuthenticatorRepositoryFileStoreError.conflict,
          'Authenticator repository file does not exist.',
        );
      }
      if (initialType != FileSystemEntityType.file) {
        throw const ToolboxAuthenticatorRepositoryFileStoreException(
          ToolboxAuthenticatorRepositoryFileStoreError.corrupt,
          'Authenticator repository path is not a regular file.',
        );
      }
      reader = await file.open(mode: FileMode.read);
      final initialLength = await reader.length();
      if (initialLength <= 0 || initialLength > maxBytes) {
        throw const ToolboxAuthenticatorRepositoryFileStoreException(
          ToolboxAuthenticatorRepositoryFileStoreError.resourceLimit,
          'Authenticator repository file size is outside the allowed range.',
        );
      }
      recoveryBudget?.reserve(initialLength);
      output = Uint8List(initialLength);
      var offset = 0;
      while (offset < initialLength) {
        final requested = math.min(
          authenticatorFileStoreIoChunkBytes,
          initialLength - offset,
        );
        final read = await reader.readInto(output, offset, offset + requested);
        if (read <= 0 || read > requested) {
          throw const ToolboxAuthenticatorRepositoryFileStoreException(
            ToolboxAuthenticatorRepositoryFileStoreError.conflict,
            'Authenticator repository changed while it was being read.',
          );
        }
        ioChunkObserverForTesting?.call(read);
        offset += read;
      }
      await authFileValidateReadCompletion(
        file: file,
        reader: reader,
        expectedLength: initialLength,
        bytesRead: offset,
      );
      final bytes = output;
      final result = ToolboxAuthenticatorRepositoryAuthenticatedFile(
        bytes: bytes,
        version: ToolboxAuthenticatorRepositoryFileVersion.fromBytes(bytes),
      );
      output = null;
      return result;
    } on AuthenticatorRecoveryScanBudgetExceeded {
      rethrow;
    } on ToolboxAuthenticatorRepositoryFileStoreException {
      rethrow;
    } on Object {
      throw const ToolboxAuthenticatorRepositoryFileStoreException(
        ToolboxAuthenticatorRepositoryFileStoreError.unavailable,
        'Authenticator repository file could not be read safely.',
      );
    } finally {
      wipeSensitiveListBestEffort(output);
      await authFileCloseQuietly(reader);
    }
  }

  Future<ToolboxAuthenticatorRepositoryFileVersion> authFileReadVersion(
    File file, {
    AuthenticatorRecoveryScanBudget? recoveryBudget,
  }) async {
    final initialType = await FileSystemEntity.type(
      file.path,
      followLinks: false,
    );
    if (initialType == FileSystemEntityType.notFound) {
      throw const ToolboxAuthenticatorRepositoryFileStoreException(
        ToolboxAuthenticatorRepositoryFileStoreError.conflict,
        'Authenticator repository file does not exist.',
      );
    }
    if (initialType != FileSystemEntityType.file) {
      throw const ToolboxAuthenticatorRepositoryFileStoreException(
        ToolboxAuthenticatorRepositoryFileStoreError.corrupt,
        'Authenticator repository path is not a regular file.',
      );
    }
    RandomAccessFile? reader;
    final digestSink = AuthenticatorDigestSink();
    final input = sha256.startChunkedConversion(digestSink);
    var inputClosed = false;
    var bytesRead = 0;
    try {
      reader = await file.open(mode: FileMode.read);
      final initialLength = await reader.length();
      if (initialLength <= 0 || initialLength > maxBytes) {
        throw const ToolboxAuthenticatorRepositoryFileStoreException(
          ToolboxAuthenticatorRepositoryFileStoreError.resourceLimit,
          'Authenticator repository file size is outside the allowed range.',
        );
      }
      recoveryBudget?.reserve(initialLength);
      while (bytesRead < initialLength) {
        final chunk = await reader.read(
          math.min(
            authenticatorFileStoreIoChunkBytes,
            initialLength - bytesRead,
          ),
        );
        if (chunk.isEmpty ||
            chunk.length > authenticatorFileStoreIoChunkBytes) {
          throw const ToolboxAuthenticatorRepositoryFileStoreException(
            ToolboxAuthenticatorRepositoryFileStoreError.conflict,
            'Authenticator repository changed while it was being read.',
          );
        }
        ioChunkObserverForTesting?.call(chunk.length);
        try {
          input.add(chunk);
          bytesRead += chunk.length;
        } finally {
          wipeSensitiveListBestEffort(chunk);
        }
      }
      input.close();
      inputClosed = true;
      await authFileValidateReadCompletion(
        file: file,
        reader: reader,
        expectedLength: initialLength,
        bytesRead: bytesRead,
      );
      return ToolboxAuthenticatorRepositoryFileVersion(
        length: initialLength,
        sha256Hex: digestSink.value.toString(),
      );
    } on AuthenticatorRecoveryScanBudgetExceeded {
      rethrow;
    } on ToolboxAuthenticatorRepositoryFileStoreException {
      rethrow;
    } on Object {
      throw const ToolboxAuthenticatorRepositoryFileStoreException(
        ToolboxAuthenticatorRepositoryFileStoreError.unavailable,
        'Authenticator repository file could not be inspected safely.',
      );
    } finally {
      if (!inputClosed) {
        authFileCloseDigestQuietly(input);
      }
      await authFileCloseQuietly(reader);
    }
  }

  Future<void> authFileValidateReadCompletion({
    required File file,
    required RandomAccessFile reader,
    required int expectedLength,
    required int bytesRead,
  }) async {
    final handleLength = await reader.length();
    final finalType = await FileSystemEntity.type(
      file.path,
      followLinks: false,
    );
    final finalLength = finalType == FileSystemEntityType.file
        ? await file.length()
        : -1;
    if (bytesRead != expectedLength ||
        handleLength != expectedLength ||
        finalLength != expectedLength) {
      throw const ToolboxAuthenticatorRepositoryFileStoreException(
        ToolboxAuthenticatorRepositoryFileStoreError.conflict,
        'Authenticator repository changed while it was being read.',
      );
    }
  }

  Future<void> authFileWriteBytesBounded(File file, Uint8List bytes) async {
    RandomAccessFile? writer;
    try {
      await authFileRequireEmptyRegularPending(file);
      writer = await file.open(mode: FileMode.append);
      var offset = 0;
      while (offset < bytes.length) {
        final length = math.min(
          authenticatorFileStoreIoChunkBytes,
          bytes.length - offset,
        );
        ioChunkObserverForTesting?.call(length);
        await writer.writeFrom(bytes, offset, offset + length);
        offset += length;
      }
      await writer.flush();
      final type = await FileSystemEntity.type(file.path, followLinks: false);
      if (await writer.length() != bytes.length ||
          await file.length() != bytes.length ||
          type != FileSystemEntityType.file) {
        throw const ToolboxAuthenticatorRepositoryFileStoreException(
          ToolboxAuthenticatorRepositoryFileStoreError.writeFailed,
          'Authenticator pending file verification failed.',
        );
      }
    } on ToolboxAuthenticatorRepositoryFileStoreException {
      rethrow;
    } on Object {
      throw const ToolboxAuthenticatorRepositoryFileStoreException(
        ToolboxAuthenticatorRepositoryFileStoreError.writeFailed,
        'Authenticator pending file could not be written safely.',
      );
    } finally {
      await authFileCloseQuietly(writer);
    }
  }

  Future<void> authFileAuthenticate(
    Uint8List bytes,
    ToolboxAuthenticatorRepositoryFileAuthenticator authenticator, {
    required String phase,
  }) async {
    final verificationBytes = Uint8List.fromList(bytes);
    try {
      await Future<void>.sync(() => authenticator(verificationBytes));
    } on ToolboxAuthenticatorRepositoryFileStoreException {
      rethrow;
    } on Object {
      throw ToolboxAuthenticatorRepositoryFileStoreException(
        ToolboxAuthenticatorRepositoryFileStoreError.authenticationFailed,
        'Authenticator repository $phase authentication failed.',
      );
    } finally {
      wipeSensitiveListBestEffort(verificationBytes);
    }
  }

  Future<void> authFileRequireEmptyRegularPending(File file) async {
    if (await FileSystemEntity.type(file.path, followLinks: false) !=
            FileSystemEntityType.file ||
        await file.length() != 0 ||
        await FileSystemEntity.type(file.path, followLinks: false) !=
            FileSystemEntityType.file) {
      throw const ToolboxAuthenticatorRepositoryFileStoreException(
        ToolboxAuthenticatorRepositoryFileStoreError.unavailable,
        'Authenticator pending file changed before it was written.',
      );
    }
  }

  void authFileCloseDigestQuietly(Sink<List<int>> input) {
    try {
      input.close();
    } on Object {
      // The primary inspection failure remains authoritative.
    }
  }

  Future<void> authFileCloseQuietly(RandomAccessFile? handle) async {
    try {
      await handle?.close();
    } on Object {
      // The primary operation result remains authoritative.
    }
  }
}
