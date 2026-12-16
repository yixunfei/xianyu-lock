import 'dependencies.dart';

const secureFileHandleTestChannel = MethodChannel(
  'app.vocabulary.cipher_vault_toolbox/secure_file_handle_test',
);

final class SecureFileHandleVaultTestContext {
  late Directory directory;
  late File target;

  Future<void> setUp() async {
    directory = await Directory.systemTemp.createTemp('cvt_secure_pending_');
    target = File('${directory.path}${Platform.pathSeparator}vault.vspvault');
  }

  Future<void> tearDown() async {
    if (await directory.exists()) {
      await directory.delete(recursive: true);
    }
  }
}

const String secureFileHandleTestOpaqueHandleId = 'AAAAAAAAAAAAAAAAAAAAAA';
const String secureFileHandleTestOpaqueSealedId = 'BBBBBBBBBBBBBBBBBBBBBB';
const String secureFileHandleTestOpaqueCaptureId = 'CCCCCCCCCCCCCCCCCCCCCC';

Map<String, Object> secureFileHandleTestCapabilitiesResponse() =>
    <String, Object>{
      'protocolVersion': 1,
      'supported': true,
      'maximumChunkBytes':
          ToolboxPlatformSecureFileHandleProvider.maximumChunkBytes,
      'maximumFileBytes':
          ToolboxPlatformSecureFileHandleProvider.maximumFileBytes,
    };

Matcher secureFileHandleTestError(ToolboxSecureFileHandleError code) =>
    isA<ToolboxSecureFileHandleException>().having(
      (error) => error.code,
      'code',
      code,
    );

String secureFileHandleTestAbsolutePath(String leaf) => File(
  '${Directory.systemTemp.path}${Platform.pathSeparator}cvt-$leaf.pending',
).absolute.path;

void secureFileHandleTestMockChannel(
  MethodChannel channel,
  FutureOr<Object?> Function(MethodCall call) handler,
) {
  TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
      .setMockMethodCallHandler(channel, (call) async => handler(call));
}

final class SecureFileHandleTestChannelPlatform {
  SecureFileHandleTestChannelPlatform({
    this.createResponse,
    this.partialWriteBytes,
    this.renameStatus = 'renamed',
    this.renameConsumed = true,
    this.captureStatus = 'captured',
    this.unlinkStatus = 'unlinked',
  });

  final Map<String, Object?>? createResponse;
  final int? partialWriteBytes;
  String renameStatus;
  bool renameConsumed;
  String captureStatus;
  String unlinkStatus;
  final List<int> writeOffsets = <int>[];
  final List<String> renameTargets = <String>[];
  final List<String> capturePaths = <String>[];
  final List<int> captureLengths = <int>[];
  final List<String> captureDigests = <String>[];
  final List<String> metadataCapturePaths = <String>[];
  final List<int> metadataCaptureLengths = <int>[];
  final List<String> capturedRenameTargets = <String>[];
  int calls = 0;
  int abortCalls = 0;
  int releaseCalls = 0;
  int releaseCapturedCalls = 0;
  int unlinkCapturedCalls = 0;

  Object? handle(MethodCall call) {
    calls += 1;
    final arguments = call.arguments! as Map<Object?, Object?>;
    switch (call.method) {
      case 'getCapabilities':
        return secureFileHandleTestCapabilitiesResponse();
      case 'createExclusive':
        return createResponse ??
            <String, Object?>{
              'protocolVersion': 1,
              'status': 'opened',
              'handleId': secureFileHandleTestOpaqueHandleId,
            };
      case 'write':
        writeOffsets.add(arguments['offset']! as int);
        final bytes = arguments['bytes']! as Uint8List;
        if (partialWriteBytes case final partial?) {
          return <String, Object>{
            'protocolVersion': 1,
            'status': 'unavailable',
            'writtenBytes': partial,
          };
        }
        return <String, Object>{
          'protocolVersion': 1,
          'status': 'written',
          'writtenBytes': bytes.length,
        };
      case 'finalize':
        return <String, Object?>{
          'protocolVersion': 1,
          'status': 'finalized',
          'length': arguments['expectedLength']! as int,
          'sealedId': secureFileHandleTestOpaqueSealedId,
        };
      case 'abort':
        abortCalls += 1;
        return <String, Object>{'protocolVersion': 1, 'status': 'aborted'};
      case 'renameFinalizedNoReplace':
        renameTargets.add(arguments['targetAbsolutePath']! as String);
        return <String, Object>{
          'protocolVersion': 1,
          'status': renameStatus,
          'consumed': renameConsumed,
        };
      case 'releaseFinalized':
        releaseCalls += 1;
        return <String, Object>{'protocolVersion': 1, 'status': 'released'};
      case 'captureExisting':
        capturePaths.add(arguments['absolutePath']! as String);
        captureLengths.add(arguments['expectedLength']! as int);
        captureDigests.add(arguments['expectedSha256Hex']! as String);
        return <String, Object?>{
          'protocolVersion': 1,
          'status': captureStatus,
          'captureId': captureStatus == 'captured'
              ? secureFileHandleTestOpaqueCaptureId
              : null,
        };
      case 'captureExistingMetadata':
        metadataCapturePaths.add(arguments['absolutePath']! as String);
        metadataCaptureLengths.add(arguments['expectedLength']! as int);
        return <String, Object?>{
          'protocolVersion': 1,
          'status': captureStatus,
          'captureId': captureStatus == 'captured'
              ? secureFileHandleTestOpaqueCaptureId
              : null,
        };
      case 'renameCapturedNoReplace':
        capturedRenameTargets.add(arguments['targetAbsolutePath']! as String);
        return <String, Object>{
          'protocolVersion': 1,
          'status': 'renamed',
          'consumed': true,
        };
      case 'unlinkCaptured':
        unlinkCapturedCalls += 1;
        return <String, Object>{
          'protocolVersion': 1,
          'status': unlinkStatus,
          'consumed': true,
        };
      case 'releaseCaptured':
        releaseCapturedCalls += 1;
        return <String, Object>{'protocolVersion': 1, 'status': 'released'};
    }
    throw PlatformException(code: 'not_implemented');
  }
}

final class SecureFileHandleTestRecordingProvider
    implements ToolboxSecureFileHandleProvider {
  SecureFileHandleTestRecordingProvider({
    this.conflicts = 0,
    this.failWriteCall,
    this.failSupport = false,
    this.unexpectedSupportFailures = 0,
    this.renameOutcome = ToolboxSecureFileRenameOutcome.renamedDurable,
    this.renameConflict = false,
    this.capturedRenameOutcome = ToolboxSecureFileRenameOutcome.renamedDurable,
    this.capturedRenameConflictCall,
    this.capturedUnlinkOutcome = ToolboxSecureFileUnlinkOutcome.unlinkedDurable,
    this.capturedUnlinkConflictCall,
    this.hideFinalizedPathUntilRename = false,
  });

  final int conflicts;
  final int? failWriteCall;
  final bool failSupport;
  final int unexpectedSupportFailures;
  final ToolboxSecureFileRenameOutcome renameOutcome;
  final bool renameConflict;
  final ToolboxSecureFileRenameOutcome capturedRenameOutcome;
  final int? capturedRenameConflictCall;
  final ToolboxSecureFileUnlinkOutcome capturedUnlinkOutcome;
  final int? capturedUnlinkConflictCall;
  final bool hideFinalizedPathUntilRename;
  final List<String> createPaths = <String>[];
  final List<SecureFileHandleTestRecordingWriter> writers =
      <SecureFileHandleTestRecordingWriter>[];
  final List<SecureFileHandleTestRecordingCapture> captures =
      <SecureFileHandleTestRecordingCapture>[];
  int supportCalls = 0;
  int _createCalls = 0;
  int _writeCalls = 0;
  int renameCalls = 0;
  int releaseCalls = 0;
  int captureCalls = 0;
  int capturedRenameCalls = 0;
  int metadataCaptureCalls = 0;
  int capturedUnlinkCalls = 0;
  int releaseCapturedCalls = 0;

  @override
  Future<ToolboxSecureFileHandleSupport> support() async {
    supportCalls += 1;
    if (supportCalls <= unexpectedSupportFailures) {
      throw StateError('Injected unexpected capability failure.');
    }
    if (failSupport) {
      throw const ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.unavailable,
        'Injected capability failure.',
      );
    }
    return ToolboxSecureFileHandleSupport.supported;
  }

  @override
  Future<ToolboxSecureFileHandleWriter> createExclusive({
    required String absolutePath,
    required int maximumBytes,
  }) async {
    createPaths.add(absolutePath);
    _createCalls += 1;
    if (_createCalls <= conflicts) {
      throw const ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.conflict,
        'Injected exclusive-create conflict.',
      );
    }
    final file = File(absolutePath);
    await file.create(exclusive: true);
    final handle = await file.open(mode: FileMode.append);
    final writer = SecureFileHandleTestRecordingWriter(
      file: file,
      handle: handle,
      maximumBytes: maximumBytes,
      shouldFailWrite: () {
        _writeCalls += 1;
        return _writeCalls == failWriteCall;
      },
      hideFinalizedPathUntilRename: hideFinalizedPathUntilRename,
    );
    writers.add(writer);
    return writer;
  }

  @override
  Future<ToolboxSecureFileRenameOutcome> renameFinalizedNoReplace({
    required ToolboxSecureFileHandleWriter writer,
    required String targetAbsolutePath,
  }) async {
    if (writer is! SecureFileHandleTestRecordingWriter ||
        !writer.hasFinalizedIdentity ||
        writer.finalizedIdentityConsumed) {
      throw const ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.invalidInput,
        'Injected finalized writer is invalid.',
      );
    }
    final target = File(targetAbsolutePath);
    if (renameConflict) {
      throw const ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.conflict,
        'Injected finalized destination conflict.',
      );
    }
    if (await target.exists()) {
      throw const ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.conflict,
        'Injected finalized destination exists.',
      );
    }
    renameCalls += 1;
    await File(writer.finalizedBackingPath ?? writer.absolutePath)
        .rename(targetAbsolutePath);
    writer.finalizedIdentityConsumed = true;
    return renameOutcome;
  }

  @override
  Future<void> releaseFinalized(ToolboxSecureFileHandleWriter writer) async {
    if (writer is! SecureFileHandleTestRecordingWriter ||
        !writer.hasFinalizedIdentity ||
        writer.finalizedIdentityConsumed) {
      return;
    }
    releaseCalls += 1;
    writer.finalizedIdentityConsumed = true;
  }

  @override
  Future<ToolboxSecureFileCapture> captureExisting({
    required String absolutePath,
    required int expectedLength,
    required String expectedSha256Hex,
  }) async {
    final file = File(absolutePath);
    if (!await file.exists()) {
      throw const ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.conflict,
        'Injected captured source is missing.',
      );
    }
    final actual = ToolboxPasswordVaultFileVersion.fromBytes(
      Uint8List.fromList(await file.readAsBytes()),
    );
    if (actual.length != expectedLength ||
        actual.sha256Hex != expectedSha256Hex) {
      throw const ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.conflict,
        'Injected captured source changed.',
      );
    }
    captureCalls += 1;
    final capture = SecureFileHandleTestRecordingCapture(
      absolutePath: file.absolute.path,
      length: expectedLength,
      sha256Hex: expectedSha256Hex,
    );
    captures.add(capture);
    return capture;
  }

  @override
  Future<ToolboxSecureFileCapture> captureExistingMetadata({
    required String absolutePath,
    required int expectedLength,
  }) async {
    final file = File(absolutePath);
    if (!await file.exists() || await file.length() != expectedLength) {
      throw const ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.conflict,
        'Injected captured source metadata changed.',
      );
    }
    metadataCaptureCalls += 1;
    final capture = SecureFileHandleTestRecordingCapture(
      absolutePath: file.absolute.path,
      length: expectedLength,
      sha256Hex: null,
    );
    captures.add(capture);
    return capture;
  }

  @override
  Future<ToolboxSecureFileRenameOutcome> renameCapturedNoReplace({
    required ToolboxSecureFileCapture capture,
    required String targetAbsolutePath,
  }) async {
    if (capture is! SecureFileHandleTestRecordingCapture || capture.isClosed) {
      throw const ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.invalidInput,
        'Injected existing-file capture is invalid.',
      );
    }
    capturedRenameCalls += 1;
    if (capturedRenameCalls == capturedRenameConflictCall) {
      throw const ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.conflict,
        'Injected captured-file rename conflict.',
      );
    }
    final target = File(targetAbsolutePath);
    if (await target.exists()) {
      throw const ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.conflict,
        'Injected captured-file destination exists.',
      );
    }
    await File(capture.absolutePath).rename(targetAbsolutePath);
    capture.consume();
    return capturedRenameOutcome;
  }

  @override
  Future<ToolboxSecureFileUnlinkOutcome> unlinkCaptured({
    required ToolboxSecureFileCapture capture,
  }) async {
    if (capture is! SecureFileHandleTestRecordingCapture || capture.isClosed) {
      throw const ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.invalidInput,
        'Injected existing-file capture is invalid.',
      );
    }
    capturedUnlinkCalls += 1;
    if (capturedUnlinkCalls == capturedUnlinkConflictCall) {
      capture.consume();
      throw const ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.conflict,
        'Injected captured-file unlink conflict.',
      );
    }
    final file = File(capture.absolutePath);
    if (!await file.exists() || await file.length() != capture.length) {
      capture.consume();
      throw const ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.conflict,
        'Injected captured-file unlink source changed.',
      );
    }
    final expectedDigest = capture.sha256Hex;
    if (expectedDigest != null) {
      final actual = ToolboxPasswordVaultFileVersion.fromBytes(
        Uint8List.fromList(await file.readAsBytes()),
      );
      if (actual.sha256Hex != expectedDigest) {
        capture.consume();
        throw const ToolboxSecureFileHandleException(
          ToolboxSecureFileHandleError.conflict,
          'Injected captured-file unlink source changed.',
        );
      }
    }
    await file.delete();
    capture.consume();
    return capturedUnlinkOutcome;
  }

  @override
  Future<void> releaseCaptured(ToolboxSecureFileCapture capture) async {
    if (capture is! SecureFileHandleTestRecordingCapture || capture.isClosed) {
      return;
    }
    releaseCapturedCalls += 1;
    capture.consume();
  }
}

final class SecureFileHandleTestRecordingCapture
    implements ToolboxSecureFileCapture {
  SecureFileHandleTestRecordingCapture({
    required this.absolutePath,
    required this.length,
    required this.sha256Hex,
  });

  @override
  final String absolutePath;

  @override
  final int length;

  @override
  final String? sha256Hex;

  bool _closed = false;

  @override
  bool get isClosed => _closed;

  void consume() {
    _closed = true;
  }
}

final class SecureFileHandleTestRecordingWriter
    implements ToolboxSecureFileHandleWriter {
  SecureFileHandleTestRecordingWriter({
    required File file,
    required this._handle,
    required this._maximumBytes,
    required this._shouldFailWrite,
    required this.hideFinalizedPathUntilRename,
  }) : absolutePath = file.absolute.path,
       _file = file;

  final File _file;
  final RandomAccessFile _handle;
  final int _maximumBytes;
  final bool Function() _shouldFailWrite;
  final bool hideFinalizedPathUntilRename;
  final List<int> chunkLengths = <int>[];
  final List<Uint8List> borrowedChunks = <Uint8List>[];
  final List<int> finalizedLengths = <int>[];
  bool aborted = false;
  bool hasFinalizedIdentity = false;
  bool finalizedIdentityConsumed = false;
  bool _closed = false;
  int _offset = 0;
  String? finalizedBackingPath;

  @override
  final String absolutePath;

  @override
  bool get isClosed => _closed;

  @override
  int get offset => _offset;

  @override
  Future<void> write(Uint8List bytes, {int start = 0, int? end}) async {
    if (_closed) {
      throw const ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.closed,
        'Injected writer is closed.',
      );
    }
    final resolvedEnd = end ?? bytes.length;
    final length = resolvedEnd - start;
    if (length <= 0 || _offset > _maximumBytes - length) {
      throw const ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.invalidInput,
        'Injected writer range is invalid.',
      );
    }
    if (_shouldFailWrite()) {
      throw const ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.writeFailed,
        'Injected writer failure.',
      );
    }
    chunkLengths.add(length);
    borrowedChunks.add(Uint8List.sublistView(bytes, start, resolvedEnd));
    await _handle.writeFrom(bytes, start, resolvedEnd);
    _offset += length;
  }

  @override
  Future<void> finalize({required int expectedLength}) async {
    if (_closed || expectedLength != _offset || expectedLength <= 0) {
      throw const ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.invalidInput,
        'Injected final length is invalid.',
      );
    }
    finalizedLengths.add(expectedLength);
    await _handle.flush();
    await _handle.close();
    _closed = true;
    hasFinalizedIdentity = true;
    if (hideFinalizedPathUntilRename) {
      final hidden = '${_file.path}.sealed-test';
      await _file.rename(hidden);
      finalizedBackingPath = hidden;
    }
  }

  @override
  Future<void> abort() async {
    if (_closed) {
      return;
    }
    aborted = true;
    _closed = true;
    await _handle.close();
    if (await _file.exists()) {
      await _file.delete();
    }
  }
}

Uint8List secureFileHandleTestValidBytes(int revision) =>
    Uint8List.fromList(<int>[0x43, 0x56, 0x54, revision]);

Uint8List secureFileHandleTestLargeValidBytes(int length, int revision) {
  final bytes = Uint8List(length);
  bytes[0] = 0x43;
  bytes[1] = 0x56;
  bytes[2] = 0x54;
  bytes[3] = revision;
  bytes[length - 1] = revision ^ 0xff;
  return bytes;
}

void secureFileHandleTestValidateSmallVault(Uint8List bytes) {
  if (bytes.length != 4 ||
      bytes[0] != 0x43 ||
      bytes[1] != 0x56 ||
      bytes[2] != 0x54) {
    throw const FormatException('invalid test vault');
  }
}

void secureFileHandleTestValidateLargeVault(Uint8List bytes) {
  if (bytes.length < 4 ||
      bytes[0] != 0x43 ||
      bytes[1] != 0x56 ||
      bytes[2] != 0x54) {
    throw const FormatException('invalid test vault');
  }
}
