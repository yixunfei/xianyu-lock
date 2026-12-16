import 'file_crypto_stream_decryption.dart';
import 'file_crypto_stream_dependencies.dart';
import 'file_crypto_stream_encryption.dart';
import 'file_crypto_stream_planner.dart';
import 'file_crypto_stream_support.dart';

/// Streaming authenticated file envelope used by the standalone file tool.
///
/// Callers that write plaintext must use a private temporary file and expose
/// it only after [decryptStream] completes successfully. The fixed header,
/// ordered ciphertext records, cover padding, and manifest are authenticated
/// before a transactional caller may expose the completed plaintext.
final class ToolboxCryptoFileStreamService {
  ToolboxCryptoFileStreamService({ToolboxCryptoService? cryptoService}) {
    final runtime = FileCryptoStreamRuntime(
      cryptoService ?? ToolboxCryptoService(),
    );
    _support = FileCryptoStreamSupport(runtime);
    _planner = FileCryptoStreamPlanner(runtime);
    _encryptor = FileCryptoStreamEncryptor(runtime);
    _decryptor = FileCryptoStreamDecryptor(runtime);
  }

  static const int formatVersion = FileCryptoFormat.version;
  static const int headerInspectionBytes =
      FileCryptoFormat.headerInspectionBytes;
  static const int chunkBytes = FileCryptoFormat.chunkBytes;
  static const int manifestBytes = FileCryptoFormat.manifestBytes;
  static const int transcriptMacBytes = FileCryptoFormat.transcriptMacBytes;
  static const maxStreamEventBytes = StreamLimits.eventBytes;
  static const maxStreamEvents = StreamLimits.events;
  static const maxConsecutiveEmptyStreamEvents = StreamLimits.emptyEvents;
  static const int maxRandomCoverChunks = FileCryptoFormat.maxRandomCoverChunks;
  static const int minDerivedKeyMaterialBits =
      FileCryptoFormat.minDerivedKeyMaterialBits;
  static const int maxDerivedKeyMaterialBits =
      FileCryptoFormat.maxDerivedKeyMaterialBits;
  static const int maxFileNameBytes = FileCryptoFormat.maxFileNameBytes;
  static const int maxMediaTypeBytes = FileCryptoFormat.maxMediaTypeBytes;

  late final FileCryptoStreamSupport _support;
  late final FileCryptoStreamPlanner _planner;
  late final FileCryptoStreamEncryptor _encryptor;
  late final FileCryptoStreamDecryptor _decryptor;

  ToolboxCryptoFileKdfCost kdfCostForStrength(ToolboxCryptoStrength strength) =>
      _planner.kdfCostForStrength(strength);

  ToolboxCryptoFileKdfCost inspectHeaderPrefix(Uint8List prefix) =>
      _planner.inspectHeaderPrefix(prefix);

  int estimateMaximumEnvelopeLength({
    required int plainLength,
    ToolboxCryptoAlgorithm algorithm = ToolboxCryptoAlgorithm.xchacha20Poly1305,
    ToolboxCryptoKeyBits keyBits = ToolboxCryptoKeyBits.bits256,
    int derivedKeyMaterialBits = 256,
    List<ToolboxCryptoCascadeCipher>? cascade,
    ToolboxCryptoFilePaddingPolicy paddingPolicy =
        ToolboxCryptoFilePaddingPolicy.compact,
    int? fixedTargetBytes,
    int maximumRandomCoverChunks = 0,
    String? recipientPublicKeyText,
  }) => _planner.estimateMaximumEnvelopeLength(
    plainLength: plainLength,
    algorithm: algorithm,
    keyBits: keyBits,
    derivedKeyMaterialBits: derivedKeyMaterialBits,
    cascade: cascade,
    paddingPolicy: paddingPolicy,
    fixedTargetBytes: fixedTargetBytes,
    maximumRandomCoverChunks: maximumRandomCoverChunks,
    recipientPublicKeyText: recipientPublicKeyText,
  );

  Future<ToolboxCryptoFileStreamResult> encryptStream({
    required Stream<List<int>> plainStream,
    required int plainLength,
    required ToolboxCryptoStreamWriter write,
    required ToolboxCryptoAlgorithm algorithm,
    required ToolboxCryptoStrength strength,
    required CryptoNativeCredentialHandle? credential,
    Uint8List? keyFileBytes,
    String? fileName,
    String? mediaType,
    ToolboxCryptoKeyBits keyBits = ToolboxCryptoKeyBits.bits256,
    int derivedKeyMaterialBits = 256,
    List<ToolboxCryptoCascadeCipher>? cascade,
    ToolboxCryptoFilePaddingPolicy paddingPolicy =
        ToolboxCryptoFilePaddingPolicy.compact,
    int? fixedTargetBytes,
    int maximumRandomCoverChunks = 0,
    ToolboxCryptoOperationBudget? operationBudget,
    bool inputWaitsAreCancelable = true,
    String? recipientPublicKeyText,
  }) async => _encryptor.encryptStream(
    plainStream: plainStream,
    plainLength: plainLength,
    write: write,
    algorithm: algorithm,
    strength: strength,
    credential: credential,
    keyFileBytes: keyFileBytes,
    fileName: fileName,
    mediaType: mediaType,
    keyBits: keyBits,
    derivedKeyMaterialBits: derivedKeyMaterialBits,
    cascade: cascade,
    paddingPolicy: paddingPolicy,
    fixedTargetBytes: fixedTargetBytes,
    maximumRandomCoverChunks: maximumRandomCoverChunks,
    operationBudget: operationBudget,
    inputWaitsAreCancelable: inputWaitsAreCancelable,
    recipientPublicKeyText: recipientPublicKeyText,
  );

  Future<ToolboxCryptoFileStreamResult> decryptStream({
    required Stream<List<int>> envelopeStream,
    required int envelopeLength,
    required ToolboxCryptoStreamWriter write,
    required CryptoNativeCredentialHandle? credential,
    Uint8List? keyFileBytes,
    ToolboxCryptoFileKdfCost? confirmedKdfCost,
    ToolboxCryptoOperationBudget? operationBudget,
    bool inputWaitsAreCancelable = true,
    CryptoNativeAsymmetricKey? recipientPrivateKey,
  }) async => _decryptor.decryptStream(
    envelopeStream: envelopeStream,
    envelopeLength: envelopeLength,
    write: write,
    credential: credential,
    keyFileBytes: keyFileBytes,
    confirmedKdfCost: confirmedKdfCost,
    operationBudget: operationBudget,
    inputWaitsAreCancelable: inputWaitsAreCancelable,
    recipientPrivateKey: recipientPrivateKey,
  );

  @visibleForTesting
  Future<Uint8List> encryptBytesForTesting({
    required Uint8List plainBytes,
    required ToolboxCryptoAlgorithm algorithm,
    required ToolboxCryptoStrength strength,
    required CryptoNativeCredentialHandle? credential,
    Uint8List? keyFileBytes,
    String? fileName,
    String? mediaType,
    ToolboxCryptoKeyBits keyBits = ToolboxCryptoKeyBits.bits256,
    int derivedKeyMaterialBits = 256,
    List<ToolboxCryptoCascadeCipher>? cascade,
    ToolboxCryptoFilePaddingPolicy paddingPolicy =
        ToolboxCryptoFilePaddingPolicy.compact,
    int? fixedTargetBytes,
    int maximumRandomCoverChunks = 0,
    ToolboxCryptoOperationBudget? operationBudget,
    String? recipientPublicKeyText,
  }) async {
    final output = WipeableChunkAccumulator();
    try {
      await encryptStream(
        plainStream: Stream<List<int>>.value(plainBytes),
        plainLength: plainBytes.length,
        write: (bytes) async => output.add(bytes),
        algorithm: algorithm,
        strength: strength,
        credential: credential,
        keyFileBytes: keyFileBytes,
        fileName: fileName,
        mediaType: mediaType,
        keyBits: keyBits,
        derivedKeyMaterialBits: derivedKeyMaterialBits,
        cascade: cascade,
        paddingPolicy: paddingPolicy,
        fixedTargetBytes: fixedTargetBytes,
        maximumRandomCoverChunks: maximumRandomCoverChunks,
        operationBudget: operationBudget,
        recipientPublicKeyText: recipientPublicKeyText,
      );
      return output.takeBytes();
    } finally {
      output.wipe();
    }
  }

  @visibleForTesting
  Future<Uint8List> decryptBytesForTesting({
    required Uint8List envelopeBytes,
    required CryptoNativeCredentialHandle? credential,
    Uint8List? keyFileBytes,
    ToolboxCryptoFileKdfCost? confirmedKdfCost,
    ToolboxCryptoOperationBudget? operationBudget,
    CryptoNativeAsymmetricKey? recipientPrivateKey,
  }) async {
    final output = WipeableChunkAccumulator();
    try {
      await decryptStream(
        envelopeStream: Stream<List<int>>.value(envelopeBytes),
        envelopeLength: envelopeBytes.length,
        write: (bytes) async => output.add(bytes),
        credential: credential,
        keyFileBytes: keyFileBytes,
        confirmedKdfCost: confirmedKdfCost,
        operationBudget: operationBudget,
        recipientPrivateKey: recipientPrivateKey,
      );
      return output.takeBytes();
    } finally {
      output.wipe();
    }
  }

  @visibleForTesting
  void validateManifestMapForTesting(
    Map<String, Object?> manifest, {
    int kdfProfileId = 0x01,
    int fileFormatVersion = formatVersion,
  }) => _support.validateManifestMapForTesting(
    manifest,
    kdfProfileId: kdfProfileId,
    fileFormatVersion: fileFormatVersion,
  );
}
