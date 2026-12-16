import 'dart:typed_data';

import '../../../../services/crypto_native/crypto_native.dart';
import '../service/veracrypt_contracts.dart';
import '../service/veracrypt_creation_contracts.dart';

// Snapshot user-editable inputs on the owning isolate. Keyfile pools are
// wiped when the operation settles, independently of the page's originals.
ToolboxVeraCryptKeyFileInspectionResult? _snapshotKeyFile(
  ToolboxVeraCryptKeyFileInspectionResult? source,
) {
  if (source == null) return null;
  final pool = source.veracryptKeyfilePool;
  final legacy = source.veracryptLegacyKeyfilePool;
  return ToolboxVeraCryptKeyFileInspectionResult(
    fileName: source.fileName,
    fileSize: source.fileSize,
    bytesHashed: source.bytesHashed,
    maxBytesHashed: source.maxBytesHashed,
    sha256Preview: source.sha256Preview,
    veracryptKeyfilePool: pool == null ? null : Uint8List.fromList(pool),
    veracryptLegacyKeyfilePool: legacy == null
        ? null
        : Uint8List.fromList(legacy),
  );
}

List<ToolboxVeraCryptCreateFileSource> _snapshotFiles(
  List<ToolboxVeraCryptCreateFileSource> files,
) => files
    .map(
      (source) => ToolboxVeraCryptCreateFileSource(
        path: source.path,
        name: source.name,
        size: source.size,
        expectedSha256: Uint8List.fromList(source.expectedSha256),
      ),
    )
    .toList(growable: false);

ToolboxVeraCryptCreateFileRequest veraCryptCreateWorkerRequest(
  ToolboxVeraCryptCreateFileRequest request,
  CryptoNativeCredentialHandle outer,
  CryptoNativeCredentialHandle? hidden,
) {
  final hiddenRequest = request.hiddenVolume;
  return ToolboxVeraCryptCreateFileRequest(
    destinationPath: request.destinationPath,
    totalSize: request.totalSize,
    credential: outer,
    files: _snapshotFiles(request.files),
    pim: request.pim,
    keyFile: _snapshotKeyFile(request.keyFile),
    kdf: request.kdf,
    cipherChain: request.cipherChain,
    format: request.format,
    iterationOverrideForTesting: request.iterationOverrideForTesting,
    argon2MemoryKiBOverrideForTesting:
        request.argon2MemoryKiBOverrideForTesting,
    hiddenVolume: hiddenRequest == null
        ? null
        : ToolboxVeraCryptHiddenVolumeCreateRequest(
            size: hiddenRequest.size,
            credential: hidden!,
            files: _snapshotFiles(hiddenRequest.files),
            pim: hiddenRequest.pim,
            keyFile: _snapshotKeyFile(hiddenRequest.keyFile),
            kdf: hiddenRequest.kdf,
            cipherChain: hiddenRequest.cipherChain,
            iterationOverrideForTesting:
                hiddenRequest.iterationOverrideForTesting,
            argon2MemoryKiBOverrideForTesting:
                hiddenRequest.argon2MemoryKiBOverrideForTesting,
          ),
  );
}
