import 'dart:typed_data';

final class AttachmentMetadata {
  AttachmentMetadata({
    required Uint8List fileId,
    required this.plaintextBytes,
    required this.chunkBytes,
    required this.chunkCount,
    required this.receiving,
  }) : _fileId = Uint8List.fromList(fileId);
  final Uint8List _fileId;
  Uint8List get fileId => Uint8List.fromList(_fileId);
  final int plaintextBytes;
  final int chunkBytes;
  final int chunkCount;
  final bool receiving;
}

typedef AttachmentUploadState = ({int next, bool pending});

abstract interface class AttachmentChunkPort {
  Future<AttachmentMetadata> metadata();
  Future<Uint8List> readCiphertext(int index);
  Future<void> acceptCiphertext(int index, Uint8List ciphertext);
  Future<int> nextMissingChunk();
  Future<bool> hasReceivedChunk(int index);
  Future<AttachmentUploadState> uploadState(Uint8List binding);
  Future<void> beginUpload(Uint8List binding, int index);
  Future<void> abandonUnsentUpload(Uint8List binding, int index);
  Future<void> confirmUpload(Uint8List binding, int index);
}
