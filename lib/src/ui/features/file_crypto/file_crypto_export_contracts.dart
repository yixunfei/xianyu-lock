final class FileCryptoExportCopyResult {
  const FileCryptoExportCopyResult({
    required this.targetPath,
    required this.committed,
  });

  final String targetPath;
  final bool committed;
}
