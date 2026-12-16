// ignore_for_file: unused_element_parameter

import '../../features/file_crypto/file_crypto_page_dependencies.dart';

@visibleForTesting
ToolboxSecurityWorkSpec buildCryptoKeyFileCombineWorkSpecForTesting({
  required String operationId,
  required List<ToolboxCryptoKeyFileInput> entries,
}) => buildCryptoKeyFileCombineWorkSpec(
  operationId: operationId,
  entries: entries,
);
