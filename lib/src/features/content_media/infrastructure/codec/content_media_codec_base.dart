import 'package:meta/meta.dart';

import '../../../../services/toolbox_crypto_service.dart';

@internal
abstract class ContentMediaCodecBase {
  final ToolboxCryptoService contentMediaCryptoService = ToolboxCryptoService();
}
