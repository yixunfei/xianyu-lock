import '../../../i18n/app_i18n.dart';
import '../../../features/secure_communication/domain/communication_artifact.dart';

/// Display labels stay in the UI; wire kind identifiers remain stable.
String communicationArtifactLabel(String kind, {required AppI18n i18n}) {
  final key = SecureCommunicationArtifact.kinds.contains(kind)
      ? kind
      : 'unknown';
  return i18n.t('toolbox.crypto.secure_communication.artifact.$key');
}
