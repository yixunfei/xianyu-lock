/// Single source of truth for the current private steganography wire format.
///
/// The project intentionally does not retain readers for earlier unpublished
/// formats. Every component below therefore describes only the current writer
/// and reader generation.
abstract final class SteganographyWireFormat {
  static const String blockMagic = 'CVSB';
  static const int blockVersion = 1;
  static const int blockFlags = 0;
  static const String blockChecksumDomain =
      'cipher-vault/steganography/block-checksum/v1';

  static const int payloadVersion = 1;
  static const String payloadAadDomain =
      'cipher-vault/steganography/payload-aad/v1';

  static const String locatorGuardedMagic = 'CVSL';
  static const int locatorVersion = 1;
  static const int signalVersion = 1;

  static const String prfSuiteDomain =
      'cipher-vault/steganography/prf-suite/v1';
  static const String prfSuiteLayerDomain =
      'cipher-vault/steganography/prf-suite/v1/layer';
  static const String publicPolicyRoundMaterialDomain =
      'cipher-vault/steganography/position-prp/round-material/v1';

  static const String preparedPayloadBindingDomain = 'prepared-payload-v1';
  static const String preparedRevealBindingDomain = 'prepared-reveal-v1';
  static const String preparedLocatorBindingDomain = 'prepared-locator-v1';
  static const String locatorReadPlanBindingDomain = 'locator-read-plan-v1';
}
