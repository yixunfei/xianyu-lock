import 'veracrypt_page_contracts.dart';
import 'veracrypt_page_dependencies.dart';
import 'veracrypt_source_picker.dart';

@immutable
final class VeraCryptUiCreatePlan {
  const VeraCryptUiCreatePlan({
    required this.sources,
    required this.credential,
    required this.pim,
    required this.keyFile,
    required this.kdf,
    required this.cipherChain,
    required this.destination,
    required this.totalSize,
    required this.format,
    this.hiddenVolume,
  });

  final List<VeraCryptCreateSource> sources;
  final CryptoNativeCredentialHandle credential;
  final int pim;
  final ToolboxVeraCryptKeyFileInspectionResult? keyFile;
  final ToolboxVeraCryptKdf kdf;
  final ToolboxVeraCryptCipherChain cipherChain;
  final VeraCryptCreateDestination destination;
  final int totalSize;
  final ToolboxVeraCryptCreateFormat format;
  final VeraCryptUiHiddenCreatePlan? hiddenVolume;

  String get suggestedName => destination.fileName;

  void disposeCredentials() {
    credential.dispose();
    hiddenVolume?.credential.dispose();
  }
}

@immutable
final class VeraCryptUiHiddenCreatePlan {
  const VeraCryptUiHiddenCreatePlan({
    required this.sources,
    required this.credential,
    required this.pim,
    required this.keyFile,
    required this.kdf,
    required this.cipherChain,
    required this.size,
  });

  final List<VeraCryptCreateSource> sources;
  final CryptoNativeCredentialHandle credential;
  final int pim;
  final ToolboxVeraCryptKeyFileInspectionResult? keyFile;
  final ToolboxVeraCryptKdf kdf;
  final ToolboxVeraCryptCipherChain cipherChain;
  final int size;
}
