import 'dart:async';

import 'package:cipher_vault_toolbox/src/features/text_steganography/application/text_steganography_controller.dart';
import 'package:cipher_vault_toolbox/src/features/text_steganography/application/text_steganography_job_runner.dart';
import 'package:cipher_vault_toolbox/src/features/text_steganography/application/text_steganography_output_port.dart';
import 'package:cipher_vault_toolbox/src/features/text_steganography/application/text_steganography_ports.dart';
import 'package:cipher_vault_toolbox/src/features/text_steganography/application/text_steganography_session.dart';
import 'package:cipher_vault_toolbox/src/features/text_steganography/domain/text_steganography_application_models.dart';
import 'package:cipher_vault_toolbox/src/features/text_steganography/domain/text_steganography_models.dart';
import 'package:cipher_vault_toolbox/src/features/text_steganography/infrastructure/text_steganography_carrier_text_importer.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/secure_secret/secure_secret_models.dart';
import 'package:cipher_vault_toolbox/src/ui/features/text_steganography/text_steganography_secret_interactor.dart';

List<String> textSteganographyTestCarriers(int count) => List<String>.generate(
  count,
  (index) => 'fix(api): 修复 API边界 $index',
  growable: false,
);

final class FakeTextSteganographyImporter
    implements TextSteganographyCarrierImporter {
  FakeTextSteganographyImporter(this.carriers);

  final List<String> carriers;

  @override
  Future<TextSteganographyCarrierBatch> read(
    TextSteganographyCarrierImportRequest request, {
    required TextSteganographyCancellationSignal cancellation,
  }) async {
    cancellation.throwIfCancelled();
    return TextSteganographyCarrierBatch(
      carriers: carriers,
      displayName: request.displayName,
      sourceBytes: request.declaredBytes,
    );
  }
}

final class FakeTextSteganographyKeyProvider
    implements TextSteganographyKeyProvider {
  final List<FakeTextSteganographyKeyHandle> issued =
      <FakeTextSteganographyKeyHandle>[];

  @override
  Future<CryptoNativeKeyHandle?> acquireKey(
    TextSteganographyProfileId profile,
  ) async {
    final key = FakeTextSteganographyKeyHandle();
    issued.add(key);
    return key;
  }
}

final class FakeTextSteganographySessionFactory
    implements TextSteganographySessionFactory {
  FakeTextSteganographySessionFactory(this.session);

  final FakeTextSteganographySession session;

  @override
  TextSteganographySession create(
    CryptoNativeKeyHandle key,
    TextSteganographyProfileId profile,
  ) => session;
}

final class FakeTextSteganographySession implements TextSteganographySession {
  FakeTextSteganographySession({
    this.encodeJob,
    this.decodeJob,
    this.profile = TextSteganographyProfileId.technicalStatus,
  });

  final TextSteganographyProfileId profile;
  final TextSteganographyEncodeJob? encodeJob;
  final TextSteganographyDecodeJob? decodeJob;
  int disposeCalls = 0;

  @override
  TextSteganographyEncodeResult encode({
    required List<String> carriers,
    required TextSteganographyPayloadHandle payload,
    TextSteganographyBucket? bucket,
  }) => throw UnimplementedError();

  @override
  TextSteganographyDecodeResult decode(List<String> carriers) =>
      throw UnimplementedError();

  @override
  TextSteganographyEncodeJob startEncode({
    required List<String> carriers,
    required TextSteganographyPayloadHandle payload,
    TextSteganographyBucket? bucket,
  }) {
    return encodeJob ??
        ImmediateTextSteganographyEncodeJob(
          result: TextSteganographyEncodeResult(
            carriers: carriers,
            bucket: bucket ?? TextSteganographyBucket.small,
            requiredCarriers:
                profile.transportFormat == TextSteganographyTransportFormat.cvc1
                ? profile.minimumCarriersForPayload(payload.utf8Length)
                : (bucket ?? TextSteganographyBucket.small).requiredCarriers,
            eligibleCarriers: carriers.length,
            profile: profile,
          ),
        );
  }

  @override
  TextSteganographyDecodeJob startDecode(List<String> carriers) {
    return decodeJob ?? (throw StateError('No decode job configured.'));
  }

  @override
  void dispose() {
    disposeCalls += 1;
  }
}

final class ImmediateTextSteganographyEncodeJob
    implements TextSteganographyEncodeJob {
  ImmediateTextSteganographyEncodeJob({required this.result});

  final TextSteganographyEncodeResult result;
  int consumeCalls = 0;
  int disposeCalls = 0;

  @override
  TextSteganographyJobSnapshot poll() => TextSteganographyJobSnapshot(
    operation: TextSteganographyJobOperation.encode,
    status: TextSteganographyJobStatus.succeeded,
    phase: TextSteganographyJobPhase.complete,
    errorCode: 0,
    completed: result.carriers.length,
    total: result.carriers.length,
    resultBytes: 16,
    requiredCarriers: result.requiredCarriers,
    eligibleCarriers: result.eligibleCarriers,
    bucket: result.bucket,
    payloadProtectionCode: 0,
  );

  @override
  bool cancel() => true;

  @override
  TextSteganographyEncodeResult consume() {
    consumeCalls += 1;
    return result;
  }

  @override
  void dispose() {
    disposeCalls += 1;
  }
}

final class CancellableTextSteganographyEncodeJob
    implements TextSteganographyEncodeJob {
  CancellableTextSteganographyEncodeJob({required this.carriers});

  final List<String> carriers;
  final Completer<void> firstPoll = Completer<void>();
  bool cancelled = false;
  int cancelCalls = 0;
  int disposeCalls = 0;

  @override
  TextSteganographyJobSnapshot poll() {
    if (!firstPoll.isCompleted) {
      firstPoll.complete();
    }
    return TextSteganographyJobSnapshot(
      operation: TextSteganographyJobOperation.encode,
      status: cancelled
          ? TextSteganographyJobStatus.cancelled
          : TextSteganographyJobStatus.running,
      phase: TextSteganographyJobPhase.rank,
      errorCode: 0,
      completed: cancelled ? 1 : 0,
      total: 10,
      resultBytes: 0,
      requiredCarriers: TextSteganographyBucket.small.requiredCarriers,
      eligibleCarriers: 0,
      bucket: TextSteganographyBucket.small,
      payloadProtectionCode: 0,
    );
  }

  @override
  bool cancel() {
    cancelCalls += 1;
    cancelled = true;
    return true;
  }

  @override
  TextSteganographyEncodeResult consume() => throw StateError('cancelled');

  @override
  void dispose() {
    disposeCalls += 1;
  }
}

final class ImmediateTextSteganographyDecodeJob
    implements TextSteganographyDecodeJob {
  ImmediateTextSteganographyDecodeJob({required this.result});

  final TextSteganographyDecodeResult result;
  int disposeCalls = 0;

  @override
  TextSteganographyJobSnapshot poll() => TextSteganographyJobSnapshot(
    operation: TextSteganographyJobOperation.decode,
    status: TextSteganographyJobStatus.succeeded,
    phase: TextSteganographyJobPhase.complete,
    errorCode: 0,
    completed: result.requiredCarriers,
    total: result.requiredCarriers,
    resultBytes: 0,
    requiredCarriers: result.requiredCarriers,
    eligibleCarriers: 0,
    bucket: result.bucket,
    payloadProtectionCode: result.payload.protectionCode,
  );

  @override
  bool cancel() => true;

  @override
  TextSteganographyDecodeResult consume() => result;

  @override
  void dispose() {
    disposeCalls += 1;
  }
}

final class FakeTextSteganographySecretInteractor
    implements TextSteganographySecretInteractor {
  FakeTextSteganographySecretInteractor({this.promptCredential});

  final FakeTextSteganographyCredentialHandle? promptCredential;
  ToolboxSecureSecretPrompt? lastPrompt;
  ToolboxSecureSecretReveal? lastReveal;
  TextSteganographyPayloadHandle? revealedCredential;

  @override
  Future<ToolboxSecureSecretResult> promptPayload(
    ToolboxSecureSecretPrompt prompt,
  ) async {
    lastPrompt = prompt;
    final credential = promptCredential;
    return credential == null
        ? ToolboxSecureSecretResult.outcome(ToolboxSecureSecretStatus.cancelled)
        : ToolboxSecureSecretResult.accepted(credential);
  }

  @override
  Future<ToolboxSecureSecretActionResult> revealPayload(
    TextSteganographyPayloadHandle payload,
    ToolboxSecureSecretReveal reveal,
  ) async {
    revealedCredential = payload;
    lastReveal = reveal;
    return const ToolboxSecureSecretActionResult(
      status: ToolboxSecureSecretActionStatus.completed,
    );
  }
}

final class FakeTextSteganographyOutputWriter
    implements TextSteganographyPublicOutputWriter {
  FakeTextSteganographyOutputWriter({this.savedPath = 'encoded.txt'});

  final String? savedPath;
  List<String>? savedCarriers;

  @override
  Future<String?> save(
    List<String> carriers, {
    TextSteganographyCarrierPoolBudget poolBudget =
        TextSteganographyCarrierPoolBudget.defaultBudget,
  }) async {
    savedCarriers = carriers;
    return savedPath;
  }
}

TextSteganographyController createTextSteganographyTestController({
  required TextSteganographyKeyProvider keyProvider,
  required TextSteganographySession session,
  required TextSteganographyCarrierImporter importer,
  TextSteganographyCarrierTextImporter textImporter =
      const BoundedTextSteganographyCarrierTextImporter(),
  TextSteganographyProfileId initialProfile =
      TextSteganographyProfileId.technicalStatus,
  TextSteganographyJobRunner? runner,
}) {
  return TextSteganographyController(
    initialProfile: initialProfile,
    keyProvider: keyProvider,
    sessionFactory: FakeTextSteganographySessionFactory(
      session as FakeTextSteganographySession,
    ),
    carrierImporter: importer,
    carrierTextImporter: textImporter,
    admissionPlanner: const FakeTextSteganographyAdmissionPlanner(),
    jobRunner:
        runner ??
        TextSteganographyJobRunner(
          delay: (_) async {},
          operationTimeout: const Duration(seconds: 2),
        ),
  );
}

final class FakeTextSteganographyAdmissionPlanner
    implements TextSteganographyCarrierAdmissionPlanner {
  const FakeTextSteganographyAdmissionPlanner();

  @override
  Future<TextSteganographyCarrierAdmissionPlan> plan(
    List<String> carriers, {
    required TextSteganographyProfileId profile,
    required int oversizedCarrierCount,
    required TextSteganographyCancellationSignal cancellation,
  }) async {
    cancellation.throwIfCancelled();
    return TextSteganographyCarrierAdmissionPlan(
      profile: profile,
      sourceCount: carriers.length,
      admittedIndices: List<int>.generate(carriers.length, (index) => index),
      compatibleCarrierCount: carriers.length,
      oversizedCarrierCount: oversizedCarrierCount,
    );
  }
}

Future<void> loadTextSteganographyTestCarriers(
  TextSteganographyController controller,
) {
  return controller.importCarriers(
    const TextSteganographyCarrierImportRequest(
      path: 'carriers.txt',
      displayName: 'carriers.txt',
      declaredBytes: 1024,
    ),
  );
}

final class FakeTextSteganographyKeyHandle implements CryptoNativeKeyHandle {
  bool disposed = false;

  @override
  int get handleForNativePlatformUse =>
      disposed ? (throw StateError('disposed')) : 1;

  @override
  int get length => 32;

  @override
  CryptoNativeMemoryProtection get protection =>
      CryptoNativeMemoryProtection.locked;

  @override
  CryptoNativeKeyHandle duplicate() => FakeTextSteganographyKeyHandle();

  @override
  void dispose() {
    disposed = true;
  }
}

final class FakeTextSteganographyCredentialHandle
    implements CryptoNativeCredentialHandle, TextSteganographyPayloadHandle {
  FakeTextSteganographyCredentialHandle({required this.length});

  final int length;
  final List<FakeTextSteganographyCredentialHandle> duplicates =
      <FakeTextSteganographyCredentialHandle>[];
  bool disposed = false;

  @override
  int get handleForNativePlatformUse =>
      disposed ? (throw StateError('disposed')) : 2;

  @override
  CryptoNativeMemoryProtection get protection =>
      CryptoNativeMemoryProtection.locked;

  @override
  int get unicodeScalarLength => length;

  @override
  int get utf16Length => length;

  @override
  int get utf8Length => length;

  @override
  int get protectionCode => protection.code;

  @override
  FakeTextSteganographyCredentialHandle duplicate() {
    final duplicate = FakeTextSteganographyCredentialHandle(length: length);
    duplicates.add(duplicate);
    return duplicate;
  }

  @override
  bool equals(CryptoNativeCredentialHandle other) =>
      other is FakeTextSteganographyCredentialHandle && other.length == length;

  @override
  void dispose() {
    disposed = true;
  }
}
