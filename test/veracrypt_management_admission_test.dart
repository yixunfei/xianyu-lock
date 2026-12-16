import 'dart:io';

import 'package:cipher_vault_toolbox/src/features/veracrypt/infrastructure/access/veracrypt_container_access.dart';
import 'package:cipher_vault_toolbox/src/features/veracrypt/infrastructure/management/veracrypt_management_recovery.dart';
import 'package:cipher_vault_toolbox/src/features/veracrypt/infrastructure/management/veracrypt_mutation_journal_models.dart';
import 'package:cipher_vault_toolbox/src/ui/features/veracrypt/veracrypt_container_access.dart';
import 'package:cipher_vault_toolbox/src/ui/features/veracrypt/veracrypt_management_admission.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  _registerAdmissionClassificationTests();
  _registerAdmissionInspectionTests();
}

void _registerAdmissionClassificationTests() {
  group('VeraCrypt management admission classification', () {
    test('distinguishes native channel unavailability', () {
      final failure = classifyVeraCryptManagementAdmissionFailure(
        const VeraCryptContainerAccessException(
          'unavailable',
          'SYSTEM_ERROR_SENTINEL C:\\secret\\vault.hc',
        ),
        stage: VeraCryptManagementAdmissionStage.identityCapture,
      );

      expect(
        failure,
        VeraCryptManagementAdmissionFailure.nativeChannelUnavailable,
      );
    });

    test('maps writable lease opening failures without preserving details', () {
      for (final code in <String>['open_failed', 'busy', 'unsafe_path']) {
        final failure = classifyVeraCryptManagementAdmissionFailure(
          VeraCryptContainerAccessException(
            code,
            'SYSTEM_ERROR_SENTINEL 0123456789abcdef',
          ),
          stage: VeraCryptManagementAdmissionStage.identityCapture,
        );

        expect(
          failure,
          VeraCryptManagementAdmissionFailure.writableLeaseOpenFailed,
          reason: code,
        );
      }
    });

    test('maps protocol, platform, and unknown capture errors to identity', () {
      final errors = <Object>[
        const VeraCryptContainerAccessException(
          'protocol_error',
          '00112233445566778899aabbccddeeff',
        ),
        PlatformException(
          code: 'SYSTEM_ERROR_SENTINEL',
          message: r'C:\secret\vault.hc',
        ),
        StateError('SYSTEM_ERROR_SENTINEL'),
      ];

      for (final error in errors) {
        expect(
          classifyVeraCryptManagementAdmissionFailure(
            error,
            stage: VeraCryptManagementAdmissionStage.identityCapture,
          ),
          VeraCryptManagementAdmissionFailure.identityCaptureFailed,
        );
      }
    });

    test('maps every journal inspection exception to journal failure', () {
      final error = FileSystemException(
        'SYSTEM_ERROR_SENTINEL',
        r'C:\secret\vault.hc',
      );

      expect(
        classifyVeraCryptManagementAdmissionFailure(
          error,
          stage: VeraCryptManagementAdmissionStage.journalInspection,
        ),
        VeraCryptManagementAdmissionFailure.journalUnsafeOrDamaged,
      );
    });
  });
}

void _registerAdmissionInspectionTests() {
  group('VeraCrypt management admission inspection', () {
    test(
      'fails closed when the journal reports an uninspectable record',
      () async {
        final result = await inspectVeraCryptManagementAdmission(
          containerPath: r'C:\secret\vault.hc',
          writeCapability:
              VeraCryptContainerWriteCapability.nativeStableHandleLease,
          captureIdentity: (_) async => _identity,
          listPending: (identity) async => ToolboxVeraCryptPendingMutationQuery(
            identity: identity,
            pending: const <ToolboxVeraCryptMutationJournalEntry>[],
            journalIssues: const <ToolboxVeraCryptMutationJournalIssue>[
              ToolboxVeraCryptMutationJournalIssue(
                kind: ToolboxVeraCryptMutationJournalIssueKind.damaged,
                operationId: '00112233445566778899aabbccddeeff',
              ),
            ],
          ),
        );

        expect(result.writeCapability, VeraCryptContainerWriteCapability.none);
        expect(result.pendingCount, 0);
        expect(
          result.failure,
          VeraCryptManagementAdmissionFailure.journalUnsafeOrDamaged,
        );
      },
    );

    test('fails closed with a sanitized type when capture throws', () async {
      final result = await inspectVeraCryptManagementAdmission(
        containerPath: r'C:\secret\vault.hc',
        writeCapability:
            VeraCryptContainerWriteCapability.nativeStableHandleLease,
        captureIdentity: (_) async =>
            throw const VeraCryptContainerAccessException(
              'unavailable',
              'SYSTEM_ERROR_SENTINEL 0123456789abcdef',
            ),
        listPending: (_) async => throw StateError('must not be called'),
      );

      expect(
        result.failure,
        VeraCryptManagementAdmissionFailure.nativeChannelUnavailable,
      );
      expect(result.writeCapability, VeraCryptContainerWriteCapability.none);
    });

    test('preserves a successful writable admission', () async {
      final result = await inspectVeraCryptManagementAdmission(
        containerPath: r'C:\safe\vault.hc',
        writeCapability:
            VeraCryptContainerWriteCapability.nativeStableHandleLease,
        captureIdentity: (_) async => _identity,
        listPending: (identity) async => ToolboxVeraCryptPendingMutationQuery(
          identity: identity,
          pending: const <ToolboxVeraCryptMutationJournalEntry>[],
          journalIssues: const <ToolboxVeraCryptMutationJournalIssue>[],
        ),
      );

      expect(
        result.writeCapability,
        VeraCryptContainerWriteCapability.nativeStableHandleLease,
      );
      expect(result.failure, isNull);
      expect(result.pendingCount, 0);
    });
  });
}

const ToolboxVeraCryptContainerIdentity _identity =
    ToolboxVeraCryptContainerIdentity(
      volumeSerial: '0123456789abcdef',
      fileId: '00112233445566778899aabbccddeeff',
      originalLength: 4096,
      headerFingerprint:
          'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
    );
