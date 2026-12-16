import 'dependencies.dart';
import 'support.dart';

void registerCryptoFileStreamResourceExceptionTests(
  CryptoFileStreamTestContext context,
) {
  _registerRejectsOutOfRangeKeyMaterialBeforeStreamOutputOrKDFWork(context);
  _registerRejectsASingleHostileStreamEventAboveTheBufferBudget(context);
  _registerNormalizesHostileEncryptStreamExceptions(context);
  _registerNormalizesHostileEncryptEventAccessFailures(context);
  _registerNormalizesHostileDecryptEventAccessFailures(context);
  _registerNormalizesProducerSpoofedPublicCryptoExceptionsAtEveryBoundary(
    context,
  );
  _registerRejectsAdversarialEmptyEventFanOutBeforeKDFWork(context);
  _registerRejectsTrailingEmptyEventFanOutAfterACompleteEnvelope(context);
  _registerPreservesTheParseFailureWhenStreamCancellationAlsoFails(context);
  _registerTimesOutAndCancelsAnExplicitlyCancelableEncryptInput(context);
  _registerTimesOutAStalledDecryptInputBeforeKDFOrPlaintextOutput(context);
  _registerChecksTheTotalDeadlineImmediatelyAfterSynchronousKDF(context);
  _registerDoesNotAbandonANonCancelableWriterAfterItsDeadline(context);
}

void _registerRejectsOutOfRangeKeyMaterialBeforeStreamOutputOrKDFWork(
  CryptoFileStreamTestContext context,
) {
  test(
    'rejects out-of-range key material before stream, output, or KDF work',
    () async {
      final envelope = context.envelope;
      var scryptInvocations = 0;
      final guardedService = ToolboxCryptoFileStreamService(
        cryptoService: ToolboxCryptoService(
          onArgon2idInvocation: () => scryptInvocations += 1,
        ),
      );
      final invalidLengths = <int>[
        0,
        ToolboxCryptoService.minKeyFileBytes - 1,
        ToolboxCryptoService.maxKeyFileBytes + 1,
      ];

      for (final length in invalidLengths) {
        final invalidKeyFile = Uint8List(length);
        try {
          var encryptListened = false;
          var encryptWrote = false;
          final plainController = StreamController<List<int>>.broadcast(
            onListen: () => encryptListened = true,
          );
          try {
            await expectLater(
              guardedService.encryptStream(
                plainStream: plainController.stream,
                plainLength: 1,
                write: (_) async => encryptWrote = true,
                algorithm: ToolboxCryptoAlgorithm.aesGcm,
                strength: ToolboxCryptoStrength.standard,
                credential: createAutoDisposedNativeTestCredential(
                  'invalid-key-file-passphrase',
                ),
                keyFileBytes: invalidKeyFile,
              ),
              throwsA(
                isA<ToolboxCryptoException>().having(
                  (error) => error.message,
                  'message',
                  'Key file must be absent or contain 32 to 1048576 bytes.',
                ),
              ),
            );
          } finally {
            await plainController.close();
          }
          expect(encryptListened, isFalse, reason: 'length=$length');
          expect(encryptWrote, isFalse, reason: 'length=$length');

          var decryptListened = false;
          var decryptWrote = false;
          final envelopeController = StreamController<List<int>>.broadcast(
            onListen: () => decryptListened = true,
          );
          try {
            await expectLater(
              guardedService.decryptStream(
                envelopeStream: envelopeController.stream,
                envelopeLength: envelope.length,
                write: (_) async => decryptWrote = true,
                credential: createAutoDisposedNativeTestCredential(
                  'invalid-key-file-passphrase',
                ),
                keyFileBytes: invalidKeyFile,
              ),
              throwsA(
                isA<ToolboxCryptoException>().having(
                  (error) => error.message,
                  'message',
                  'Key file must be absent or contain 32 to 1048576 bytes.',
                ),
              ),
            );
          } finally {
            await envelopeController.close();
          }
          expect(decryptListened, isFalse, reason: 'length=$length');
          expect(decryptWrote, isFalse, reason: 'length=$length');
        } finally {
          invalidKeyFile.fillRange(0, invalidKeyFile.length, 0);
        }
      }
      expect(scryptInvocations, 0);
    },
  );
}

void _registerRejectsASingleHostileStreamEventAboveTheBufferBudget(
  CryptoFileStreamTestContext context,
) {
  test(
    'rejects a single hostile stream event above the buffer budget',
    () async {
      final service = context.service;
      final envelope = context.envelope;
      final hostile = Uint8List(
        ToolboxCryptoFileStreamService.maxStreamEventBytes + 1,
      );
      await expectLater(
        service.decryptStream(
          envelopeStream: Stream<List<int>>.value(hostile),
          envelopeLength: envelope.length,
          write: (_) async {},
          credential: createAutoDisposedNativeTestCredential(
            'stream-test-passphrase',
          ),
        ),
        throwsA(isA<ToolboxCryptoException>()),
      );
    },
  );
}

void _registerNormalizesHostileEncryptStreamExceptions(
  CryptoFileStreamTestContext context,
) {
  test('normalizes hostile encrypt stream exceptions', () async {
    final service = context.service;
    Object? observed;
    try {
      await service.encryptStream(
        plainStream: Stream<List<int>>.error(
          const FileSystemException(
            'hostile stream exposed a secret path',
            r'C:\private\secret.txt',
          ),
        ),
        plainLength: 1,
        write: (_) async {},
        algorithm: ToolboxCryptoAlgorithm.aesGcm,
        strength: ToolboxCryptoStrength.standard,
        credential: createAutoDisposedNativeTestCredential(
          'hostile-stream-passphrase',
        ),
      );
    } on Object catch (error) {
      observed = error;
    }

    expect(observed, isA<ToolboxCryptoException>());
    expect(
      (observed! as ToolboxCryptoException).message,
      'Crypto input stream is invalid.',
    );
    expect(observed.toString(), isNot(contains('secret.txt')));
    expect(observed.toString(), isNot(contains('hostile stream')));
  });
}

void _registerNormalizesHostileEncryptEventAccessFailures(
  CryptoFileStreamTestContext context,
) {
  test('normalizes hostile encrypt event access failures', () async {
    final service = context.service;
    for (final failurePoint in CryptoFileStreamTestHostileListAccess.values) {
      final observed = await cryptoFileStreamTestCaptureFailure(() async {
        await service.encryptStream(
          plainStream: Stream<List<int>>.value(
            CryptoFileStreamTestHostileByteList(failurePoint),
          ),
          plainLength: 1,
          write: (_) async {},
          algorithm: ToolboxCryptoAlgorithm.aesGcm,
          strength: ToolboxCryptoStrength.standard,
          credential: createAutoDisposedNativeTestCredential(
            'hostile-event-passphrase',
          ),
        );
      });

      expect(observed, isA<ToolboxCryptoException>());
      expect(
        (observed as ToolboxCryptoException).message,
        'Crypto input stream is invalid.',
        reason: failurePoint.name,
      );
      expect(
        observed.toString(),
        isNot(contains(cryptoFileStreamTestHostileSecretPath)),
      );
      expect(observed.toString(), isNot(contains('hostile list access')));
    }
  });
}

void _registerNormalizesHostileDecryptEventAccessFailures(
  CryptoFileStreamTestContext context,
) {
  test('normalizes hostile decrypt event access failures', () async {
    final service = context.service;
    final envelope = context.envelope;
    for (final failurePoint in CryptoFileStreamTestHostileListAccess.values) {
      final observed = await cryptoFileStreamTestCaptureFailure(() async {
        await service.decryptStream(
          envelopeStream: Stream<List<int>>.value(
            CryptoFileStreamTestHostileByteList(failurePoint),
          ),
          envelopeLength: envelope.length,
          write: (_) async {},
          credential: createAutoDisposedNativeTestCredential(
            'hostile-event-passphrase',
          ),
        );
      });

      expect(observed, isA<ToolboxCryptoException>());
      expect(
        (observed as ToolboxCryptoException).message,
        'Crypto envelope is invalid.',
        reason: failurePoint.name,
      );
      expect(
        observed.toString(),
        isNot(contains(cryptoFileStreamTestHostileSecretPath)),
      );
      expect(observed.toString(), isNot(contains('hostile list access')));
    }
  });
}

void _registerNormalizesProducerSpoofedPublicCryptoExceptionsAtEveryBoundary(
  CryptoFileStreamTestContext context,
) {
  test(
    'normalizes producer-spoofed public crypto exceptions at every boundary',
    () async {
      final service = context.service;
      final envelope = context.envelope;
      final operations =
          <({String expectedMessage, Future<void> Function() run})>[
            (
              expectedMessage: 'Crypto input stream is invalid.',
              run: () => service.encryptStream(
                plainStream: Stream<List<int>>.error(
                  const ToolboxCryptoException(
                    'spoofed producer error at C:\\private\\stream.bin',
                  ),
                ),
                plainLength: 1,
                write: (_) async {},
                algorithm: ToolboxCryptoAlgorithm.aesGcm,
                strength: ToolboxCryptoStrength.standard,
                credential: createAutoDisposedNativeTestCredential(
                  'spoofed-stream-error-passphrase',
                ),
              ),
            ),
            (
              expectedMessage: 'Crypto envelope is invalid.',
              run: () => service.decryptStream(
                envelopeStream: Stream<List<int>>.error(
                  const ToolboxCryptoException(
                    'spoofed producer error at C:\\private\\stream.bin',
                  ),
                ),
                envelopeLength: envelope.length,
                write: (_) async {},
                credential: createAutoDisposedNativeTestCredential(
                  'spoofed-stream-error-passphrase',
                ),
              ),
            ),
            (
              expectedMessage: 'Crypto input stream is invalid.',
              run: () => service.encryptStream(
                plainStream: Stream<List<int>>.value(
                  CryptoFileStreamTestHostileByteList(
                    CryptoFileStreamTestHostileListAccess.length,
                    spoofCryptoException: true,
                  ),
                ),
                plainLength: 1,
                write: (_) async {},
                algorithm: ToolboxCryptoAlgorithm.aesGcm,
                strength: ToolboxCryptoStrength.standard,
                credential: createAutoDisposedNativeTestCredential(
                  'spoofed-event-error-passphrase',
                ),
              ),
            ),
            (
              expectedMessage: 'Crypto envelope is invalid.',
              run: () => service.decryptStream(
                envelopeStream: Stream<List<int>>.value(
                  CryptoFileStreamTestHostileByteList(
                    CryptoFileStreamTestHostileListAccess.element,
                    spoofCryptoException: true,
                  ),
                ),
                envelopeLength: envelope.length,
                write: (_) async {},
                credential: createAutoDisposedNativeTestCredential(
                  'spoofed-event-error-passphrase',
                ),
              ),
            ),
          ];

      for (final operation in operations) {
        final observed = await cryptoFileStreamTestCaptureFailure(
          operation.run,
        );
        expect(observed, isA<ToolboxCryptoException>());
        expect(
          (observed as ToolboxCryptoException).message,
          operation.expectedMessage,
        );
        expect(observed.toString(), isNot(contains(r'C:\private')));
        expect(observed.toString(), isNot(contains('spoofed producer')));
      }
    },
  );
}

void _registerRejectsAdversarialEmptyEventFanOutBeforeKDFWork(
  CryptoFileStreamTestContext context,
) {
  test('rejects adversarial empty-event fan-out before KDF work', () async {
    final service = context.service;
    final envelope = context.envelope;
    final events = List<List<int>>.filled(
      ToolboxCryptoFileStreamService.maxConsecutiveEmptyStreamEvents + 1,
      const <int>[],
    );
    await expectLater(
      service.decryptStream(
        envelopeStream: Stream<List<int>>.fromIterable(events),
        envelopeLength: envelope.length,
        write: (_) async {},
        credential: createAutoDisposedNativeTestCredential(
          'stream-test-passphrase',
        ),
      ),
      throwsA(isA<ToolboxCryptoException>()),
    );
  });
}

void _registerRejectsTrailingEmptyEventFanOutAfterACompleteEnvelope(
  CryptoFileStreamTestContext context,
) {
  test(
    'rejects trailing empty-event fan-out after a complete envelope',
    () async {
      final service = context.service;
      final envelope = context.envelope;
      final events = <List<int>>[
        envelope,
        ...List<List<int>>.filled(
          ToolboxCryptoFileStreamService.maxConsecutiveEmptyStreamEvents + 1,
          const <int>[],
        ),
      ];
      await expectLater(
        service.decryptStream(
          envelopeStream: Stream<List<int>>.fromIterable(events),
          envelopeLength: envelope.length,
          write: (_) async {},
          credential: createAutoDisposedNativeTestCredential(
            'stream-test-passphrase',
          ),
        ),
        throwsA(isA<ToolboxCryptoException>()),
      );
    },
  );
}

void _registerPreservesTheParseFailureWhenStreamCancellationAlsoFails(
  CryptoFileStreamTestContext context,
) {
  test(
    'preserves the parse failure when stream cancellation also fails',
    () async {
      final service = context.service;
      var cancellationAttempted = false;
      late final StreamController<List<int>> controller;
      controller = StreamController<List<int>>(
        onListen: () {
          // Keep the stream open and trigger the primary parser failure with
          // an invalid byte. The reader must then actively cancel this live
          // subscription from its finally block.
          controller.add(<int>[256]);
        },
        onCancel: () {
          cancellationAttempted = true;
          throw StateError('hostile cancellation');
        },
      );

      await expectLater(
        service.decryptStream(
          envelopeStream: controller.stream,
          envelopeLength: 8,
          write: (_) async {},
          credential: createAutoDisposedNativeTestCredential(
            'stream-test-passphrase',
          ),
        ),
        throwsA(isA<ToolboxCryptoException>()),
      );
      expect(cancellationAttempted, isTrue);
      try {
        await controller.close();
      } on Object {
        // The cancellation failure is intentionally hostile and was already
        // observed through the reader's cleanup path.
      }
    },
  );
}

void _registerTimesOutAndCancelsAnExplicitlyCancelableEncryptInput(
  CryptoFileStreamTestContext context,
) {
  test(
    'times out and cancels an explicitly cancelable encrypt input',
    () async {
      final service = context.service;
      var cancellationAttempted = false;
      final controller = StreamController<List<int>>(
        onCancel: () => cancellationAttempted = true,
      );
      final budget = ToolboxCryptoOperationBudget.forTesting(
        maximumElapsed: const Duration(minutes: 1),
        maximumAsyncWait: const Duration(milliseconds: 25),
      );

      try {
        await expectLater(
          service.encryptStream(
            plainStream: controller.stream,
            plainLength: 1,
            write: (_) async {},
            algorithm: ToolboxCryptoAlgorithm.aesGcm,
            strength: ToolboxCryptoStrength.standard,
            credential: createAutoDisposedNativeTestCredential(
              'stalled-encrypt-passphrase',
            ),
            operationBudget: budget,
            inputWaitsAreCancelable: true,
          ),
          throwsA(cryptoFileStreamTestTimeBudgetExceeded()),
        );
        expect(cancellationAttempted, isTrue);
      } finally {
        await controller.close();
      }
    },
  );
}

void _registerTimesOutAStalledDecryptInputBeforeKDFOrPlaintextOutput(
  CryptoFileStreamTestContext context,
) {
  test(
    'times out a stalled decrypt input before KDF or plaintext output',
    () async {
      final service = context.service;
      var cancellationAttempted = false;
      var writes = 0;
      final controller = StreamController<List<int>>(
        onCancel: () => cancellationAttempted = true,
      );
      final budget = ToolboxCryptoOperationBudget.forTesting(
        maximumElapsed: const Duration(minutes: 1),
        maximumAsyncWait: const Duration(milliseconds: 25),
      );

      try {
        await expectLater(
          service.decryptStream(
            envelopeStream: controller.stream,
            envelopeLength: 8,
            write: (_) async => writes += 1,
            credential: createAutoDisposedNativeTestCredential(
              'stalled-decrypt-passphrase',
            ),
            operationBudget: budget,
            inputWaitsAreCancelable: true,
          ),
          throwsA(cryptoFileStreamTestTimeBudgetExceeded()),
        );
        expect(writes, 0);
        expect(cancellationAttempted, isTrue);
      } finally {
        await controller.close();
      }
    },
  );
}

void _registerChecksTheTotalDeadlineImmediatelyAfterSynchronousKDF(
  CryptoFileStreamTestContext context,
) {
  test('checks the total deadline immediately after synchronous KDF', () async {
    final service = context.service;
    var elapsedReads = 0;
    var writes = 0;
    final budget = ToolboxCryptoOperationBudget.forTesting(
      maximumElapsed: const Duration(seconds: 1),
      maximumAsyncWait: const Duration(milliseconds: 100),
      elapsed: () {
        elapsedReads += 1;
        return elapsedReads >= 3 ? const Duration(seconds: 1) : Duration.zero;
      },
    );

    await expectLater(
      service.encryptStream(
        plainStream: Stream<List<int>>.value(Uint8List.fromList(<int>[1])),
        plainLength: 1,
        write: (_) async => writes += 1,
        algorithm: ToolboxCryptoAlgorithm.aesGcm,
        strength: ToolboxCryptoStrength.standard,
        credential: createAutoDisposedNativeTestCredential(
          'post-kdf-deadline-passphrase',
        ),
        operationBudget: budget,
        inputWaitsAreCancelable: true,
      ),
      throwsA(cryptoFileStreamTestTimeBudgetExceeded()),
    );
    expect(elapsedReads, 3);
    expect(writes, 0);
  });
}

void _registerDoesNotAbandonANonCancelableWriterAfterItsDeadline(
  CryptoFileStreamTestContext context,
) {
  test('does not abandon a non-cancelable writer after its deadline', () async {
    final service = context.service;
    var elapsed = Duration.zero;
    var settled = false;
    final writerStarted = Completer<void>();
    final releaseWriter = Completer<void>();
    final budget = ToolboxCryptoOperationBudget.forTesting(
      maximumElapsed: const Duration(minutes: 1),
      maximumAsyncWait: const Duration(milliseconds: 20),
      elapsed: () => elapsed,
    );
    final operation = service.encryptStream(
      plainStream: Stream<List<int>>.value(Uint8List.fromList(<int>[7])),
      plainLength: 1,
      write: (_) async {
        if (!writerStarted.isCompleted) {
          writerStarted.complete();
          await releaseWriter.future;
        }
      },
      algorithm: ToolboxCryptoAlgorithm.aesGcm,
      strength: ToolboxCryptoStrength.standard,
      credential: createAutoDisposedNativeTestCredential(
        'writer-completion-passphrase',
      ),
      operationBudget: budget,
      inputWaitsAreCancelable: true,
    );
    final completionObserved = operation.then<void>(
      (_) => settled = true,
      onError: (Object _, StackTrace _) => settled = true,
    );

    await writerStarted.future;
    elapsed = const Duration(minutes: 1);
    await Future<void>.delayed(const Duration(milliseconds: 50));
    expect(settled, isFalse);

    releaseWriter.complete();
    await expectLater(
      operation,
      throwsA(cryptoFileStreamTestTimeBudgetExceeded()),
    );
    await completionObserved;
    expect(settled, isTrue);
  });
}
