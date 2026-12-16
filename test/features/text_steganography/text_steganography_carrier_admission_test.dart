import 'dart:async';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/text_steganography/application/text_steganography_ports.dart';
import 'package:cipher_vault_toolbox/src/features/text_steganography/domain/text_steganography_application_models.dart';
import 'package:cipher_vault_toolbox/src/features/text_steganography/domain/text_steganography_models.dart';
import 'package:cipher_vault_toolbox/src/features/text_steganography/infrastructure/text_steganography_carrier_admission.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  _registerSelectionTests();
  _registerOversizedWindowTests();
  _registerWindowCapacityTests();
  _registerRejectionAndCancellationTests();
}

void _registerSelectionTests() {
  const planner = DeterministicTextSteganographyCarrierAdmissionPlanner(
    inspectCarriers: _testInspection,
  );

  test('keeps a bounded ordinary pool identity-stable', () async {
    final carriers = List<String>.generate(
      12,
      (index) => 'fix(api): 修复 API边界 $index',
    );
    final plan = await _plan(planner, carriers);

    expect(plan.admittedIndices, <int>[...List<int>.generate(12, (i) => i)]);
    expect(plan.passthroughCount, 0);
    expect(plan.merge(carriers, carriers), same(carriers));
  });

  test(
    'retains compatible zero-capacity carriers and passthrough rows',
    () async {
      final oversized = List<String>.filled(401, '汉').join();
      final carriers = <String>[
        'unusable 修复 API边界逻辑',
        oversized,
        'plain',
        'unusable 修复 API边界变化',
      ];

      final plan = await _plan(planner, carriers, oversizedCarrierCount: 1);

      expect(plan.compatibleCarrierCount, 2);
      expect(plan.oversizedCarrierCount, 1);
      expect(plan.admittedIndices, <int>[0, 3]);
      expect(plan.select(carriers), <String>[carriers[0], carriers[3]]);
      expect(plan.merge(carriers, <String>['first', 'last']), <String>[
        'first',
        oversized,
        'plain',
        'last',
      ]);
    },
  );

  test(
    'selects at most the native limit and excludes oversized entries',
    () async {
      final carriers = List<String>.generate(
        TextSteganographyProfile.maximumCarriers + 32,
        (index) => index == 4
            ? List<String>.filled(401, 'x').join()
            : 'fix(api): 修复 API边界 $index',
      );
      final plan = await _plan(planner, carriers, oversizedCarrierCount: 1);

      expect(plan.admittedCount, TextSteganographyProfile.maximumCarriers);
      expect(plan.passthroughCount, 32);
      expect(plan.admittedIndices, isNot(contains(4)));
      expect(
        plan.select(carriers).every((value) => value.length <= 400),
        isTrue,
      );
    },
  );
}

void _registerOversizedWindowTests() {
  const planner = DeterministicTextSteganographyCarrierAdmissionPlanner(
    inspectCarriers: _testInspection,
  );
  test(
    'oversized pools prefer capacity and ignore incomplete windows',
    () async {
      const windowSize =
          TextSteganographyProfile.probabilityAdmissionWindowCarriers;
      const limit = TextSteganographyProfile.maximumCarriers;
      final carriers = List<String>.generate(limit + windowSize + 32, (index) {
        if (index < windowSize) {
          return 'unusable 修复 API边界 $index';
        }
        if (index >= limit + windowSize) {
          return 'plain $index';
        }
        return 'fix(api): 修复 API边界 $index';
      });

      final plan = await _plan(planner, carriers);

      expect(
        plan.admittedIndices,
        List<int>.generate(limit, (index) => index + windowSize),
      );
      expect(plan.admittedCount % windowSize, 0);
    },
  );

  test(
    'oversized pools preserve first-index ordering for equal windows',
    () async {
      const limit = TextSteganographyProfile.maximumCarriers;
      final carriers = List<String>.generate(
        limit + 1024,
        (index) => 'fix(api): 修复 API边界 $index',
      );

      final plan = await _plan(planner, carriers);

      expect(plan.admittedIndices, List<int>.generate(limit, (index) => index));
    },
  );

  test(
    'selects a complete trailing usable window after bad prefixes',
    () async {
      final carriers = List<String>.generate(
        TextSteganographyProfile.maximumCarriers + 512,
        (index) => index < TextSteganographyProfile.maximumCarriers
            ? 'unusable 修复 API边界 $index'
            : 'fix(api): 修复 API边界 $index',
      );

      final plan = await _plan(planner, carriers);

      expect(
        plan.admittedIndices,
        List<int>.generate(
          512,
          (index) => TextSteganographyProfile.maximumCarriers + index,
        ),
      );
    },
  );
}

void _registerWindowCapacityTests() {
  const planner = DeterministicTextSteganographyCarrierAdmissionPlanner(
    inspectCarriers: _testInspection,
  );
  test(
    'caps more than 48 qualifying windows without losing stable capacity order',
    () async {
      const windowSize =
          TextSteganographyProfile.probabilityAdmissionWindowCarriers;
      const windowLimit =
          TextSteganographyProfile.maximumCarriers ~/ windowSize;
      final carriers = List<String>.generate((windowLimit + 4) * windowSize, (
        index,
      ) {
        final window = index ~/ windowSize;
        if (window == 5) return 'unusable 修复 API边界 $index';
        if (window == 50) return 'medium 修复 API边界 $index';
        return 'fix(api): 修复 API边界 $index';
      });

      final plan = await _plan(planner, carriers);

      final expectedWindows = <int>[
        for (var window = 0; window <= windowLimit; window += 1)
          if (window != 5) window,
      ];
      final expectedIndices = <int>[
        for (final window in expectedWindows)
          ...List<int>.generate(
            windowSize,
            (index) => window * windowSize + index,
          ),
      ];
      expect(plan.admittedCount, TextSteganographyProfile.maximumCarriers);
      expect(plan.admittedIndices, expectedIndices);
    },
  );

  test('mirrors the native Chinese long-form profile boundary', () async {
    final carriers = <String>[
      '　含有汉字的一行正文',
      '　　另一行中文正文',
      '没有全角缩进的中文',
      '　　　三个全角缩进',
      '　ASCII only',
      '　危险${String.fromCharCode(0x200b)}字符',
      '　${List<String>.filled(132, '汉').join()}',
    ];

    final plan = await _plan(
      planner,
      carriers,
      profile: TextSteganographyProfileId.chineseLongform,
    );

    expect(plan.profile, TextSteganographyProfileId.chineseLongform);
    expect(plan.admittedIndices, <int>[0, 1]);
    expect(plan.compatibleCarrierCount, 2);
    expect(plan.passthroughCount, 5);
  });
}

void _registerRejectionAndCancellationTests() {
  const planner = DeterministicTextSteganographyCarrierAdmissionPlanner(
    inspectCarriers: _testInspection,
  );

  test(
    'selection and merge are deterministic across repeated planning',
    () async {
      final carriers = List<String>.generate(
        TextSteganographyProfile.maximumCarriers + 4,
        (index) => 'fix(api): 修复 API边界 $index',
      );
      final first = await _plan(planner, carriers);
      final second = await _plan(planner, carriers);

      expect(second.admittedIndices, first.admittedIndices);
      final transformed = first
          .select(carriers)
          .map((value) => '$value。')
          .toList();
      final merged = first.merge(carriers, transformed);
      expect(merged.length, carriers.length);
      expect(merged[first.admittedIndices.first], endsWith('。'));
      expect(merged.last, carriers.last);
    },
  );

  test(
    'reports no admitted candidates without dropping the public pool',
    () async {
      final carriers = List<String>.generate(25_000, (index) => 'plain $index');
      final plan = await _plan(planner, carriers);

      expect(plan.admittedCount, 0);
      expect(plan.passthroughCount, carriers.length);
      expect(plan.select(carriers), isEmpty);
    },
  );

  test(
    'does not admit a carrier rejected by the native Unicode policy',
    () async {
      final invalid = 'fix(api): 修复 API边界 ${String.fromCharCode(0xfe20)}';
      final nonHanGap = 'fix(api): API boundary ${String.fromCharCode(0x4dc0)}';
      final carriers = <String>[invalid, nonHanGap, 'fix(api): 修复 API边界逻辑'];

      final plan = await _plan(planner, carriers);

      expect(plan.admittedIndices, <int>[2]);
      expect(plan.passthroughCount, 2);
    },
  );

  test('cooperatively cancels a large public admission scan', () async {
    final carriers = List<String>.generate(
      5000,
      (index) => 'fix(api): 修复 API边界 $index',
    );
    final cancellation = TextSteganographyCancellationSignal();

    final operation = planner.plan(
      carriers,
      profile: TextSteganographyProfileId.technicalStatus,
      oversizedCarrierCount: 0,
      cancellation: cancellation,
    );
    scheduleMicrotask(cancellation.cancel);

    await expectLater(
      operation,
      throwsA(
        isA<TextSteganographyCarrierImportException>().having(
          (error) => error.code,
          'code',
          TextSteganographyCarrierImportErrorCode.cancelled,
        ),
      ),
    );
  });
}

Uint64List _testInspection(
  List<String> carriers,
  TextSteganographyProfileId profile,
) => Uint64List.fromList(<int>[
  for (final carrier in carriers)
    carrier.startsWith('unusable ')
        ? 0
        : carrier.startsWith('medium ')
        ? 32768
        : 65536,
]);

Future<TextSteganographyCarrierAdmissionPlan> _plan(
  DeterministicTextSteganographyCarrierAdmissionPlanner planner,
  List<String> carriers, {
  TextSteganographyProfileId profile =
      TextSteganographyProfileId.technicalStatus,
  int oversizedCarrierCount = 0,
}) {
  return planner.plan(
    carriers,
    profile: profile,
    oversizedCarrierCount: oversizedCarrierCount,
    cancellation: TextSteganographyCancellationSignal(),
  );
}
