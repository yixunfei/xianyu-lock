import 'package:cipher_vault_toolbox/src/features/secure_communication/application/public_contact_card_rate_limiter.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  const reserve = PublicContactCardRateLimitOperation.reserve;
  PublicContactCardRateLimiter limiter(DateTime Function() clock) =>
      PublicContactCardRateLimiter(
        clock: clock,
        policies: {
          reserve: PublicContactCardRateLimitPolicy(
            window: const Duration(minutes: 10),
            maximumAttempts: 1,
          ),
        },
      );

  test('clock rollback cannot reset exhausted or new operator buckets', () {
    var now = DateTime.utc(2026, 10, 7);
    final gate = limiter(() => now);
    expect(gate.check(reserve).limited, isFalse);
    now = now.subtract(const Duration(minutes: 20));
    expect(gate.check(reserve).limited, isTrue);
    expect(gate.check(reserve, operatorKey: 'new').limited, isTrue);
    now = DateTime.utc(2026, 10, 7).add(const Duration(minutes: 11));
    expect(gate.check(reserve).limited, isFalse);
  });

  test(
    'identity churn cannot evict a live bucket or grow memory indefinitely',
    () {
      var now = DateTime.utc(2026, 10, 7);
      final gate = limiter(() => now);
      for (var i = 0; i < PublicContactCardRateLimiter.maximumBuckets; i++) {
        expect(gate.check(reserve, operatorKey: '$i').limited, isFalse);
      }
      expect(gate.check(reserve, operatorKey: 'overflow').limited, isTrue);
      expect(gate.check(reserve, operatorKey: '0').limited, isTrue);
      now = now.add(const Duration(minutes: 11));
      expect(gate.check(reserve, operatorKey: 'overflow').limited, isFalse);
      expect(gate.check(reserve, operatorKey: 'x' * 129).limited, isTrue);
    },
  );

  test(
    'recreating a production page keeps the same process admission budget',
    () {
      final first = PublicContactCardRateLimiter.productionDefaults();
      final second = PublicContactCardRateLimiter.productionDefaults();
      expect(identical(first, second), isTrue);
      expect(
        identical(
          first,
          PublicContactCardRateLimiter.productionDefaults(
            clock: () => DateTime.utc(2026),
          ),
        ),
        isFalse,
      );
    },
  );
}
