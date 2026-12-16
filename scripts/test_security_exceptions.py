import datetime
import unittest
from check_security_exceptions import validate


class ExceptionPolicyTest(unittest.TestCase):
    def setUp(self):
        self.record = dict(advisory="RUSTSEC-2023-0071", package="rsa", version="0.9.10",
                           expires="2026-11-24", approved="approved", reason="local only",
                           review="advisory", follow_up="review before renewal")
        self.packages = [dict(name="rsa", version="0.9.10")]

    def check(self, day, ignored=None):
        return validate([self.record], ignored or [self.record["advisory"]], self.packages, day)

    def test_expiration_boundary(self):
        self.assertEqual(self.check(datetime.date(2026, 11, 23)), [])
        self.assertTrue(self.check(datetime.date(2026, 11, 24)))

    def test_unreviewed_ignore_and_changed_package_fail(self):
        self.assertTrue(self.check(datetime.date(2026, 10, 24), ["RUSTSEC-UNKNOWN"]))
        self.packages[0]["version"] = "0.9.11"
        self.assertTrue(self.check(datetime.date(2026, 10, 24)))


if __name__ == "__main__":
    unittest.main()
