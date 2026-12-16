# Loopback TLS tests

Dart and Python tests generate independent, random TLS material in
`.dart_tool/loopback-tls/` on first use. Run `python test/secure_communication/fixtures/prepare_tls.py`
from the project root to prepare it explicitly. Only the certificate for the
second, untrusted issuer is retained. The server binds to a loopback port.

The client still checks the certificate, host and HTTP response. After the
one-year certificates expire, remove only that generated directory and run
the tests again. Never use the generated files for deployment or commit them.
