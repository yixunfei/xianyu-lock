import java.io.OutputStream;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.jar.JarFile;

// Verify every payload entry against the pinned leaf certificate.
class VerifyBundleSigner {
    public static void main(String[] args) throws Exception {
        int verified = 0;
        try (var jar = new JarFile(Path.of(args[0]).toFile(), true)) {
            for (var entries = jar.entries(); entries.hasMoreElements();) {
                var entry = entries.nextElement();
                if (entry.isDirectory() || entry.getName().matches(
                        "(?i)META-INF/(MANIFEST[.]MF|[^/]+[.](SF|RSA|DSA|EC))")) continue;
                try (var input = jar.getInputStream(entry)) {
                    input.transferTo(OutputStream.nullOutputStream());
                }
                var signers = entry.getCodeSigners();
                if (signers == null || signers.length != 1) {
                    throw new SecurityException("Missing or ambiguous bundle signer");
                }
                var leaf = signers[0].getSignerCertPath().getCertificates().get(0);
                var digest = MessageDigest.getInstance("SHA-256").digest(leaf.getEncoded());
                if (!HexFormat.of().withUpperCase().formatHex(digest).equals(args[1])) {
                    throw new SecurityException("Unexpected bundle signer");
                }
                verified++;
            }
        }
        if (verified == 0) throw new SecurityException("Bundle has no signed payload");
    }
}
