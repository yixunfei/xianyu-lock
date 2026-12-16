package app.vocabulary.cipher_vault_toolbox

internal object SecureCommunicationSecretProbe {
    fun verify(): Boolean {
        if (!SecureSecretNative.isAvailable()) return false
        var handle = 0L
        val source = charArrayOf('c', 'v', 't')
        var copied: CharArray? = null
        return try {
            val created = SecureSecretNative.createCredential(source, 64)
            handle = created.handle
            if (created.statusCode != 0 || handle <= 0 || created.protectionCode != 1) return false
            val metadata = SecureSecretNative.credentialMetadata(handle)
            copied = SecureSecretNative.copyCredentialUtf16(handle)
            if (metadata.statusCode != 0 || metadata.protectionCode != 1 ||
                metadata.utf8Length != 3 || source.any { it != '\u0000' } ||
                copied?.contentEquals(charArrayOf('c', 'v', 't')) != true) return false
            if (SecureSecretNative.destroyProtectedSecret(handle) != 0) return false
            val closed = handle
            handle = 0
            SecureSecretNative.credentialMetadata(closed).statusCode != 0
        } catch (_: Exception) {
            false
        } finally {
            source.fill('\u0000')
            copied?.fill('\u0000')
            if (handle != 0L) SecureSecretNative.destroyProtectedSecret(handle)
        }
    }
}
