package app.vocabulary.cipher_vault_toolbox

import androidx.annotation.Keep

@Keep
internal object PasswordVaultSecureDirectoryNative {
    private val loaded = try {
        System.loadLibrary("cvt_secure_file_transaction")
        true
    } catch (_: UnsatisfiedLinkError) {
        false
    } catch (_: SecurityException) {
        false
    }

    fun isAvailable(): Boolean = loaded

    @JvmStatic
    external fun openTrustedExclusive(
        rootAbsolutePathUtf8: ByteArray,
        relativePathUtf8: ByteArray
    ): Int

    @JvmStatic
    external fun openTrustedExisting(
        rootAbsolutePathUtf8: ByteArray,
        relativePathUtf8: ByteArray
    ): Int

    @JvmStatic
    external fun closeTrustedDescriptor(descriptor: Int)

    @JvmStatic
    external fun verifyTrustedIdentity(
        rootAbsolutePathUtf8: ByteArray,
        relativePathUtf8: ByteArray,
        expectedDevice: Long,
        expectedInode: Long,
        expectedLength: Long
    ): Int

    @JvmStatic
    external fun renameNoReplace(
        rootAbsolutePathUtf8: ByteArray,
        sourceRelativePathUtf8: ByteArray,
        targetRelativePathUtf8: ByteArray,
        expectedDevice: Long,
        expectedInode: Long,
        expectedLength: Long
    ): Int

    @JvmStatic
    external fun unlinkIdentity(
        rootAbsolutePathUtf8: ByteArray,
        relativePathUtf8: ByteArray,
        expectedDevice: Long,
        expectedInode: Long,
        expectedLength: Long
    ): Int
}
