package app.vocabulary.cipher_vault_toolbox

import androidx.biometric.BiometricManager
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.StandardMethodCodec
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.nio.ByteBuffer
import java.util.UUID
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/** Requires an enrolled fingerprint: authenticate each real system prompt.
 * On an emulator, use `adb emu finger touch 1` for the enrolled test finger.
 * Only the Flutter transport is replaced; Keystore, prompts, storage and JNI are real.
 */
@RunWith(AndroidJUnit4::class)
class PasswordVaultBiometricBindingTest {
    @Test(timeout = 180000)
    fun enrolledCredentialSurvivesPluginRecreationAndRepeatedUnlock() {
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            val messenger = TestMessenger()
            val localId = "biometric-regression-${UUID.randomUUID()}"
            var plugin: PasswordVaultBiometricBindingPlugin? = null
            val expected = "test-only-credential-中文-😀".toByteArray(Charsets.UTF_8)
            var credential = 0L
            try {
                scenario.onActivity { activity ->
                    assertEquals("Enroll a test fingerprint before running this test", 0,
                        BiometricManager.from(activity).canAuthenticate(
                            BiometricManager.Authenticators.BIOMETRIC_STRONG))
                    assertTrue(SecureSecretNative.isAvailable())
                    val created = SecureSecretNative.createCredentialUtf8(expected.copyOf(), 65536)
                    assertEquals(0, created.statusCode)
                    credential = created.handle
                    plugin = PasswordVaultBiometricBindingPlugin(activity) { false }
                    plugin!!.register(messenger)
                }
                val enrollment = messenger.call(scenario, "enroll", localId, mapOf(
                    "authenticatedVaultId" to "authenticated-test-vault",
                    "viewId" to "test-view",
                    "credentialGeneration" to 1L,
                    "credentialHandle" to credential,
                    "localizedReason" to "Regression: enable vault fingerprint",
                ))
                assertEquals("enrolled", enrollment["status"])
                scenario.onActivity { activity ->
                    SecureSecretNative.destroyProtectedSecret(credential)
                    credential = 0L
                    plugin!!.close()
                    plugin = PasswordVaultBiometricBindingPlugin(activity) { false }
                    plugin!!.register(messenger)
                }
                assertEquals("enrolled", messenger.call(scenario, "inspect", localId)["status"])
                repeat(2) {
                    val result = messenger.call(scenario, "unlock", localId, mapOf(
                        "localizedReason" to "Regression: unlock vault ${it + 1}",
                    ))
                    val handle = (result["handle"] as? Number)?.toLong() ?: 0L
                    try {
                        assertEquals("accepted", result["status"])
                        assertEquals("authenticated-test-vault", result["authenticatedVaultId"])
                        assertEquals("test-view", result["viewId"])
                        assertEquals(1L, (result["credentialGeneration"] as Number).toLong())
                        val actual = SecureSecretNative.copyCredentialUtf8(handle)
                        try { assertArrayEquals(expected, actual) } finally { actual?.fill(0) }
                    } finally {
                        SecureSecretNative.destroyProtectedSecret(handle)
                    }
                    assertEquals("enrolled", messenger.call(scenario, "inspect", localId)["status"])
                }
            } finally {
                expected.fill(0)
                SecureSecretNative.destroyProtectedSecret(credential)
                scenario.onActivity { activity ->
                    plugin?.close()
                    val store = PasswordVaultBiometricBindingStore(activity)
                    store.read(localId)?.let { PasswordVaultBiometricBindingCrypto().delete(it.keyAlias) }
                    store.delete(localId)
                }
            }
        }
    }

    private class TestMessenger : BinaryMessenger {
        private var handler: BinaryMessenger.BinaryMessageHandler? = null

        override fun send(channel: String, message: ByteBuffer?) = error("Unexpected native event")

        override fun send(channel: String, message: ByteBuffer?, callback: BinaryMessenger.BinaryReply?) =
            error("Unexpected native event")

        override fun setMessageHandler(channel: String, handler: BinaryMessenger.BinaryMessageHandler?) {
            this.handler = handler
        }

        fun call(
            scenario: ActivityScenario<MainActivity>,
            method: String,
            localId: String,
            extra: Map<String, Any?> = emptyMap(),
        ): Map<*, *> {
            val requestId = UUID.randomUUID().toString()
            val arguments = mapOf("protocolVersion" to 1, "requestId" to requestId,
                "localVaultId" to localId) + extra
            val completed = CountDownLatch(1)
            var response: Map<*, *>? = null
            scenario.onActivity {
                val encoded = StandardMethodCodec.INSTANCE.encodeMethodCall(MethodCall(method, arguments))
                encoded.flip()
                handler!!.onMessage(encoded) { reply ->
                    reply!!.flip()
                    response = StandardMethodCodec.INSTANCE.decodeEnvelope(reply) as Map<*, *>
                    completed.countDown()
                }
            }
            assertTrue("Timed out waiting for $method fingerprint prompt", completed.await(45, TimeUnit.SECONDS))
            assertEquals(requestId, response!!["requestId"])
            return response!!
        }
    }
}
