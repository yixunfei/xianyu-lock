package app.vocabulary.cipher_vault_toolbox

import android.os.SystemClock
import android.provider.Settings
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.filters.SdkSuppress
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/** Tests the actual protected UI with synthetic public codes, never a trust proof. */
@RunWith(AndroidJUnit4::class)
@SdkSuppress(minSdkVersion = 35)
class SecureCommunicationPairingTest {
    @Test(timeout = 30000)
    fun runtimeConfirmationRequiresActiveHostAndNativeBridge() = withActivity { scenario ->
        scenario.onActivity { activity ->
            val plugin = SecureCommunicationPairingPlugin(activity)
            try {
                assertTrue("native ceremony ABI missing", SecureCommunicationPairingNative.available())
                assertFalse(plugin.runtimeAvailable())
                plugin.onHostResumed()
                assertTrue("active protected host must pass the runtime probe", plugin.runtimeAvailable())
                plugin.onHostBackgrounded()
                assertFalse(plugin.runtimeAvailable())
            } finally { plugin.close() }
            assertFalse(plugin.runtimeAvailable())
        }
    }

    @Test(timeout = 30000)
    fun inactiveHostCannotPublishConfirmation() = withActivity { scenario ->
        val code = ByteArray(16) { 0x12 }
        val calls = AtomicInteger()
        scenario.onActivity { activity ->
            SecureCommunicationPairingDialog(activity,
                SecureCommunicationPairingNative.Challenge(1, code), { false }) { status, handle ->
                assertEquals("unavailable", status)
                assertEquals(0L, handle)
                calls.incrementAndGet()
            }.show()
        }
        assertEquals(1, calls.get())
        assertTrue(code.all { it == 0.toByte() })
    }

    @Test(timeout = 30000)
    fun inputPolicyChangeClosesPairingWithoutIssuingProof() = withActivity { scenario ->
        val code = ByteArray(16) { 0x34 }
        val done = CountDownLatch(1)
        val calls = AtomicInteger()
        lateinit var dialog: SecureCommunicationPairingDialog
        scenario.onActivity { activity ->
            dialog = SecureCommunicationPairingDialog(activity,
                SecureCommunicationPairingNative.Challenge(1, code), { true }) { status, handle ->
                assertEquals("unavailable", status)
                assertEquals(0L, handle)
                calls.incrementAndGet()
                done.countDown()
            }
            dialog.show()
        }
        SystemClock.sleep(400)
        assertEquals("window must remain open before revocation", 1L, done.count)
        scenario.onActivity { it.contentResolver.notifyChange(Settings.Secure.getUriFor(Settings.Secure.DEFAULT_INPUT_METHOD), null) }
        assertTrue(done.await(3, TimeUnit.SECONDS))
        scenario.onActivity { dialog.dismiss() }
        assertEquals(1, calls.get())
        assertTrue(code.all { it == 0.toByte() })
    }

    @Test(timeout = 30000)
    fun fabricatedNativeInvitationHandlesNeverCreateAChallenge() {
        assertNull(SecureCommunicationPairingNative.begin(1, 2))
        assertFalse(SecureCommunicationPairingNative.confirm(1, ByteArray(16)))
    }

    private fun withActivity(action: (ActivityScenario<MainActivity>) -> Unit) {
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            val deadline = SystemClock.elapsedRealtime() + 5000
            var ready = false
            while (!ready && SystemClock.elapsedRealtime() < deadline) {
                scenario.onActivity { ready = it.hasWindowFocus() && it.window.decorView.rootWindowInsets != null }
                if (!ready) SystemClock.sleep(20)
            }
            assertTrue("host window not ready", ready)
            action(scenario)
        }
    }
}
