package app.vocabulary.cipher_vault_toolbox

import android.app.Dialog
import android.content.ClipData
import android.content.ClipboardManager
import android.view.WindowManager
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.filters.SdkSuppress
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

@RunWith(AndroidJUnit4::class)
@SdkSuppress(minSdkVersion = 33)
class ClipboardExpiryDeviceTest {
    @Test(timeout = 45000)
    fun refocusChecksTheExpiredOwnerAndPreservesLaterCopies() {
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            val copy = MainActivity::class.java.getDeclaredMethod(
                "handleClipboardCopy", Any::class.java, Boolean::class.javaPrimitiveType
            ).apply { isAccessible = true }
            for (replace in listOf(false, true)) {
                val focused = CountDownLatch(1)
                val returned = CountDownLatch(1)
                lateinit var destination: Dialog
                scenario.onActivity { activity ->
                    val result = copy.invoke(activity, mapOf(
                        "protocolVersion" to 1, "requestId" to "clipboard-test-01",
                        "text" to "synthetic", "ttlSeconds" to 2,
                    ), true) as Map<*, *>
                    assertEquals("writtenWithPlatformHints", result["status"])
                    assertEquals(true, result["cleanupScheduled"])
                    destination = Dialog(activity).apply {
                        window!!.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
                        window!!.decorView.viewTreeObserver.addOnWindowFocusChangeListener {
                            if (it) focused.countDown()
                        }
                        show()
                    }
                }
                try {
                    assertTrue(focused.await(5, TimeUnit.SECONDS))
                    scenario.onActivity { activity ->
                        assertFalse(activity.hasWindowFocus())
                        val clipboard = activity.getSystemService(ClipboardManager::class.java)!!
                        assertEquals("synthetic", clipboard.primaryClip!!.getItemAt(0).text.toString())
                        if (replace) clipboard.setPrimaryClip(ClipData.newPlainText("later", "replacement"))
                    }
                    Thread.sleep(2200)
                    scenario.onActivity { activity ->
                        assertFalse(activity.hasWindowFocus())
                        activity.window.decorView.viewTreeObserver.addOnWindowFocusChangeListener {
                            if (it) returned.countDown()
                        }
                        destination.dismiss()
                    }
                    assertTrue(returned.await(5, TimeUnit.SECONDS))
                    scenario.onActivity { activity ->
                        val clipboard = activity.getSystemService(ClipboardManager::class.java)!!
                        if (replace) {
                            assertEquals("later", clipboard.primaryClipDescription?.label)
                            clipboard.clearPrimaryClip()
                        } else {
                            assertNull(clipboard.primaryClipDescription)
                        }
                    }
                } finally {
                    scenario.onActivity { destination.dismiss() }
                }
            }
        }
    }
}
