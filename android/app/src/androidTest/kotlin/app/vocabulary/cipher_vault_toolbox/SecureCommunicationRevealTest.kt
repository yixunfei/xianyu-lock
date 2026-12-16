package app.vocabulary.cipher_vault_toolbox

import android.app.Dialog
import android.graphics.Bitmap
import android.graphics.Canvas
import android.os.SystemClock
import android.provider.Settings
import android.view.WindowManager
import android.view.accessibility.AccessibilityEvent
import android.view.View
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.filters.SdkSuppress
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/** Emulator evidence for the native surface only; no communication capability is enabled. */
@RunWith(AndroidJUnit4::class)
@SdkSuppress(minSdkVersion = 35)
class SecureCommunicationRevealTest {
    @Test(timeout = 30000)
    fun hostRevocationWipesTheCopyAndFinishesOnce() = withActivity { scenario ->
        val active = AtomicBoolean(true)
        val fixture = show(scenario, active)
        active.set(false)
        fixture.awaitRevocation()
        scenario.onActivity { fixture.dialog.dismiss() }
        assertEquals(1, fixture.completions.get())
    }

    @Test(timeout = 30000)
    fun protectedWindowFlagRemovalRevokesTheReveal() = withActivity { scenario ->
        val fixture = show(scenario)
        try {
            scenario.onActivity { it.window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE) }
            fixture.awaitRevocation()
        } finally {
            scenario.onActivity { it.window.addFlags(WindowManager.LayoutParams.FLAG_SECURE) }
        }
    }

    @Test(timeout = 30000)
    fun imeSettingsNotificationRevokesWithoutChangingTheSetting() = withActivity { scenario ->
        val fixture = show(scenario)
        scenario.onActivity {
            it.contentResolver.notifyChange(
                Settings.Secure.getUriFor(Settings.Secure.DEFAULT_INPUT_METHOD), null,
            )
        }
        fixture.awaitRevocation()
    }

    @Test(timeout = 30000)
    fun windowThatNeverObtainsFocusTimesOutWithoutAdmittingContent() = withActivity { scenario ->
        val revoked = CountDownLatch(1)
        val admitted = AtomicBoolean(false)
        lateinit var monitor: SecureCommunicationSurfaceMonitor
        scenario.onActivity {
            monitor = SecureCommunicationSurfaceMonitor(it, { true }, revoked::countDown)
            assertTrue(monitor.start())
            monitor.attach(checkNotNull(Dialog(it).window)) { admitted.set(true) }
        }
        try {
            assertTrue("empty window did not expire", revoked.await(3, TimeUnit.SECONDS))
            assertFalse(admitted.get())
        } finally {
            scenario.onActivity { monitor.close() }
        }
    }

    @Test(timeout = 30000)
    fun inactiveHostRejectsBeforeShowingAndClearsCharacters() = withActivity { scenario ->
        val characters = "native synthetic test".toCharArray()
        var status: String? = null
        scenario.onActivity {
            SecureCommunicationRevealDialog(it, "Test", "Dismiss", characters, 5, { false }) {
                status = it
            }.show()
        }
        assertEquals("unavailable", status)
        assertTrue(characters.all { it == '\u0000' })
    }

    @Test(timeout = 30000)
    fun secretTextIsAbsentFromAccessibilityNodesAndEvents() = withActivity { scenario ->
        scenario.onActivity {
            val view = CommunicationSecretCanvasView(it)
            val body = "native synthetic test".toCharArray()
            view.reveal(body)
            assertFalse(android.widget.TextView::class.java.isAssignableFrom(view.javaClass))
            val node = view.createAccessibilityNodeInfo()
            assertNull(node.text)
            assertNull(node.contentDescription)
            assertFalse(node.isEditable)
            assertTrue(node.actionList.isEmpty())
            val event = AccessibilityEvent(AccessibilityEvent.TYPE_VIEW_TEXT_CHANGED)
            view.onInitializeAccessibilityEvent(event)
            assertTrue(event.text.isEmpty())
            assertNull(event.beforeText)
            assertNull(event.contentDescription)
            view.clearSecret()
            assertTrue(body.all { it == '\u0000' })
        }
    }

    @Test(timeout = 30000)
    fun replacingTheRevealWipesThePreviousBuffer() = withActivity { scenario ->
        scenario.onActivity {
            val view = CommunicationSecretCanvasView(it)
            val first = "first secret".toCharArray()
            val second = "second secret".toCharArray()
            view.reveal(first)
            view.reveal(second)
            assertTrue(first.all { character -> character == '\u0000' })
            assertTrue(second.any { character -> character != '\u0000' })
            view.clearSecret()
            assertTrue(second.all { character -> character == '\u0000' })
        }
    }

    @Test(timeout = 30000)
    fun detachingTheRevealWipesItsOwnedBuffer() = withActivity { scenario ->
        scenario.onActivity { activity ->
            val characters = "detach wipes secret".toCharArray()
            val view = CommunicationSecretCanvasView(activity)
            val dialog = Dialog(activity).apply { setContentView(view) }
            view.reveal(characters)
            dialog.show()
            assertTrue(view.isAttachedToWindow)
            dialog.dismiss()
            assertFalse(view.isAttachedToWindow)
            assertTrue(characters.all { it == '\u0000' })
        }
    }

    @Test(timeout = 30000)
    fun narrowLayoutWrapsAndDrawsTheOwnedCharacters() = withActivity { scenario ->
        scenario.onActivity { activity ->
            val characters = "wrapped protected body".toCharArray()
            val view = CommunicationSecretCanvasView(activity).apply {
                setPadding(0, 0, 0, 0)
                reveal(characters)
            }
            view.measure(
                View.MeasureSpec.makeMeasureSpec(64, View.MeasureSpec.EXACTLY),
                View.MeasureSpec.makeMeasureSpec(0, View.MeasureSpec.UNSPECIFIED),
            )
            view.layout(0, 0, view.measuredWidth, view.measuredHeight)
            assertTrue("narrow width should wrap into multiple lines", view.measuredHeight > 30)

            val bitmap = Bitmap.createBitmap(
                view.measuredWidth.coerceAtLeast(1),
                view.measuredHeight.coerceAtLeast(1),
                Bitmap.Config.ARGB_8888,
            )
            try {
                view.draw(Canvas(bitmap))
                var paintedPixels = 0
                for (y in 0 until bitmap.height) {
                    for (x in 0 until bitmap.width) {
                        if (bitmap.getPixel(x, y) ushr 24 != 0) paintedPixels++
                    }
                }
                assertTrue("canvas should contain rendered glyph pixels", paintedPixels > 0)
            } finally {
                bitmap.recycle()
                view.clearSecret()
            }
            assertTrue(characters.all { it == '\u0000' })
        }
    }

    private fun show(
        scenario: ActivityScenario<MainActivity>,
        active: AtomicBoolean = AtomicBoolean(true),
    ): RevealFixture {
        val fixture = RevealFixture()
        scenario.onActivity {
            fixture.dialog = SecureCommunicationRevealDialog(
                it, "Communication test", "Dismiss", fixture.characters, 10, active::get,
            ) { status ->
                fixture.status = status
                fixture.completions.incrementAndGet()
                fixture.finished.countDown()
            }
            fixture.dialog.show()
        }
        SystemClock.sleep(400)
        assertEquals(
            "surface must actually remain open before revocation", 1L, fixture.finished.count,
        )
        scenario.onActivity {
            assertTrue("secret content must actually be admitted", fixture.dialog.isShowingProtectedContent)
        }
        assertTrue(fixture.characters.any { it != '\u0000' })
        return fixture
    }

    private fun withActivity(action: (ActivityScenario<MainActivity>) -> Unit) {
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            val deadline = SystemClock.elapsedRealtime() + 5000
            var ready = false
            while (!ready && SystemClock.elapsedRealtime() < deadline) {
                scenario.onActivity {
                    ready = it.hasWindowFocus() && it.window.decorView.rootWindowInsets != null
                }
                if (!ready) SystemClock.sleep(20)
            }
            assertTrue("host window did not become ready within 5s", ready)
            action(scenario)
            InstrumentationRegistry.getInstrumentation().waitForIdleSync()
        }
    }

    private class RevealFixture {
        val characters = "native synthetic test".toCharArray()
        val finished = CountDownLatch(1)
        val completions = AtomicInteger(0)
        lateinit var dialog: SecureCommunicationRevealDialog
        @Volatile var status: String? = null

        fun awaitRevocation() {
            assertTrue("surface did not revoke within 3s", finished.await(3, TimeUnit.SECONDS))
            assertEquals("unavailable", status)
            assertEquals(1, completions.get())
            assertTrue(characters.all { it == '\u0000' })
        }
    }
}
