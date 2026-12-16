package app.vocabulary.cipher_vault_toolbox

import android.app.Activity
import android.content.ContentValues
import android.content.Intent
import android.provider.MediaStore
import android.system.Os
import androidx.activity.result.ActivityResultRegistry
import androidx.activity.result.contract.ActivityResultContract
import androidx.core.app.ActivityOptionsCompat
import androidx.test.core.app.ActivityScenario
import androidx.test.filters.SdkSuppress
import androidx.test.platform.app.InstrumentationRegistry
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.io.File
import java.util.UUID
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit
import org.junit.Assert.*
import org.junit.Test

class AttachmentSourceLifecycleTest {
    @Test(timeout = 90000)
    @SdkSuppress(minSdkVersion = 29)
    fun lateSystemResultCannotSelectTheNextRequestsDocument() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        assertTrue(context.packageName.endsWith(".communication_test"))
        val resolver = context.contentResolver
        fun sample(marker: String) = requireNotNull(resolver.insert(
            MediaStore.Downloads.EXTERNAL_CONTENT_URI, ContentValues().apply {
                put(MediaStore.MediaColumns.DISPLAY_NAME, "cvt-" + UUID.randomUUID() + ".bin")
                put(MediaStore.MediaColumns.MIME_TYPE, "application/octet-stream")
            })).also { uri ->
                requireNotNull(resolver.openOutputStream(uri)).use { it.write(marker.toByteArray()) }
            }
        val first = sample("first")
        try {
            val second = sample("second")
            try {
                ActivityScenario.launch(MainActivity::class.java).use { scenario ->
                    val codes = mutableListOf<Int>()
                    val registry = object : ActivityResultRegistry() {
                        override fun <I, O> onLaunch(requestCode: Int,
                            contract: ActivityResultContract<I, O>, input: I, options: ActivityOptionsCompat?) {
                            assertEquals(Intent.ACTION_OPEN_DOCUMENT, (input as Intent).action)
                            codes.add(requestCode)
                        }
                    }
                    lateinit var plugin: SecureCommunicationAttachmentSourcePlugin
                    scenario.onActivity { plugin = SecureCommunicationAttachmentSourcePlugin(it, registry) }
                    fun call(method: String, id: String): CompletableFuture<Map<*, *>> {
                        val future = CompletableFuture<Map<*, *>>()
                        val args = mutableMapOf<String, Any>("id" to id)
                        if (method == "pick") args["maxBytes"] = 1024
                        scenario.onActivity {
                            plugin.handle(MethodCall(method, args), object : MethodChannel.Result {
                                override fun success(result: Any?) { future.complete(result as Map<*, *>) }
                                override fun error(code: String, message: String?, details: Any?) {
                                    future.completeExceptionally(IllegalStateException(code))
                                }
                                override fun notImplemented() { future.completeExceptionally(IllegalStateException()) }
                            })
                        }
                        return future
                    }
                    try {
                        val abandoned = call("pick", "source_A-1")
                        assertEquals("cancelled", call("cancel", "source_A-1").get(5, TimeUnit.SECONDS)["status"])
                        assertEquals("cancelled", abandoned.get(5, TimeUnit.SECONDS)["status"])
                        val current = call("pick", "source_B-2")
                        assertNotEquals(codes[0], codes[1])
                        scenario.onActivity {
                            registry.dispatchResult(codes[0], Activity.RESULT_OK, Intent().setData(first))
                            registry.dispatchResult(codes[1], Activity.RESULT_OK, Intent().setData(second))
                        }
                        val receipt = current.get(10, TimeUnit.SECONDS)
                        assertEquals("selected", receipt["status"])
                        val source = File(receipt["path"] as String)
                        assertEquals(0x180, Os.stat(source.absolutePath).st_mode and 511)
                        assertArrayEquals("second".toByteArray(), source.readBytes())
                        call("cancel", "source_B-2").get(5, TimeUnit.SECONDS)
                        assertFalse(source.exists())
                    } finally {
                        scenario.onActivity { plugin.close() }
                    }
                }
            } finally { resolver.delete(second, null, null) }
        } finally { resolver.delete(first, null, null) }
    }
}
