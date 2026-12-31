package app.vocabulary.cipher_vault_toolbox

import android.app.Activity
import android.content.ContentValues
import android.content.Intent
import android.net.Uri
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
import java.io.IOException
import java.io.InputStream
import java.util.UUID
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import org.junit.Assert.*
import org.junit.Test

class AttachmentSourceLifecycleTest {
    @Test(timeout = 60000)
    @SdkSuppress(minSdkVersion = 29)
    fun interruptedCopyRetainsFailureAndRetriesOnlyThePrivateFile() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        assertTrue(context.packageName.endsWith(".communication_test"))
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            for (cancel in listOf(false, true)) {
                val id = if (cancel) "cancel-1" else "read-1"
                val source = Uri.parse("content://example.test/document/1")
                val registry = object : ActivityResultRegistry() {
                    override fun <I, O> onLaunch(requestCode: Int,
                        contract: ActivityResultContract<I, O>, input: I, options: ActivityOptionsCompat?) {
                        dispatchResult(requestCode, Activity.RESULT_OK, Intent().setData(source))
                    }
                }
                val written = CountDownLatch(1)
                val resume = CountDownLatch(if (cancel) 1 else 0)
                val attempted = CompletableFuture<File>()
                val allowDelete = AtomicBoolean(false)
                lateinit var plugin: SecureCommunicationAttachmentSourcePlugin
                scenario.onActivity { activity ->
                    plugin = SecureCommunicationAttachmentSourcePlugin(
                        activity, registry,
                        openInput = { _, _ ->
                            object : InputStream() {
                                var first = true
                                override fun read(): Int = throw IOException()
                                override fun read(bytes: ByteArray, off: Int, len: Int): Int {
                                    if (first) {
                                        first = false
                                        bytes[off] = 42
                                        return 1
                                    }
                                    written.countDown()
                                    resume.await(10, TimeUnit.SECONDS)
                                    throw IOException()
                                }
                            }
                        },
                        deleteFile = { file ->
                            if (written.count != 0L || allowDelete.get()) file.delete()
                            else {
                                attempted.complete(file)
                                false
                            }
                        },
                    )
                }
                fun call(method: String, requestId: String = id): CompletableFuture<Map<*, *>> {
                    val future = CompletableFuture<Map<*, *>>()
                    val args = mutableMapOf<String, Any>("id" to requestId)
                    if (method == "pick") args["maxBytes"] = 1024
                    scenario.onActivity {
                        plugin.handle(MethodCall(method, args), object : MethodChannel.Result {
                            override fun success(result: Any?) { future.complete(result as Map<*, *>) }
                            override fun error(code: String, message: String?, details: Any?) {
                                future.complete(mapOf("error" to code))
                            }
                            override fun notImplemented() { future.completeExceptionally(IllegalStateException()) }
                        })
                    }
                    return future
                }
                try {
                    val picker = call("pick")
                    assertTrue(written.await(5, TimeUnit.SECONDS))
                    if (cancel) {
                        val reply = call("cancel").get(5, TimeUnit.SECONDS)
                        assertEquals("cancelled", reply["status"])
                        assertEquals(true, reply["cleanupPending"])
                        assertEquals("cleanup_pending", call("release").get(5, TimeUnit.SECONDS)["error"])
                        assertEquals("busy", call("pick", "retry_2").get(5, TimeUnit.SECONDS)["status"])
                        resume.countDown()
                    }
                    val reply = picker.get(5, TimeUnit.SECONDS)
                    assertEquals(if (cancel) "cancelled" else "readFailed", reply["status"])
                    assertEquals(true, reply["cleanupPending"])
                    assertNull(reply["path"])
                    val file = attempted.get(5, TimeUnit.SECONDS)
                    assertArrayEquals(byteArrayOf(42), file.readBytes())
                    assertEquals("cleanup_pending", call("release").get(5, TimeUnit.SECONDS)["error"])
                    allowDelete.set(true)
                    var status: Any? = null
                    for (i in 1..10) {
                        status = call("release").get(5, TimeUnit.SECONDS)["status"]
                        if (status == "released") break
                        Thread.sleep(50)
                    }
                    assertEquals("released", status)
                    assertFalse(file.exists())
                } finally {
                    allowDelete.set(true)
                    resume.countDown()
                    scenario.onActivity { plugin.close() }
                }
            }
        }
    }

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

                        // A nonempty directory at the owned path makes deletion fail deterministically.
                        val selected = call("pick", "source_C-3")
                        scenario.onActivity {
                            registry.dispatchResult(codes.last(), Activity.RESULT_OK, Intent().setData(first))
                        }
                        val file = File(selected.get(10, TimeUnit.SECONDS)["path"] as String)
                        val saved = File(file.parentFile, file.name + ".saved")
                        assertTrue(file.renameTo(saved))
                        assertTrue(file.mkdir())
                        val blocker = File(file, "busy")
                        assertTrue(blocker.createNewFile())
                        try {
                            val failure = assertThrows(java.util.concurrent.ExecutionException::class.java) {
                                call("release", "source_C-3").get(5, TimeUnit.SECONDS)
                            }
                            assertEquals("cleanup_pending", failure.cause?.message)
                        } finally {
                            assertTrue(blocker.delete())
                            assertTrue(file.delete())
                            assertTrue(saved.renameTo(file))
                        }
                        assertEquals("released", call("release", "source_C-3").get(5, TimeUnit.SECONDS)["status"])
                        assertFalse(file.exists())
                    } finally {
                        scenario.onActivity { plugin.close() }
                    }
                }
            } finally { resolver.delete(second, null, null) }
        } finally { resolver.delete(first, null, null) }
    }

    @Test(timeout = 60000)
    fun documentPickAndCancelBlockedOpen() {
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            val opening = CountDownLatch(1)
            val cancelled = CountDownLatch(1)
            val resume = CountDownLatch(1)
            lateinit var plugin: SecureCommunicationDocumentPlugin
            scenario.onActivity { activity ->
                plugin = SecureCommunicationDocumentPlugin(activity, launch = { intent, code ->
                    assertEquals(Intent.ACTION_CREATE_DOCUMENT, intent.action)
                    plugin.onActivityResult(code, Activity.RESULT_OK,
                        Intent().setData(Uri.parse("content://example.test/selected")))
                }, openDocument = { _, mode, signal ->
                    assertEquals("wt", mode)
                    signal.setOnCancelListener { cancelled.countDown() }
                    opening.countDown()
                    resume.await(10, TimeUnit.SECONDS)
                    throw IOException()
                })
            }
            fun call(method: String, id: String): CompletableFuture<String> {
                val result = CompletableFuture<String>()
                val args = mutableMapOf<String, Any>("id" to id)
                if (method == "pick") args["name"] = "message.cvtcomm"
                if (method == "save") args["bytes"] = byteArrayOf(42)
                scenario.onActivity {
                    plugin.handle(MethodCall(method, args), object : MethodChannel.Result {
                        override fun success(value: Any?) { result.complete((value as Map<*, *>)["status"] as String) }
                        override fun error(code: String, message: String?, details: Any?) { result.complete(code) }
                        override fun notImplemented() { result.complete("unsupported") }
                    })
                }
                return result
            }
            try {
                assertEquals("selected", call("pick", "sample_A").get(3, TimeUnit.SECONDS))
                val write = call("save", "sample_A")
                assertTrue(opening.await(5, TimeUnit.SECONDS))
                call("cancel", "sample_A").get(3, TimeUnit.SECONDS)
                assertTrue(cancelled.await(5, TimeUnit.SECONDS))
                assertEquals("indeterminate", write.get(3, TimeUnit.SECONDS))
                assertEquals("busy", call("pick", "sample_B").get(3, TimeUnit.SECONDS))
                resume.countDown()
                var outcome = "busy"
                for (attempt in 1..50) {
                    outcome = call("pick", "sample_B").get(3, TimeUnit.SECONDS)
                    if (outcome != "busy") break
                    Thread.sleep(20)
                }
                assertEquals("selected", outcome)
            } finally {
                resume.countDown()
                scenario.onActivity { plugin.close() }
            }
        }
    }
}
