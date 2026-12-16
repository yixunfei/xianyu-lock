package app.vocabulary.cipher_vault_toolbox

import android.app.Activity
import android.content.ClipData
import android.content.Intent
import android.net.Uri
import android.provider.DocumentsContract
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.security.MessageDigest
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel

/** Flutter bridge for the provider catalog; no VeraCrypt secret crosses it. */
internal class VeraCryptWorkspacePlugin(
    activity: Activity,
) {
    private val applicationActivity = activity
    private val catalog = VeraCryptWorkspaceCatalog(activity)
    private var channel: MethodChannel? = null
    private var pendingExport: PendingExport? = null

    fun register(binaryMessenger: BinaryMessenger) {
        val registered = MethodChannel(binaryMessenger, CHANNEL_NAME)
        channel = registered
        registered.setMethodCallHandler { call, result ->
            try {
                when (call.method) {
                    "getCapabilities" -> result.success(getCapabilities(call))
                    "publishWorkspace" -> result.success(publishWorkspace(call))
                    "notifyWorkspaceChanged" -> {
                        notifyWorkspaceChanged(call)
                        result.success(null)
                    }
                    "openExternalEditor" ->
                        result.success(openExternalEditor(call))
                    "revealWorkspaceLocation" ->
                        result.success(revealWorkspaceLocation(call))
                    "exportContainer" -> exportContainer(call, result)
                    "revokeWorkspace" -> {
                        revokeWorkspace(call)
                        result.success(null)
                    }
                    else -> result.notImplemented()
                }
            } catch (_: Exception) {
                result.success(if (call.method == "openExternalEditor") {
                    mapOf("opened" to false)
                } else if (call.method == "revealWorkspaceLocation") {
                    mapOf("revealed" to false)
                } else if (call.method == "publishWorkspace") {
                    mapOf("published" to false)
                } else {
                    null
                })
            }
        }
    }

    fun close() {
        pendingExport?.result?.success(mapOf("exported" to false))
        pendingExport = null
        channel?.setMethodCallHandler(null)
        channel = null
    }

    fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?): Boolean {
        if (requestCode != EXPORT_CONTAINER_REQUEST_CODE) {
            return false
        }
        val pending = pendingExport ?: return true
        pendingExport = null
        val uri = data?.data
        if (resultCode != Activity.RESULT_OK || uri == null) {
            pending.result.success(mapOf("exported" to false))
            return true
        }
        Thread {
            val exported = copyEncryptedContainer(pending.source, uri)
            applicationActivity.runOnUiThread {
                if (exported == null) {
                    pending.result.success(mapOf("exported" to true))
                } else {
                    pending.result.error(exported, "Container export could not be verified.", null)
                }
            }
        }.start()
        return true
    }

    private fun getCapabilities(call: MethodCall): Map<String, Any?> {
        if (!validProtocol(call)) {
            return fallbackCapabilities()
        }
        val root = catalog.rootDirectory()
        return mapOf(
            "protocolVersion" to PROTOCOL_VERSION,
            "providerKind" to VeraCryptWorkspaceCatalog.PROVIDER_KIND,
            "rootPath" to root.absolutePath,
            "supportsExternalEditing" to true,
            "supportsProviderNotifications" to true,
        )
    }

    private fun publishWorkspace(call: MethodCall): Map<String, Any> {
        if (!validProtocol(call)) {
            return mapOf("published" to false)
        }
        val entry = parseEntry(call) ?: return mapOf("published" to false)
        catalog.stageFile(entry)
        return mapOf("published" to catalog.publish(entry))
    }

    private fun notifyWorkspaceChanged(call: MethodCall) {
        if (!validProtocol(call)) {
            return
        }
        val workspaceId = call.argument<String>("workspaceId") ?: return
        val entry = catalog.find(workspaceId) ?: return
        notifyUris(entry)
    }

    private fun openExternalEditor(call: MethodCall): Map<String, Any> {
        if (!validProtocol(call)) {
            return mapOf("opened" to false)
        }
        val workspaceId = call.argument<String>("workspaceId") ?: return mapOf("opened" to false)
        val entry = catalog.find(workspaceId) ?: return mapOf("opened" to false)
        if (catalog.isExpired(entry)) {
            return mapOf("opened" to false)
        }
        val stage = catalog.stageFile(entry)
        val uri = documentUri(entry.workspaceId)
        val intent = Intent(Intent.ACTION_EDIT).apply {
            setDataAndType(uri, entry.mimeType)
            addFlags(
                Intent.FLAG_GRANT_READ_URI_PERMISSION or
                    Intent.FLAG_GRANT_WRITE_URI_PERMISSION,
            )
            clipData = ClipData.newRawUri(entry.displayName, uri)
        }
        // Resolve the stage before launching so a deleted or replaced file can
        // never be turned into a dangling grant.
        if (!stage.isFile) {
            return mapOf("opened" to false)
        }
        applicationActivity.startActivity(Intent.createChooser(intent, entry.displayName))
        return mapOf("opened" to true)
    }

    private fun revealWorkspaceLocation(call: MethodCall): Map<String, Any> {
        if (!validProtocol(call)) {
            return mapOf("revealed" to false)
        }
        val workspaceId = call.argument<String>("workspaceId")
            ?: return mapOf("revealed" to false)
        val entry = catalog.find(workspaceId) ?: return mapOf("revealed" to false)
        if (catalog.isExpired(entry) || !catalog.stageFile(entry).isFile) {
            return mapOf("revealed" to false)
        }
        val rootUri = DocumentsContract.buildRootUri(
            VeraCryptWorkspaceCatalog.AUTHORITY,
            ROOT_DOCUMENT_ID,
        )
        val intent = Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(rootUri, DocumentsContract.Root.MIME_TYPE_ITEM)
            addCategory(Intent.CATEGORY_DEFAULT)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        applicationActivity.startActivity(intent)
        return mapOf("revealed" to true)
    }

    private fun exportContainer(call: MethodCall, result: MethodChannel.Result) {
        if (!validProtocol(call) || pendingExport != null) {
            result.error("export_unavailable", "Container export is unavailable.", null)
            return
        }
        val sourcePath = call.argument<String>("sourcePath")
        val fileName = call.argument<String>("fileName")
        val source = sourcePath?.let(::validatedCreateCacheFile)
        if (source == null || !validLeaf(fileName)) {
            result.error("export_invalid_source", "Container export source is unavailable.", null)
            return
        }
        pendingExport = PendingExport(source, result)
        val intent = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "application/octet-stream"
            putExtra(Intent.EXTRA_TITLE, fileName)
        }
        try {
            applicationActivity.startActivityForResult(
                intent,
                EXPORT_CONTAINER_REQUEST_CODE,
            )
        } catch (_: Exception) {
            pendingExport = null
            result.error("export_unavailable", "Container export picker could not open.", null)
        }
    }

    private fun validatedCreateCacheFile(value: String): File? {
        return try {
            val root = File(applicationActivity.cacheDir, "veracrypt_create").canonicalFile
            val source = File(value).canonicalFile
            if (!source.isFile ||
                source.path == root.path ||
                !source.path.startsWith(root.path + File.separator)
            ) {
                null
            } else {
                source
            }
        } catch (_: Exception) {
            null
        }
    }

    // Null means verified success; failures distinguish removed and residual output.
    private fun copyEncryptedContainer(source: File, uri: Uri): String? {
        val resolver = applicationActivity.contentResolver
        return try {
            val expectedLength = source.length()
            val digest = MessageDigest.getInstance("SHA-256")
            var copied = 0L
            val descriptor = resolver.openFileDescriptor(uri, "wt")
                ?: throw java.io.IOException("No output descriptor")
            descriptor.use { target ->
                FileInputStream(source).use { input ->
                    FileOutputStream(target.fileDescriptor).use { output ->
                        val buffer = ByteArray(1024 * 1024)
                        while (true) {
                            val count = input.read(buffer)
                            if (count < 0) break
                            output.write(buffer, 0, count)
                            digest.update(buffer, 0, count)
                            copied += count
                        }
                        output.flush()
                        output.fd.sync()
                    }
                }
            }
            check(copied == expectedLength && source.length() == expectedLength)
            val observed = MessageDigest.getInstance("SHA-256")
            var verifiedLength = 0L
            val verification = resolver.openInputStream(uri)
                ?: throw java.io.IOException("No verification stream")
            verification.use { input ->
                val buffer = ByteArray(1024 * 1024)
                while (true) {
                    val count = input.read(buffer)
                    if (count < 0) break
                    observed.update(buffer, 0, count)
                    verifiedLength += count
                }
            }
            check(verifiedLength == copied && MessageDigest.isEqual(digest.digest(), observed.digest()))
            null
        } catch (_: Exception) {
            val removed = try { DocumentsContract.deleteDocument(resolver, uri) } catch (_: Exception) { false }
            if (removed) "export_failed" else "export_indeterminate"
        }
    }

    private fun validLeaf(value: String?): Boolean {
        return value != null && value.isNotEmpty() && value.length <= 255 &&
            value != "." && value != ".." &&
            !value.contains('/') && !value.contains('\\') &&
            value.none { it.code == 0 || it.code < 0x20 || it.code == 0x7f }
    }

    private fun revokeWorkspace(call: MethodCall) {
        if (!validProtocol(call)) {
            return
        }
        val workspaceId = call.argument<String>("workspaceId") ?: return
        val entry = catalog.find(workspaceId)
        if (entry != null) {
            applicationActivity.revokeUriPermission(
                documentUri(entry.workspaceId),
                Intent.FLAG_GRANT_READ_URI_PERMISSION or
                    Intent.FLAG_GRANT_WRITE_URI_PERMISSION,
            )
        }
        catalog.revoke(workspaceId)
        if (entry != null) {
            notifyUris(entry)
        }
    }

    private fun parseEntry(call: MethodCall): VeraCryptWorkspaceCatalog.Entry? {
        val workspaceId = call.argument<String>("workspaceId") ?: return null
        val displayName = call.argument<String>("displayName") ?: return null
        val mimeType = call.argument<String>("mimeType") ?: return null
        val stageFileName = call.argument<String>("stageFileName") ?: return null
        val expiresMicrosUtc = (call.arguments as? Map<*, *>)
            ?.get("expiresMicrosUtc")
            .let { it as? Number }
            ?.toLong()
            ?: return null
        return VeraCryptWorkspaceCatalog.Entry(
            workspaceId = workspaceId,
            displayName = displayName,
            mimeType = mimeType,
            stageFileName = stageFileName,
            expiresMicrosUtc = expiresMicrosUtc,
        )
    }

    private fun validProtocol(call: MethodCall): Boolean {
        val map = call.arguments as? Map<*, *> ?: return false
        val version = map["protocolVersion"] as? Number ?: return false
        return version.toInt() == PROTOCOL_VERSION
    }

    private fun notifyUris(entry: VeraCryptWorkspaceCatalog.Entry) {
        val resolver = applicationActivity.contentResolver
        resolver.notifyChange(documentUri(entry.workspaceId), null)
        resolver.notifyChange(
            DocumentsContract.buildChildDocumentsUri(
                VeraCryptWorkspaceCatalog.AUTHORITY,
                ROOT_DOCUMENT_ID,
            ),
            null,
        )
    }

    companion object {
        const val CHANNEL_NAME =
            "app.vocabulary.cipher_vault_toolbox/veracrypt_workspace"
        const val PROTOCOL_VERSION = 1
        const val ROOT_DOCUMENT_ID = "root"
        private const val EXPORT_CONTAINER_REQUEST_CODE = 0x5643

        fun documentUri(workspaceId: String): Uri {
            return DocumentsContract.buildDocumentUri(
                VeraCryptWorkspaceCatalog.AUTHORITY,
                "workspace:$workspaceId",
            )
        }

        private fun fallbackCapabilities(): Map<String, Any?> = mapOf(
            "protocolVersion" to PROTOCOL_VERSION,
            "providerKind" to "none",
            "rootPath" to null,
            "supportsExternalEditing" to false,
            "supportsProviderNotifications" to false,
        )
    }

    private data class PendingExport(
        val source: File,
        val result: MethodChannel.Result,
    )
}
