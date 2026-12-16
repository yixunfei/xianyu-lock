package app.vocabulary.cipher_vault_toolbox

import android.database.Cursor
import android.database.MatrixCursor
import android.os.Handler
import android.os.HandlerThread
import android.os.ParcelFileDescriptor
import android.provider.DocumentsContract
import android.provider.DocumentsProvider
import java.io.File
import java.io.FileOutputStream

/**
 * Exposes only staged workspace files to Android's document ecosystem.
 *
 * The provider never opens a VeraCrypt container. It only resolves a catalog
 * entry to a regular app-private stage file and marks it dirty after a writer
 * closes its descriptor.
 */
class VeraCryptDocumentsProvider : DocumentsProvider() {
    private lateinit var catalog: VeraCryptWorkspaceCatalog
    private val closeHandler: Handler by lazy {
        Handler(closeCallbackThread.looper)
    }

    override fun onCreate(): Boolean {
        val context = context ?: return false
        catalog = VeraCryptWorkspaceCatalog(context)
        return try {
            catalog.rootDirectory()
            true
        } catch (_: Exception) {
            false
        }
    }

    override fun queryRoots(projection: Array<String>?): Cursor {
        val columns = projection ?: DEFAULT_ROOT_PROJECTION
        val cursor = MatrixCursor(columns)
        val root = catalog.rootDirectory()
        val row = cursor.newRow()
        columns.forEach { column ->
            when (column) {
                DocumentsContract.Root.COLUMN_ROOT_ID -> row.add(ROOT_ID)
                DocumentsContract.Root.COLUMN_DOCUMENT_ID -> row.add(ROOT_ID)
                DocumentsContract.Root.COLUMN_TITLE -> row.add(
                    context?.applicationInfo?.loadLabel(context!!.packageManager)
                        ?: "VeraCrypt workspaces",
                )
                DocumentsContract.Root.COLUMN_SUMMARY -> row.add(
                    "External editing workspaces",
                )
                DocumentsContract.Root.COLUMN_FLAGS -> row.add(
                    DocumentsContract.Root.FLAG_SUPPORTS_IS_CHILD or
                        DocumentsContract.Root.FLAG_LOCAL_ONLY,
                )
                DocumentsContract.Root.COLUMN_MIME_TYPES -> row.add(
                    "*/*",
                )
                DocumentsContract.Root.COLUMN_AVAILABLE_BYTES -> row.add(
                    root.usableSpace,
                )
                else -> row.add(null)
            }
        }
        return cursor
    }

    override fun queryDocument(
        documentId: String,
        projection: Array<String>?,
    ): Cursor {
        val columns = projection ?: DEFAULT_DOCUMENT_PROJECTION
        val cursor = MatrixCursor(columns)
        if (documentId == VeraCryptWorkspacePlugin.ROOT_DOCUMENT_ID) {
            addDocumentRow(
                cursor = cursor,
                columns = columns,
                documentId = VeraCryptWorkspacePlugin.ROOT_DOCUMENT_ID,
                displayName = "VeraCrypt workspaces",
                mimeType = DocumentsContract.Document.MIME_TYPE_DIR,
                size = 0L,
                lastModified = 0L,
                flags = 0,
            )
            return cursor
        }
        val entry = entryForDocument(documentId) ?: return cursor
        if (catalog.isExpired(entry)) {
            return cursor
        }
        val stage = catalog.stageFile(entry)
        addDocumentRow(
            cursor = cursor,
            columns = columns,
            documentId = documentId,
            displayName = entry.displayName,
            mimeType = entry.mimeType,
            size = stage.length(),
            lastModified = stage.lastModified(),
            flags = DocumentsContract.Document.FLAG_SUPPORTS_WRITE,
        )
        return cursor
    }

    override fun queryChildDocuments(
        parentDocumentId: String,
        projection: Array<String>?,
        sortOrder: String?,
    ): Cursor {
        if (parentDocumentId != VeraCryptWorkspacePlugin.ROOT_DOCUMENT_ID) {
            throw IllegalArgumentException("Unknown workspace parent.")
        }
        val columns = projection ?: DEFAULT_DOCUMENT_PROJECTION
        val cursor = MatrixCursor(columns)
        catalog.list().forEach { entry ->
            if (catalog.isExpired(entry)) {
                return@forEach
            }
            val stage = try {
                catalog.stageFile(entry)
            } catch (_: Exception) {
                return@forEach
            }
            addDocumentRow(
                cursor = cursor,
                columns = columns,
                documentId = documentIdFor(entry.workspaceId),
                displayName = entry.displayName,
                mimeType = entry.mimeType,
                size = stage.length(),
                lastModified = stage.lastModified(),
                flags = DocumentsContract.Document.FLAG_SUPPORTS_WRITE,
            )
        }
        return cursor
    }

    override fun openDocument(
        documentId: String,
        mode: String,
        signal: android.os.CancellationSignal?,
    ): ParcelFileDescriptor {
        signal?.throwIfCanceled()
        val entry = entryForDocument(documentId)
            ?: throw java.io.FileNotFoundException("Workspace not found.")
        if (catalog.isExpired(entry)) {
            throw java.io.FileNotFoundException("Workspace expired.")
        }
        val stage = catalog.stageFile(entry)
        signal?.throwIfCanceled()
        val parsedMode = ParcelFileDescriptor.parseMode(mode)
        val writable = mode.indexOf('w') >= 0 ||
            mode.indexOf('a') >= 0 || mode.indexOf('+') >= 0
        if (writable && (parsedMode and ParcelFileDescriptor.MODE_WRITE_ONLY == 0) &&
            (parsedMode and ParcelFileDescriptor.MODE_READ_WRITE == 0)) {
            throw java.io.FileNotFoundException("Invalid write mode.")
        }
        return if (writable) {
            ParcelFileDescriptor.open(
                stage,
                parsedMode,
                closeHandler,
            ) { markDirty(entry) }
        } else {
            ParcelFileDescriptor.open(stage, parsedMode)
        }
    }

    override fun getDocumentType(documentId: String): String {
        if (documentId == VeraCryptWorkspacePlugin.ROOT_DOCUMENT_ID) {
            return DocumentsContract.Document.MIME_TYPE_DIR
        }
        return entryForDocument(documentId)?.mimeType
            ?: throw java.io.FileNotFoundException("Workspace not found.")
    }

    override fun isChildDocument(
        parentDocumentId: String,
        documentId: String,
    ): Boolean {
        return parentDocumentId == VeraCryptWorkspacePlugin.ROOT_DOCUMENT_ID &&
            entryForDocument(documentId) != null
    }

    private fun entryForDocument(documentId: String): VeraCryptWorkspaceCatalog.Entry? {
        val workspaceId = workspaceIdFor(documentId) ?: return null
        return catalog.find(workspaceId)
    }

    private fun markDirty(entry: VeraCryptWorkspaceCatalog.Entry) {
        try {
            val stage = catalog.stageFile(entry)
            val marker = File(stage.parentFile, ".dirty.v1")
            if (marker.exists()) {
                return
            }
            if (marker.createNewFile()) {
                FileOutputStream(marker, false).use { output ->
                    output.write(System.currentTimeMillis().toString().toByteArray())
                    output.fd.sync()
                }
            }
        } catch (_: Exception) {
            // A dirty marker is advisory; the manager also hashes the stage.
        }
    }

    private fun addDocumentRow(
        cursor: MatrixCursor,
        columns: Array<String>,
        documentId: String,
        displayName: String,
        mimeType: String,
        size: Long,
        lastModified: Long,
        flags: Int,
    ) {
        val row = cursor.newRow()
        columns.forEach { column ->
            when (column) {
                DocumentsContract.Document.COLUMN_DOCUMENT_ID -> row.add(documentId)
                DocumentsContract.Document.COLUMN_DISPLAY_NAME -> row.add(displayName)
                DocumentsContract.Document.COLUMN_MIME_TYPE -> row.add(mimeType)
                DocumentsContract.Document.COLUMN_SIZE -> row.add(size)
                DocumentsContract.Document.COLUMN_LAST_MODIFIED -> row.add(lastModified)
                DocumentsContract.Document.COLUMN_FLAGS -> row.add(flags)
                else -> row.add(null)
            }
        }
    }

    companion object {
        private const val ROOT_ID = VeraCryptWorkspacePlugin.ROOT_DOCUMENT_ID
        private val closeCallbackThread: HandlerThread by lazy {
            HandlerThread("veracrypt-workspace-close").apply { start() }
        }
        private val DEFAULT_ROOT_PROJECTION = arrayOf(
            DocumentsContract.Root.COLUMN_ROOT_ID,
            DocumentsContract.Root.COLUMN_DOCUMENT_ID,
            DocumentsContract.Root.COLUMN_TITLE,
            DocumentsContract.Root.COLUMN_SUMMARY,
            DocumentsContract.Root.COLUMN_FLAGS,
            DocumentsContract.Root.COLUMN_MIME_TYPES,
            DocumentsContract.Root.COLUMN_AVAILABLE_BYTES,
        )
        private val DEFAULT_DOCUMENT_PROJECTION = arrayOf(
            DocumentsContract.Document.COLUMN_DOCUMENT_ID,
            DocumentsContract.Document.COLUMN_DISPLAY_NAME,
            DocumentsContract.Document.COLUMN_MIME_TYPE,
            DocumentsContract.Document.COLUMN_SIZE,
            DocumentsContract.Document.COLUMN_LAST_MODIFIED,
            DocumentsContract.Document.COLUMN_FLAGS,
        )

        private fun documentIdFor(workspaceId: String): String =
            "workspace:$workspaceId"

        private fun workspaceIdFor(documentId: String): String? {
            if (!documentId.startsWith("workspace:")) {
                return null
            }
            val id = documentId.removePrefix("workspace:")
            return if (id.matches(Regex("^[A-Za-z0-9_-]{22}$"))) id else null
        }
    }
}
