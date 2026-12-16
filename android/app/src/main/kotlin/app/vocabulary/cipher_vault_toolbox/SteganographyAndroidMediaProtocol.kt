package app.vocabulary.cipher_vault_toolbox

import android.net.Uri

internal data class AndroidMediaBaseRequest(
    val requestId: String,
    val deadlineEpochMicros: Long?,
)

internal data class AndroidMediaSourceRequest(
    val base: AndroidMediaBaseRequest,
    val sourceUri: Uri,
    val maximumSourceBytes: Long,
    val maximumStructureEntries: Int,
    val maximumDecodedFrameBytes: Long,
    val maximumInFlightFrames: Int,
)

internal data class AndroidMediaSessionRequest(
    val requestId: String,
    val sessionId: String,
)

internal data class AndroidMediaEmbedRequest(
    val source: AndroidMediaSourceRequest,
    val sinkUri: Uri,
    val maximumOutputBytes: Long,
    val locatorKeyHandle: Long,
    val robustSessionId: ByteArray,
    val locatorDescriptor: ByteArray,
    val transportBlock: ByteArray,
)

internal data class AndroidMediaRevealRequest(
    val source: AndroidMediaSourceRequest,
    val locatorKeyHandle: Long,
)

internal object SteganographyAndroidMediaProtocol {
    const val VERSION = 1
    const val CHANNEL =
        "app.vocabulary.cipher_vault_toolbox/steganography_android_media"
    const val MAXIMUM_SOURCE_BYTES = 8L * 1024L * 1024L * 1024L
    const val MAXIMUM_DECODED_FRAME_BYTES = 24L * 1024L * 1024L
    const val MAXIMUM_STRUCTURE_ENTRIES = 64
    const val MAXIMUM_CONCURRENT_SESSIONS = 1
    const val MAXIMUM_URI_CHARS = 4096
    const val MAXIMUM_OUTPUT_BYTES = 16L * 1024L * 1024L * 1024L
    const val MAXIMUM_TRANSPORT_BYTES = 64 * 1024
    const val ROBUST_SESSION_ID_BYTES = 16
    const val LOCATOR_DESCRIPTOR_BYTES = 23

    private val requestIdPattern = Regex("^[A-Za-z0-9_-]{16,96}$")

    private val baseKeys = setOf(
        "protocolVersion",
        "requestId",
        "deadlineEpochMicros",
    )
    private val sourceKeys = baseKeys + setOf(
        "sourceUri",
        "maximumSourceBytes",
        "maximumStructureEntries",
        "maximumDecodedFrameBytes",
        "maximumInFlightFrames",
    )
    private val sessionKeys = setOf(
        "protocolVersion",
        "requestId",
        "sessionId",
    )
    private val embedKeys = sourceKeys + setOf(
        "sinkUri",
        "maximumOutputBytes",
        "locatorKeyHandle",
        "robustSessionId",
        "locatorDescriptor",
        "transportBlock",
    )
    private val revealKeys = sourceKeys + "locatorKeyHandle"

    fun parseBase(arguments: Any?): AndroidMediaBaseRequest? {
        val map = exactMap(arguments, baseKeys) ?: return null
        return parseBaseMap(map)
    }

    fun parseSource(arguments: Any?): AndroidMediaSourceRequest? {
        val map = exactMap(arguments, sourceKeys) ?: return null
        return parseSourceMap(map)
    }

    fun parseSession(arguments: Any?): AndroidMediaSessionRequest? {
        val map = exactMap(arguments, sessionKeys) ?: return null
        if (exactInt(map["protocolVersion"]) != VERSION) return null
        val requestId = validRequestId(map["requestId"]) ?: return null
        val sessionId = validRequestId(map["sessionId"]) ?: return null
        return AndroidMediaSessionRequest(requestId, sessionId)
    }

    fun parseEmbed(arguments: Any?): AndroidMediaEmbedRequest? {
        val map = exactMap(arguments, embedKeys) ?: return null
        val source = parseSourceMap(map) ?: return null
        val sinkUri = parseMediaUri(map["sinkUri"]) ?: return null
        val maximumOutputBytes = exactLong(map["maximumOutputBytes"])
            ?.takeIf { it in 1..MAXIMUM_OUTPUT_BYTES } ?: return null
        val locatorKeyHandle = exactLong(map["locatorKeyHandle"])
            ?.takeIf { it > 0 } ?: return null
        val robustSessionId = fixedBytes(
            map["robustSessionId"],
            ROBUST_SESSION_ID_BYTES,
        ) ?: return null
        if (robustSessionId.all { it == 0.toByte() }) return null
        val locatorDescriptor = fixedBytes(
            map["locatorDescriptor"],
            LOCATOR_DESCRIPTOR_BYTES,
        ) ?: return null
        val transportBlock = boundedBytes(
            map["transportBlock"],
            MAXIMUM_TRANSPORT_BYTES,
        ) ?: return null
        return AndroidMediaEmbedRequest(
            source = source,
            sinkUri = sinkUri,
            maximumOutputBytes = maximumOutputBytes,
            locatorKeyHandle = locatorKeyHandle,
            robustSessionId = robustSessionId,
            locatorDescriptor = locatorDescriptor,
            transportBlock = transportBlock,
        )
    }

    fun parseReveal(arguments: Any?): AndroidMediaRevealRequest? {
        val map = exactMap(arguments, revealKeys) ?: return null
        val source = parseSourceMap(map) ?: return null
        val locatorKeyHandle = exactLong(map["locatorKeyHandle"])
            ?.takeIf { it > 0 } ?: return null
        return AndroidMediaRevealRequest(source, locatorKeyHandle)
    }

    fun deadlineExpired(deadlineEpochMicros: Long?): Boolean {
        val deadline = deadlineEpochMicros ?: return false
        return currentEpochMicros() >= deadline
    }

    fun acknowledgement(sessionId: String, status: String): Map<String, Any> = mapOf(
        "protocolVersion" to VERSION,
        "sessionId" to sessionId,
        "status" to status,
    )

    private fun parseBaseMap(map: Map<*, *>): AndroidMediaBaseRequest? {
        if (exactInt(map["protocolVersion"]) != VERSION) return null
        val requestId = validRequestId(map["requestId"]) ?: return null
        val deadline = nullableLong(map["deadlineEpochMicros"])
        if (map["deadlineEpochMicros"] != null && deadline == null) return null
        if (deadline != null && deadline <= 0) return null
        return AndroidMediaBaseRequest(requestId, deadline)
    }

    private fun parseSourceMap(map: Map<*, *>): AndroidMediaSourceRequest? {
        val base = parseBaseMap(map) ?: return null
        val sourceUri = parseMediaUri(map["sourceUri"]) ?: return null
        val maximumSourceBytes = exactLong(map["maximumSourceBytes"])
            ?.takeIf { it in 1..MAXIMUM_SOURCE_BYTES } ?: return null
        val maximumStructureEntries = exactInt(map["maximumStructureEntries"])
            ?.takeIf { it in 1..MAXIMUM_STRUCTURE_ENTRIES } ?: return null
        val maximumDecodedFrameBytes = exactLong(map["maximumDecodedFrameBytes"])
            ?.takeIf { it in 1..MAXIMUM_DECODED_FRAME_BYTES } ?: return null
        val maximumInFlightFrames = exactInt(map["maximumInFlightFrames"])
            ?.takeIf { it >= 1 } ?: return null
        return AndroidMediaSourceRequest(
            base = base,
            sourceUri = sourceUri,
            maximumSourceBytes = maximumSourceBytes,
            maximumStructureEntries = maximumStructureEntries,
            maximumDecodedFrameBytes = maximumDecodedFrameBytes,
            maximumInFlightFrames = maximumInFlightFrames,
        )
    }

    private fun parseMediaUri(value: Any?): Uri? {
        val text = value as? String ?: return null
        if (text.isEmpty() || text.length > MAXIMUM_URI_CHARS || text.indexOf('\u0000') >= 0) {
            return null
        }
        val uri = runCatching { Uri.parse(text) }.getOrNull() ?: return null
        return uri.takeIf { it.scheme == "content" || it.scheme == "file" }
    }

    private fun fixedBytes(value: Any?, length: Int): ByteArray? =
        (value as? ByteArray)?.copyOf()?.takeIf { it.size == length }

    private fun boundedBytes(value: Any?, maximum: Int): ByteArray? =
        (value as? ByteArray)?.copyOf()?.takeIf { it.isNotEmpty() && it.size <= maximum }

    private fun exactMap(arguments: Any?, keys: Set<String>): Map<*, *>? {
        val map = arguments as? Map<*, *> ?: return null
        return map.takeIf { it.keys == keys }
    }

    private fun validRequestId(value: Any?): String? {
        val id = value as? String ?: return null
        return id.takeIf(requestIdPattern::matches)
    }

    private fun exactInt(value: Any?): Int? = when (value) {
        is Int -> value
        is Long -> value.takeIf { it in Int.MIN_VALUE..Int.MAX_VALUE }?.toInt()
        else -> null
    }

    private fun exactLong(value: Any?): Long? = when (value) {
        is Int -> value.toLong()
        is Long -> value
        else -> null
    }

    private fun nullableLong(value: Any?): Long? =
        if (value == null) null else exactLong(value)

    private fun currentEpochMicros(): Long = System.currentTimeMillis() * 1000L
}
