package app.vocabulary.cipher_vault_toolbox

import android.content.Context
import android.content.res.AssetFileDescriptor
import android.media.MediaCodecInfo
import android.media.MediaCodecList
import android.media.MediaExtractor
import android.media.MediaFormat
import android.media.MediaMuxer
import android.os.ParcelFileDescriptor
import java.io.FileInputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import kotlin.math.max
import kotlin.math.min

internal data class AndroidMediaStackCapabilities(
    val extractorAvailable: Boolean,
    val h264DecoderAvailable: Boolean,
    val hevcDecoderAvailable: Boolean,
    val h264EncoderAvailable: Boolean,
    val aacEncoderAvailable: Boolean,
    val mp4MuxerAvailable: Boolean,
    val rustSignalAvailable: Boolean,
    val detailCode: String,
) {
    val inputDecodeAvailable: Boolean
        get() = extractorAvailable && (h264DecoderAvailable || hevcDecoderAvailable)
    val outputStackAvailable: Boolean
        get() = h264EncoderAvailable && aacEncoderAvailable && mp4MuxerAvailable && rustSignalAvailable

    fun toMap(): Map<String, Any> = mapOf(
        "protocolVersion" to SteganographyAndroidMediaProtocol.VERSION,
        "available" to (inputDecodeAvailable && outputStackAvailable),
        "extractorAvailable" to extractorAvailable,
        "h264DecoderAvailable" to h264DecoderAvailable,
        "hevcDecoderAvailable" to hevcDecoderAvailable,
        "h264EncoderAvailable" to h264EncoderAvailable,
        "aacEncoderAvailable" to aacEncoderAvailable,
        "mp4MuxerAvailable" to mp4MuxerAvailable,
        "rustSignalAvailable" to rustSignalAvailable,
        "maximumConcurrentSessions" to
            SteganographyAndroidMediaProtocol.MAXIMUM_CONCURRENT_SESSIONS,
        "maximumSourceBytes" to SteganographyAndroidMediaProtocol.MAXIMUM_SOURCE_BYTES,
        "maximumDecodedFrameBytes" to
            SteganographyAndroidMediaProtocol.MAXIMUM_DECODED_FRAME_BYTES,
        "detailCode" to detailCode,
    )
}

internal data class AndroidMediaProbeFacts(
    val sourceBytes: Long,
    val width: Int,
    val height: Int,
    val durationMicros: Long,
    val rotationDegrees: Int,
    val videoMime: String,
    val audioMime: String?,
    val videoTrackIndex: Int,
    val audioTrackIndex: Int?,
    val frameRate: Int?,
    val inspectedStructureEntries: Int,
    val decoderAvailable: Boolean,
    val outputStackAvailable: Boolean,
)

internal data class AndroidMediaProbeResult(
    val status: String,
    val detailCode: String,
    val facts: AndroidMediaProbeFacts? = null,
    val decoderName: String? = null,
) {
    fun toMap(): Map<String, Any?> = mapOf(
        "protocolVersion" to SteganographyAndroidMediaProtocol.VERSION,
        "status" to status,
        "detailCode" to detailCode,
        "sourceBytes" to facts?.sourceBytes,
        "width" to facts?.width,
        "height" to facts?.height,
        "durationMicros" to facts?.durationMicros,
        "rotationDegrees" to facts?.rotationDegrees,
        "videoMime" to facts?.videoMime,
        "audioMime" to facts?.audioMime,
        "videoTrackIndex" to facts?.videoTrackIndex,
        "audioTrackIndex" to facts?.audioTrackIndex,
        "frameRate" to facts?.frameRate,
        "inspectedStructureEntries" to facts?.inspectedStructureEntries,
        "decoderAvailable" to facts?.decoderAvailable,
        "outputStackAvailable" to facts?.outputStackAvailable,
    )
}

internal class AndroidMediaSourceHandle private constructor(
    private val descriptor: AssetFileDescriptor,
    val sourceBytes: Long,
) : AutoCloseable {
    val fileDescriptor get() = descriptor.fileDescriptor
    val startOffset get() = descriptor.startOffset

    override fun close() = descriptor.close()

    companion object {
        fun open(context: Context, request: AndroidMediaSourceRequest): AndroidMediaSourceHandle? {
            val descriptor = context.contentResolver.openAssetFileDescriptor(
                request.sourceUri,
                "r",
            ) ?: return null
            return try {
                val length = resolveLength(descriptor)
                if (length <= 0 || length > request.maximumSourceBytes) {
                    descriptor.close()
                    null
                } else {
                    AndroidMediaSourceHandle(descriptor, length)
                }
            } catch (_: Exception) {
                runCatching { descriptor.close() }
                null
            }
        }

        private fun resolveLength(descriptor: AssetFileDescriptor): Long {
            if (descriptor.length >= 0) return descriptor.length
            val statSize = descriptor.parcelFileDescriptor.statSize
            if (statSize <= descriptor.startOffset) return -1L
            return statSize - descriptor.startOffset
        }
    }
}

internal class SteganographyAndroidMediaProbe(
    private val context: Context,
) {
    val stackCapabilities: AndroidMediaStackCapabilities by lazy {
        inspectStackCapabilities()
    }

    fun probe(request: AndroidMediaSourceRequest): AndroidMediaProbeResult {
        if (SteganographyAndroidMediaProtocol.deadlineExpired(
                request.base.deadlineEpochMicros,
            )
        ) {
            return rejected("android-media-deadline-expired")
        }
        val source = AndroidMediaSourceHandle.open(context, request)
            ?: return rejected("android-media-source-unavailable-or-unbounded")
        return source.use { probeOpened(request, it) }
    }

    fun probeOpened(
        request: AndroidMediaSourceRequest,
        source: AndroidMediaSourceHandle,
    ): AndroidMediaProbeResult {
        if (SteganographyAndroidMediaProtocol.deadlineExpired(
                request.base.deadlineEpochMicros,
            )
        ) {
            return rejected("android-media-deadline-expired")
        }
        if (!hasSupportedMp4FileType(source)) {
            return rejected("android-media-not-supported-mp4")
        }
        val extractor = MediaExtractor()
        return try {
            extractor.setDataSource(
                source.fileDescriptor,
                source.startOffset,
                source.sourceBytes,
            )
            inspectTracks(request, source.sourceBytes, extractor)
        } catch (_: Exception) {
            rejected("android-media-extractor-rejected-source")
        } finally {
            runCatching { extractor.release() }
        }
    }

    private fun inspectTracks(
        request: AndroidMediaSourceRequest,
        sourceBytes: Long,
        extractor: MediaExtractor,
    ): AndroidMediaProbeResult {
        val trackCount = extractor.trackCount
        if (trackCount <= 0 ||
            trackCount + 1 > request.maximumStructureEntries ||
            trackCount + 1 > SteganographyAndroidMediaProtocol.MAXIMUM_STRUCTURE_ENTRIES
        ) {
            return rejected("android-media-track-budget-exceeded")
        }
        val tracks = collectTracks(request, extractor, trackCount) ?: return rejected(
            if (SteganographyAndroidMediaProtocol.deadlineExpired(
                    request.base.deadlineEpochMicros,
                )
            ) {
                "android-media-deadline-expired"
            } else {
                "android-media-track-layout-unsupported"
            },
        )
        return admitVideoTrack(
            sourceBytes = sourceBytes,
            trackCount = trackCount,
            video = tracks.first,
            audio = tracks.second,
        )
    }

    private fun collectTracks(
        request: AndroidMediaSourceRequest,
        extractor: MediaExtractor,
        trackCount: Int,
    ): Pair<IndexedMediaFormat, IndexedMediaFormat?>? {
        var video: IndexedMediaFormat? = null
        var audio: IndexedMediaFormat? = null
        for (index in 0 until trackCount) {
            if (SteganographyAndroidMediaProtocol.deadlineExpired(
                    request.base.deadlineEpochMicros,
                )
            ) {
                return null
            }
            val format = extractor.getTrackFormat(index)
            val mime = format.optionalString(MediaFormat.KEY_MIME) ?: continue
            when {
                mime.startsWith("video/") -> {
                    if (video != null) return null
                    video = IndexedMediaFormat(index, format, mime)
                }
                mime.startsWith("audio/") -> {
                    if (audio != null) return null
                    audio = IndexedMediaFormat(index, format, mime)
                }
            }
        }
        return video?.let { Pair(it, audio) }
    }

    private fun admitVideoTrack(
        sourceBytes: Long,
        trackCount: Int,
        video: IndexedMediaFormat,
        audio: IndexedMediaFormat?,
    ): AndroidMediaProbeResult {
        if (video.mime != MediaFormat.MIMETYPE_VIDEO_AVC &&
            video.mime != MediaFormat.MIMETYPE_VIDEO_HEVC
        ) {
            return rejected("android-media-video-codec-unsupported")
        }
        val facts = readVideoFacts(sourceBytes, trackCount, video, audio)
            ?: return rejected("android-media-video-facts-invalid")
        val decoderName = findDecoder(video.format)
        if (decoderName == null) {
            return rejected("android-media-video-decoder-unavailable")
        }
        if (!stackCapabilities.outputStackAvailable) {
            return rejected("android-media-output-stack-unavailable")
        }
        return AndroidMediaProbeResult(
            status = "admitted",
            detailCode = "android-media-probe-admitted",
            facts = facts.copy(
                decoderAvailable = true,
                outputStackAvailable = true,
            ),
            decoderName = decoderName,
        )
    }

    private fun readVideoFacts(
        sourceBytes: Long,
        trackCount: Int,
        video: IndexedMediaFormat,
        audio: IndexedMediaFormat?,
    ): AndroidMediaProbeFacts? {
        val width = video.format.optionalInt(MediaFormat.KEY_WIDTH) ?: return null
        val height = video.format.optionalInt(MediaFormat.KEY_HEIGHT) ?: return null
        val duration = video.format.optionalLong(MediaFormat.KEY_DURATION) ?: return null
        val rotation = video.format.optionalInt(MediaFormat.KEY_ROTATION) ?: 0
        if (!validGeometry(width, height) ||
            duration < MINIMUM_DURATION_MICROS ||
            rotation !in VALID_ROTATIONS ||
            min(width, height) < MINIMUM_SHORT_EDGE ||
            max(width, height) < MINIMUM_LONG_EDGE
        ) {
            return null
        }
        val frameRate = video.format.optionalInt(MediaFormat.KEY_FRAME_RATE)
            ?.takeIf { it > 0 }
        return AndroidMediaProbeFacts(
            sourceBytes = sourceBytes,
            width = width,
            height = height,
            durationMicros = duration,
            rotationDegrees = rotation,
            videoMime = video.mime,
            audioMime = audio?.mime,
            videoTrackIndex = video.index,
            audioTrackIndex = audio?.index,
            frameRate = frameRate,
            inspectedStructureEntries = trackCount + 1,
            decoderAvailable = false,
            outputStackAvailable = false,
        )
    }

    private fun hasSupportedMp4FileType(source: AndroidMediaSourceHandle): Boolean {
        val header = readFileTypeBox(source) ?: return false
        val buffer = ByteBuffer.wrap(header).order(ByteOrder.BIG_ENDIAN)
        val size32 = buffer.int.toLong() and 0xffff_ffffL
        if (buffer.readAscii4() != "ftyp") return false
        val headerBytes = if (size32 == 1L) 16 else 8
        if (headerBytes == 16) buffer.long
        if (header.size < headerBytes + 8) return false
        val majorBrand = buffer.readAscii4()
        buffer.int
        if (majorBrand == "qt  ") return false
        if (majorBrand in SUPPORTED_MP4_BRANDS) return true
        while (buffer.remaining() >= 4) {
            if (buffer.readAscii4() in SUPPORTED_MP4_BRANDS) return true
        }
        return false
    }

    private fun readFileTypeBox(source: AndroidMediaSourceHandle): ByteArray? {
        val prefix = readRange(source, 16) ?: return null
        val buffer = ByteBuffer.wrap(prefix).order(ByteOrder.BIG_ENDIAN)
        val size32 = buffer.int.toLong() and 0xffff_ffffL
        if (buffer.readAscii4() != "ftyp" || size32 == 0L) return null
        val size = if (size32 == 1L) {
            if (prefix.size < 16) return null
            buffer.long
        } else {
            size32
        }
        if (size < 16 || size > MAXIMUM_FTYP_BYTES || size > source.sourceBytes) return null
        return readRange(source, size.toInt())
    }

    private fun readRange(source: AndroidMediaSourceHandle, length: Int): ByteArray? {
        val duplicate = ParcelFileDescriptor.dup(source.fileDescriptor)
        return duplicate.use {
            FileInputStream(it.fileDescriptor).use { stream ->
                val channel = stream.channel
                channel.position(source.startOffset)
                val output = ByteArray(length)
                val buffer = ByteBuffer.wrap(output)
                while (buffer.hasRemaining()) {
                    if (channel.read(buffer) < 0) return null
                }
                output
            }
        }
    }

    private fun inspectStackCapabilities(): AndroidMediaStackCapabilities {
        val extractorAvailable = runCatching { MediaExtractor().release() }.isSuccess
        val codecInfos = runCatching {
            MediaCodecList(MediaCodecList.ALL_CODECS).codecInfos.toList()
        }.getOrDefault(emptyList())
        val h264Decoder = codecInfos.hasCodec(MediaFormat.MIMETYPE_VIDEO_AVC, false)
        val hevcDecoder = codecInfos.hasCodec(MediaFormat.MIMETYPE_VIDEO_HEVC, false)
        val h264Encoder = codecInfos.hasCodec(MediaFormat.MIMETYPE_VIDEO_AVC, true)
        val aacEncoder = codecInfos.hasCodec(MediaFormat.MIMETYPE_AUDIO_AAC, true)
        val muxer = inspectMp4Muxer()
        val rustSignal = SteganographyRobustVideoNative.isAvailable()
        val detailCode = when {
            !extractorAvailable -> "android-media-extractor-unavailable"
            !h264Decoder && !hevcDecoder -> "android-media-input-decoder-unavailable"
            !h264Encoder || !aacEncoder || !muxer -> "android-media-output-stack-unavailable"
            !rustSignal -> "android-media-rust-signal-unavailable"
            else -> "android-media-stack-ready"
        }
        return AndroidMediaStackCapabilities(
            extractorAvailable = extractorAvailable,
            h264DecoderAvailable = h264Decoder,
            hevcDecoderAvailable = hevcDecoder,
            h264EncoderAvailable = h264Encoder,
            aacEncoderAvailable = aacEncoder,
            mp4MuxerAvailable = muxer,
            rustSignalAvailable = rustSignal,
            detailCode = detailCode,
        )
    }

    private fun inspectMp4Muxer(): Boolean {
        val temporary = runCatching {
            java.io.File.createTempFile("cvt-muxer-", ".mp4", context.cacheDir)
        }.getOrNull() ?: return false
        return try {
            val muxer = MediaMuxer(
                temporary.absolutePath,
                MediaMuxer.OutputFormat.MUXER_OUTPUT_MPEG_4,
            )
            muxer.release()
            true
        } catch (_: Exception) {
            false
        } finally {
            temporary.delete()
        }
    }

    private fun findDecoder(format: MediaFormat): String? = runCatching {
        MediaCodecList(MediaCodecList.ALL_CODECS).findDecoderForFormat(format)
    }.getOrNull()

    private fun validGeometry(width: Int, height: Int): Boolean {
        if (width <= 0 || height <= 0 || width % 2 != 0 || height % 2 != 0) return false
        if (width > MAXIMUM_EDGE || height > MAXIMUM_EDGE) return false
        return width.toLong() * height.toLong() <= MAXIMUM_PIXELS
    }

    private fun rejected(detailCode: String) = AndroidMediaProbeResult(
        status = "rejected",
        detailCode = detailCode,
    )

    private data class IndexedMediaFormat(
        val index: Int,
        val format: MediaFormat,
        val mime: String,
    )

    companion object {
        private const val MAXIMUM_FTYP_BYTES = 1024L * 1024L
        private const val MAXIMUM_EDGE = 4096
        private const val MAXIMUM_PIXELS = 4096L * 2160L
        private const val MINIMUM_DURATION_MICROS = 10_000_000L
        private const val MINIMUM_SHORT_EDGE = 480
        private const val MINIMUM_LONG_EDGE = 640
        private val VALID_ROTATIONS = setOf(0, 90, 180, 270)
        private val SUPPORTED_MP4_BRANDS = setOf(
            "isom",
            "iso2",
            "iso3",
            "iso4",
            "iso5",
            "iso6",
            "mp41",
            "mp42",
            "avc1",
            "hvc1",
            "hev1",
            "M4V ",
        )
    }
}

private fun List<MediaCodecInfo>.hasCodec(mime: String, encoder: Boolean): Boolean {
    return any { info ->
        info.isEncoder == encoder && info.supportedTypes.any { it.equals(mime, true) }
    }
}

private fun MediaFormat.optionalInt(key: String): Int? =
    if (containsKey(key)) runCatching { getInteger(key) }.getOrNull() else null

private fun MediaFormat.optionalLong(key: String): Long? =
    if (containsKey(key)) runCatching { getLong(key) }.getOrNull() else null

private fun MediaFormat.optionalString(key: String): String? =
    if (containsKey(key)) runCatching { getString(key) }.getOrNull() else null

private fun ByteBuffer.readAscii4(): String {
    val bytes = ByteArray(4)
    get(bytes)
    return bytes.toString(Charsets.US_ASCII)
}
