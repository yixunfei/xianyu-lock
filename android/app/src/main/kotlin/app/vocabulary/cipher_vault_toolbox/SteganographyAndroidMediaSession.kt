package app.vocabulary.cipher_vault_toolbox

import android.graphics.ImageFormat
import android.media.Image
import android.media.MediaCodec
import android.media.MediaExtractor
import android.media.MediaFormat
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.math.max

internal data class AndroidMediaSessionSnapshot(
    val sessionId: String,
    val state: String,
    val sequence: Long,
    val decodedFrames: Long,
    val processedBytes: Long,
    val sourceBytes: Long,
    val detailCode: String,
    val maximumObservedFrameBytes: Long?,
    val durationMicros: Long?,
    val recoveredTransportHandle: Long? = null,
) {
    fun toMap(): Map<String, Any?> = mapOf(
        "protocolVersion" to SteganographyAndroidMediaProtocol.VERSION,
        "sessionId" to sessionId,
        "state" to state,
        "sequence" to sequence,
        "decodedFrames" to decodedFrames,
        "processedBytes" to processedBytes,
        "sourceBytes" to sourceBytes,
        "detailCode" to detailCode,
        "maximumObservedFrameBytes" to maximumObservedFrameBytes,
        "durationMicros" to durationMicros,
        "recoveredTransportHandle" to recoveredTransportHandle,
    )
}

internal interface AndroidMediaWorkerSession : Runnable {
    fun snapshot(): AndroidMediaSessionSnapshot

    fun cancel(): String

    fun awaitFinished(timeoutSeconds: Long): Boolean

    fun release() = Unit
}

internal class SteganographyAndroidMediaSession(
    private val sessionId: String,
    private val request: AndroidMediaSourceRequest,
    private val source: AndroidMediaSourceHandle,
    private val admission: AndroidMediaProbeResult,
) : AndroidMediaWorkerSession {
    private val cancellationRequested = AtomicBoolean(false)
    private val finished = CountDownLatch(1)
    private val stateLock = Any()
    private var snapshot = AndroidMediaSessionSnapshot(
        sessionId = sessionId,
        state = "running",
        sequence = 0,
        decodedFrames = 0,
        processedBytes = 0,
        sourceBytes = source.sourceBytes,
        detailCode = "android-media-session-started",
        maximumObservedFrameBytes = null,
        durationMicros = null,
    )

    override fun snapshot(): AndroidMediaSessionSnapshot = synchronized(stateLock) { snapshot }

    override fun cancel(): String {
        if (finished.count == 0L) return "terminal"
        cancellationRequested.set(true)
        synchronized(stateLock) {
            if (snapshot.state == "running") {
                snapshot = snapshot.copy(
                    state = "cancelling",
                    sequence = snapshot.sequence + 1,
                    detailCode = "android-media-session-cancelling",
                )
            }
        }
        return "cancelling"
    }

    override fun awaitFinished(timeoutSeconds: Long): Boolean =
        finished.await(timeoutSeconds, TimeUnit.SECONDS)

    override fun run() {
        var terminalState = "failed"
        var terminalDetail = "android-media-session-failed"
        try {
            decodeStream()
            if (cancellationRequested.get()) {
                terminalState = "cancelled"
                terminalDetail = "android-media-session-cancelled"
            } else {
                terminalState = "succeeded"
                terminalDetail = "android-media-analysis-complete"
            }
        } catch (_: AndroidMediaSessionCancelled) {
            terminalState = "cancelled"
            terminalDetail = "android-media-session-cancelled"
        } catch (_: AndroidMediaSessionDeadlineExpired) {
            terminalState = "cancelled"
            terminalDetail = "android-media-deadline-expired"
        } catch (error: AndroidMediaSessionFailure) {
            terminalDetail = error.detailCode
        } catch (_: Exception) {
            terminalDetail = "android-media-session-failed"
        } finally {
            runCatching { source.close() }
            synchronized(stateLock) {
                snapshot = snapshot.copy(
                    state = terminalState,
                    sequence = snapshot.sequence + 1,
                    detailCode = terminalDetail,
                    durationMicros = admission.facts?.durationMicros,
                )
            }
            finished.countDown()
        }
    }

    private fun decodeStream() {
        val facts = admission.facts
            ?: throw AndroidMediaSessionFailure("android-media-admission-missing")
        val decoderName = admission.decoderName
            ?: throw AndroidMediaSessionFailure("android-media-decoder-unavailable")
        val extractor = MediaExtractor()
        var codec: MediaCodec? = null
        try {
            extractor.setDataSource(
                source.fileDescriptor,
                source.startOffset,
                source.sourceBytes,
            )
            extractor.selectTrack(facts.videoTrackIndex)
            val format = extractor.getTrackFormat(facts.videoTrackIndex)
            format.setInteger(
                MediaFormat.KEY_COLOR_FORMAT,
                android.media.MediaCodecInfo.CodecCapabilities.COLOR_FormatYUV420Flexible,
            )
            codec = MediaCodec.createByCodecName(decoderName)
            codec.configure(format, null, null, 0)
            codec.start()
            runCodecLoop(extractor, codec, facts)
        } finally {
            codec?.let {
                runCatching { it.stop() }
                runCatching { it.release() }
            }
            runCatching { extractor.release() }
        }
    }

    private fun runCodecLoop(
        extractor: MediaExtractor,
        codec: MediaCodec,
        facts: AndroidMediaProbeFacts,
    ) {
        val bufferInfo = MediaCodec.BufferInfo()
        var inputEnded = false
        var outputEnded = false
        while (!outputEnded) {
            checkSessionBoundary()
            if (!inputEnded) {
                inputEnded = feedInput(extractor, codec)
            }
            val outputIndex = codec.dequeueOutputBuffer(bufferInfo, DEQUEUE_TIMEOUT_MICROS)
            when {
                outputIndex >= 0 -> {
                    outputEnded = consumeOutput(codec, outputIndex, bufferInfo, facts)
                }
                outputIndex == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED -> {
                    validateOutputFormat(codec.outputFormat, facts)
                }
                outputIndex == MediaCodec.INFO_TRY_AGAIN_LATER -> Unit
            }
        }
        if (snapshot().decodedFrames <= 0) {
            throw AndroidMediaSessionFailure("android-media-no-decodable-frames")
        }
    }

    private fun feedInput(extractor: MediaExtractor, codec: MediaCodec): Boolean {
        val inputIndex = codec.dequeueInputBuffer(DEQUEUE_TIMEOUT_MICROS)
        if (inputIndex < 0) return false
        val input = codec.getInputBuffer(inputIndex)
            ?: throw AndroidMediaSessionFailure("android-media-input-buffer-unavailable")
        input.clear()
        val sampleSize = extractor.readSampleData(input, 0)
        if (sampleSize < 0) {
            codec.queueInputBuffer(
                inputIndex,
                0,
                0,
                0,
                MediaCodec.BUFFER_FLAG_END_OF_STREAM,
            )
            return true
        }
        val sampleFlags = extractor.sampleFlags
        if (sampleFlags and MediaExtractor.SAMPLE_FLAG_ENCRYPTED != 0 ||
            sampleFlags and MediaExtractor.SAMPLE_FLAG_PARTIAL_FRAME != 0
        ) {
            throw AndroidMediaSessionFailure("android-media-encrypted-or-partial-sample")
        }
        val codecFlags = if (sampleFlags and MediaExtractor.SAMPLE_FLAG_SYNC != 0) {
            MediaCodec.BUFFER_FLAG_KEY_FRAME
        } else {
            0
        }
        codec.queueInputBuffer(
            inputIndex,
            0,
            sampleSize,
            extractor.sampleTime,
            codecFlags,
        )
        updateProcessedBytes(sampleSize.toLong())
        extractor.advance()
        return false
    }

    private fun consumeOutput(
        codec: MediaCodec,
        outputIndex: Int,
        info: MediaCodec.BufferInfo,
        facts: AndroidMediaProbeFacts,
    ): Boolean {
        val endOfStream = info.flags and MediaCodec.BUFFER_FLAG_END_OF_STREAM != 0
        try {
            if (info.size > 0 && info.flags and MediaCodec.BUFFER_FLAG_CODEC_CONFIG == 0) {
                val image = codec.getOutputImage(outputIndex)
                    ?: throw AndroidMediaSessionFailure(
                        "android-media-yuv-image-unavailable",
                    )
                image.use {
                    val frameBytes = validateImage(it, facts)
                    updateDecodedFrame(frameBytes)
                }
            }
        } finally {
            codec.releaseOutputBuffer(outputIndex, false)
        }
        return endOfStream
    }

    private fun validateImage(image: Image, facts: AndroidMediaProbeFacts): Long {
        if (image.format != ImageFormat.YUV_420_888 || image.planes.size != 3) {
            throw AndroidMediaSessionFailure("android-media-yuv-layout-unsupported")
        }
        val crop = image.cropRect
        if (crop.left != 0 || crop.top != 0 ||
            crop.width() != facts.width || crop.height() != facts.height
        ) {
            throw AndroidMediaSessionFailure("android-media-visible-crop-unsupported")
        }
        val yBytes = validatePlane(image.planes[0], facts.width, facts.height, true)
        val chromaWidth = facts.width / 2
        val chromaHeight = facts.height / 2
        val uBytes = validatePlane(image.planes[1], chromaWidth, chromaHeight, false)
        val vBytes = validatePlane(image.planes[2], chromaWidth, chromaHeight, false)
        val total = Math.addExact(yBytes, Math.addExact(uBytes, vBytes))
        if (total > request.maximumDecodedFrameBytes) {
            throw AndroidMediaSessionFailure("android-media-frame-budget-exceeded")
        }
        return total
    }

    private fun validatePlane(
        plane: Image.Plane,
        columns: Int,
        rows: Int,
        requireUnitPixelStride: Boolean,
    ): Long {
        val rowStride = plane.rowStride
        val pixelStride = plane.pixelStride
        if (rowStride <= 0 || pixelStride <= 0 ||
            requireUnitPixelStride && pixelStride != 1
        ) {
            throw AndroidMediaSessionFailure("android-media-plane-layout-invalid")
        }
        val required = Math.addExact(
            Math.multiplyExact((rows - 1).toLong(), rowStride.toLong()),
            Math.addExact(
                Math.multiplyExact((columns - 1).toLong(), pixelStride.toLong()),
                1L,
            ),
        )
        if (required > plane.buffer.remaining().toLong()) {
            throw AndroidMediaSessionFailure("android-media-plane-buffer-truncated")
        }
        return required
    }

    private fun validateOutputFormat(format: MediaFormat, facts: AndroidMediaProbeFacts) {
        val width = if (format.containsKey(MediaFormat.KEY_WIDTH)) {
            format.getInteger(MediaFormat.KEY_WIDTH)
        } else {
            facts.width
        }
        val height = if (format.containsKey(MediaFormat.KEY_HEIGHT)) {
            format.getInteger(MediaFormat.KEY_HEIGHT)
        } else {
            facts.height
        }
        if (width != facts.width || height != facts.height) {
            throw AndroidMediaSessionFailure("android-media-output-geometry-changed")
        }
    }

    private fun checkSessionBoundary() {
        if (cancellationRequested.get()) throw AndroidMediaSessionCancelled()
        if (SteganographyAndroidMediaProtocol.deadlineExpired(
                request.base.deadlineEpochMicros,
            )
        ) {
            throw AndroidMediaSessionDeadlineExpired()
        }
    }

    private fun updateProcessedBytes(increment: Long) = synchronized(stateLock) {
        val processed = Math.addExact(snapshot.processedBytes, increment)
        if (processed > snapshot.sourceBytes) {
            throw AndroidMediaSessionFailure("android-media-source-budget-exceeded")
        }
        snapshot = snapshot.copy(
            sequence = snapshot.sequence + 1,
            processedBytes = processed,
            detailCode = "android-media-decoding",
        )
    }

    private fun updateDecodedFrame(frameBytes: Long) = synchronized(stateLock) {
        snapshot = snapshot.copy(
            sequence = snapshot.sequence + 1,
            decodedFrames = Math.addExact(snapshot.decodedFrames, 1L),
            maximumObservedFrameBytes = max(
                snapshot.maximumObservedFrameBytes ?: 0L,
                frameBytes,
            ),
            detailCode = "android-media-decoding",
        )
    }

    companion object {
        private const val DEQUEUE_TIMEOUT_MICROS = 10_000L
    }
}

internal class AndroidMediaSessionCancelled : Exception()

internal class AndroidMediaSessionDeadlineExpired : Exception()

internal class AndroidMediaSessionFailure(val detailCode: String) : Exception()
