package app.vocabulary.cipher_vault_toolbox

import android.media.MediaCodec
import android.media.MediaExtractor
import android.media.MediaFormat
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.math.max

internal class SteganographyAndroidRobustRevealSession(
    private val sessionId: String,
    private val request: AndroidMediaRevealRequest,
    private val source: AndroidMediaSourceHandle,
    private val admission: AndroidMediaProbeResult,
) : AndroidMediaWorkerSession {
    private val cancellationRequested = AtomicBoolean(false)
    private val finished = CountDownLatch(1)
    private val stateLock = Any()
    private var recoveryHandle = 0L
    private var snapshot = AndroidMediaSessionSnapshot(
        sessionId = sessionId,
        state = "running",
        sequence = 0,
        decodedFrames = 0,
        processedBytes = 0,
        sourceBytes = source.sourceBytes,
        detailCode = "android-media-reveal-started",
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

    override fun release() {
        val active = synchronized(stateLock) {
            val value = recoveryHandle
            recoveryHandle = 0L
            snapshot = snapshot.copy(recoveredTransportHandle = null)
            value
        }
        SteganographyRobustVideoRevealNative.destroyRecovery(active)
    }

    override fun run() {
        var terminalState = "failed"
        var terminalDetail = "android-media-reveal-failed"
        var recovered = 0L
        try {
            recovered = revealStream()
            terminalState = "succeeded"
            terminalDetail = "android-media-reveal-recovered"
        } catch (_: AndroidMediaSessionCancelled) {
            terminalState = "cancelled"
            terminalDetail = "android-media-session-cancelled"
        } catch (_: AndroidMediaSessionDeadlineExpired) {
            terminalState = "cancelled"
            terminalDetail = "android-media-deadline-expired"
        } catch (error: AndroidMediaSessionFailure) {
            terminalDetail = error.detailCode
        } catch (error: RobustVideoNativeException) {
            terminalDetail = if (error.statusCode == AUTHENTICATION_FAILED) {
                "android-media-payload-unavailable"
            } else {
                "android-media-rust-signal-${error.statusCode}"
            }
        } catch (_: Exception) {
            terminalDetail = "android-media-reveal-failed"
        } finally {
            runCatching { source.close() }
            if (terminalState != "succeeded") {
                runCatching { SteganographyRobustVideoRevealNative.destroyRecovery(recovered) }
                recovered = 0L
            }
            synchronized(stateLock) {
                recoveryHandle = recovered
                snapshot = snapshot.copy(
                    state = terminalState,
                    sequence = snapshot.sequence + 1,
                    detailCode = terminalDetail,
                    durationMicros = admission.facts?.durationMicros,
                    recoveredTransportHandle = recovered.takeIf { it != 0L },
                )
            }
            finished.countDown()
        }
    }

    private fun revealStream(): Long {
        val facts = admission.facts
            ?: throw AndroidMediaSessionFailure("android-media-admission-missing")
        val decoderName = admission.decoderName
            ?: throw AndroidMediaSessionFailure("android-media-decoder-unavailable")
        if (!SteganographyRobustVideoNative.isAvailable()) {
            throw AndroidMediaSessionFailure("android-media-rust-signal-unavailable")
        }
        val signal = SteganographyRobustVideoRevealNative.create(
            width = facts.width,
            height = facts.height,
            stride = facts.width,
            locatorKeyHandle = request.locatorKeyHandle,
        )
        signal.use {
            decodeFrames(facts, decoderName, it)
            return it.finishRecovery()
        }
    }

    private fun decodeFrames(
        facts: AndroidMediaProbeFacts,
        decoderName: String,
        signal: SteganographyRobustVideoRevealNative,
    ) {
        val extractor = MediaExtractor()
        var decoder: MediaCodec? = null
        try {
            extractor.setDataSource(source.fileDescriptor, source.startOffset, source.sourceBytes)
            extractor.selectTrack(facts.videoTrackIndex)
            val format = extractor.getTrackFormat(facts.videoTrackIndex)
            format.setInteger(
                MediaFormat.KEY_COLOR_FORMAT,
                android.media.MediaCodecInfo.CodecCapabilities.COLOR_FormatYUV420Flexible,
            )
            decoder = MediaCodec.createByCodecName(decoderName)
            decoder.configure(format, null, null, 0)
            decoder.start()
            runCodecLoop(extractor, decoder, facts, signal)
        } finally {
            decoder?.let {
                runCatching { it.stop() }
                runCatching { it.release() }
            }
            extractor.release()
        }
    }

    private fun runCodecLoop(
        extractor: MediaExtractor,
        decoder: MediaCodec,
        facts: AndroidMediaProbeFacts,
        signal: SteganographyRobustVideoRevealNative,
    ) {
        val info = MediaCodec.BufferInfo()
        var inputEnded = false
        var outputEnded = false
        while (!outputEnded) {
            checkSessionBoundary()
            if (!inputEnded) inputEnded = feedInput(extractor, decoder)
            val outputIndex = decoder.dequeueOutputBuffer(info, DEQUEUE_TIMEOUT_MICROS)
            when {
                outputIndex >= 0 -> outputEnded = consumeFrame(
                    decoder,
                    outputIndex,
                    info,
                    facts,
                    signal,
                )
                outputIndex == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED ->
                    validateOutputFormat(decoder.outputFormat, facts)
            }
        }
        if (snapshot().decodedFrames <= 0) {
            throw AndroidMediaSessionFailure("android-media-no-decodable-frames")
        }
    }

    private fun feedInput(extractor: MediaExtractor, decoder: MediaCodec): Boolean {
        val index = decoder.dequeueInputBuffer(DEQUEUE_TIMEOUT_MICROS)
        if (index < 0) return false
        val input = decoder.getInputBuffer(index)
            ?: throw AndroidMediaSessionFailure("android-media-input-buffer-unavailable")
        input.clear()
        val size = extractor.readSampleData(input, 0)
        if (size < 0) {
            decoder.queueInputBuffer(index, 0, 0, 0, MediaCodec.BUFFER_FLAG_END_OF_STREAM)
            return true
        }
        rejectUnsafeSampleFlags(extractor.sampleFlags)
        val flags = if (extractor.sampleFlags and MediaExtractor.SAMPLE_FLAG_SYNC != 0) {
            MediaCodec.BUFFER_FLAG_KEY_FRAME
        } else {
            0
        }
        decoder.queueInputBuffer(index, 0, size, extractor.sampleTime, flags)
        updateProcessedBytes(size.toLong())
        extractor.advance()
        return false
    }

    private fun consumeFrame(
        decoder: MediaCodec,
        index: Int,
        info: MediaCodec.BufferInfo,
        facts: AndroidMediaProbeFacts,
        signal: SteganographyRobustVideoRevealNative,
    ): Boolean {
        val endOfStream = info.flags and MediaCodec.BUFFER_FLAG_END_OF_STREAM != 0
        try {
            if (info.size <= 0 || info.flags and MediaCodec.BUFFER_FLAG_CODEC_CONFIG != 0) {
                return endOfStream
            }
            val image = decoder.getOutputImage(index)
                ?: throw AndroidMediaSessionFailure("android-media-yuv-image-unavailable")
            image.use {
                val frame = AndroidYuv420Frame.copyFrom(
                    it,
                    facts.width,
                    facts.height,
                    request.source.maximumDecodedFrameBytes,
                )
                try {
                    signal.processFrame(info.presentationTimeUs, frame.luma)
                    updateDecodedFrame(frame.byteCount)
                } finally {
                    frame.clear()
                }
            }
        } finally {
            decoder.releaseOutputBuffer(index, false)
        }
        return endOfStream
    }

    private fun rejectUnsafeSampleFlags(flags: Int) {
        if (flags and MediaExtractor.SAMPLE_FLAG_ENCRYPTED != 0 ||
            flags and MediaExtractor.SAMPLE_FLAG_PARTIAL_FRAME != 0
        ) {
            throw AndroidMediaSessionFailure("android-media-encrypted-or-partial-sample")
        }
    }

    private fun validateOutputFormat(format: MediaFormat, facts: AndroidMediaProbeFacts) {
        val width = format.integerOr(MediaFormat.KEY_WIDTH, facts.width)
        val height = format.integerOr(MediaFormat.KEY_HEIGHT, facts.height)
        if (width != facts.width || height != facts.height) {
            throw AndroidMediaSessionFailure("android-media-output-geometry-changed")
        }
    }

    private fun checkSessionBoundary() {
        if (cancellationRequested.get()) throw AndroidMediaSessionCancelled()
        if (SteganographyAndroidMediaProtocol.deadlineExpired(
                request.source.base.deadlineEpochMicros,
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
            detailCode = "android-media-revealing",
        )
    }

    private fun updateDecodedFrame(frameBytes: Long) = synchronized(stateLock) {
        snapshot = snapshot.copy(
            sequence = snapshot.sequence + 1,
            decodedFrames = Math.addExact(snapshot.decodedFrames, 1L),
            maximumObservedFrameBytes = max(snapshot.maximumObservedFrameBytes ?: 0L, frameBytes),
            detailCode = "android-media-revealing",
        )
    }

    companion object {
        private const val DEQUEUE_TIMEOUT_MICROS = 10_000L
        private const val AUTHENTICATION_FAILED = 7
    }
}
