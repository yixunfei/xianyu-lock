package app.vocabulary.cipher_vault_toolbox

import android.content.Context
import android.media.MediaCodec
import android.media.MediaCodecInfo
import android.media.MediaExtractor
import android.media.MediaFormat
import android.media.MediaMuxer
import android.net.Uri
import android.os.ParcelFileDescriptor
import android.system.Os
import java.nio.ByteBuffer
import kotlin.math.max

internal class SteganographyAndroidH264Muxer(
    context: Context,
    sinkUri: Uri,
    private val facts: AndroidMediaProbeFacts,
    private val maximumOutputBytes: Long,
) : AutoCloseable {
    private val sink = openSink(context, sinkUri)
    private val muxer = MediaMuxer(
        sink.fileDescriptor,
        MediaMuxer.OutputFormat.MUXER_OUTPUT_MPEG_4,
    )
    private val encoder = MediaCodec.createEncoderByType(VIDEO_MIME)
    private val bufferInfo = MediaCodec.BufferInfo()
    private var videoTrack = -1
    private var audioTrack = -1
    private var muxerStarted = false
    private var encoderFinished = false
    private var closed = false
    private var committed = false

    init {
        muxer.setOrientationHint(facts.rotationDegrees)
        encoder.configure(videoFormat(facts), null, null, MediaCodec.CONFIGURE_FLAG_ENCODE)
        encoder.start()
    }

    fun registerAudioTrack(format: MediaFormat) {
        check(!muxerStarted && audioTrack < 0)
        val mime = format.getString(MediaFormat.KEY_MIME)
        if (mime != AUDIO_MIME) {
            throw AndroidMediaSessionFailure("android-media-audio-transcode-required")
        }
        audioTrack = muxer.addTrack(format)
    }

    fun queueFrame(
        frame: AndroidYuv420Frame,
        ptsMicros: Long,
        boundary: () -> Unit,
    ) {
        check(!encoderFinished)
        val bytes = frame.toPlanarBytes()
        try {
            val index = awaitInputBuffer(boundary)
            val input = encoder.getInputBuffer(index)
                ?: throw AndroidMediaSessionFailure("android-media-encoder-input-unavailable")
            if (input.capacity() < bytes.size) {
                throw AndroidMediaSessionFailure("android-media-encoder-frame-too-large")
            }
            input.clear()
            input.put(bytes)
            encoder.queueInputBuffer(index, 0, bytes.size, ptsMicros, 0)
            drainEncoder(endOfStream = false, boundary = boundary)
        } finally {
            bytes.fill(0)
        }
    }

    fun finishVideo(boundary: () -> Unit) {
        if (encoderFinished) return
        val index = awaitInputBuffer(boundary)
        encoder.queueInputBuffer(
            index,
            0,
            0,
            0,
            MediaCodec.BUFFER_FLAG_END_OF_STREAM,
        )
        drainEncoder(endOfStream = true, boundary = boundary)
        encoderFinished = true
    }

    fun copyAacTrack(
        source: AndroidMediaSourceHandle,
        boundary: () -> Unit,
    ) {
        val trackIndex = facts.audioTrackIndex
            ?: throw AndroidMediaSessionFailure("android-media-audio-track-required")
        check(muxerStarted && audioTrack >= 0)
        val extractor = MediaExtractor()
        try {
            extractor.setDataSource(source.fileDescriptor, source.startOffset, source.sourceBytes)
            extractor.selectTrack(trackIndex)
            val capacity = audioBufferCapacity(extractor.getTrackFormat(trackIndex))
            val buffer = ByteBuffer.allocateDirect(capacity)
            val info = MediaCodec.BufferInfo()
            while (true) {
                boundary()
                buffer.clear()
                val size = extractor.readSampleData(buffer, 0)
                if (size < 0) break
                if (size > capacity) {
                    throw AndroidMediaSessionFailure("android-media-audio-sample-budget-exceeded")
                }
                info.set(0, size, extractor.sampleTime, extractor.sampleFlags)
                muxer.writeSampleData(audioTrack, buffer, info)
                extractor.advance()
            }
        } finally {
            extractor.release()
        }
    }

    fun finishOutput(): Long {
        if (!muxerStarted || !encoderFinished) {
            throw AndroidMediaSessionFailure("android-media-output-incomplete")
        }
        muxer.stop()
        muxerStarted = false
        val outputBytes = sink.statSize
        if (outputBytes <= 0 || outputBytes > maximumOutputBytes) {
            throw AndroidMediaSessionFailure("android-media-output-budget-exceeded")
        }
        committed = true
        return outputBytes
    }

    override fun close() {
        if (closed) return
        closed = true
        runCatching { encoder.stop() }
        runCatching { encoder.release() }
        if (muxerStarted) runCatching { muxer.stop() }
        runCatching { muxer.release() }
        if (!committed) runCatching { Os.ftruncate(sink.fileDescriptor, 0L) }
        runCatching { sink.close() }
    }

    private fun awaitInputBuffer(boundary: () -> Unit): Int {
        while (true) {
            boundary()
            val index = encoder.dequeueInputBuffer(DEQUEUE_TIMEOUT_MICROS)
            if (index >= 0) return index
            drainEncoder(endOfStream = false, boundary = boundary)
        }
    }

    private fun drainEncoder(endOfStream: Boolean, boundary: () -> Unit) {
        while (true) {
            boundary()
            when (val index = encoder.dequeueOutputBuffer(bufferInfo, DEQUEUE_TIMEOUT_MICROS)) {
                MediaCodec.INFO_TRY_AGAIN_LATER -> if (!endOfStream) return
                MediaCodec.INFO_OUTPUT_FORMAT_CHANGED -> registerVideoTrack()
                else -> if (index >= 0 && consumeEncodedBuffer(index)) return
            }
        }
    }

    private fun registerVideoTrack() {
        if (videoTrack >= 0) {
            throw AndroidMediaSessionFailure("android-media-encoder-format-repeated")
        }
        videoTrack = muxer.addTrack(encoder.outputFormat)
        if (audioTrack < 0) {
            throw AndroidMediaSessionFailure("android-media-audio-track-required")
        }
        muxer.start()
        muxerStarted = true
    }

    private fun consumeEncodedBuffer(index: Int): Boolean {
        try {
            if (bufferInfo.size > 0) {
                if (!muxerStarted || videoTrack < 0) {
                    throw AndroidMediaSessionFailure("android-media-muxer-not-started")
                }
                val output = encoder.getOutputBuffer(index)
                    ?: throw AndroidMediaSessionFailure("android-media-encoder-output-unavailable")
                output.position(bufferInfo.offset)
                output.limit(Math.addExact(bufferInfo.offset, bufferInfo.size))
                muxer.writeSampleData(videoTrack, output, bufferInfo)
            }
            return bufferInfo.flags and MediaCodec.BUFFER_FLAG_END_OF_STREAM != 0
        } finally {
            encoder.releaseOutputBuffer(index, false)
        }
    }

    companion object {
        private const val VIDEO_MIME = "video/avc"
        private const val AUDIO_MIME = "audio/mp4a-latm"
        private const val DEQUEUE_TIMEOUT_MICROS = 10_000L
        private const val MAXIMUM_AUDIO_SAMPLE_BYTES = 8 * 1024 * 1024

        private fun openSink(context: Context, uri: Uri): ParcelFileDescriptor =
            context.contentResolver.openFileDescriptor(uri, "rwt")
                ?: throw AndroidMediaSessionFailure("android-media-sink-unavailable")

        private fun videoFormat(facts: AndroidMediaProbeFacts): MediaFormat =
            MediaFormat.createVideoFormat(VIDEO_MIME, facts.width, facts.height).apply {
                setInteger(
                    MediaFormat.KEY_COLOR_FORMAT,
                    MediaCodecInfo.CodecCapabilities.COLOR_FormatYUV420Flexible,
                )
                setInteger(MediaFormat.KEY_BIT_RATE, videoBitrate(facts.width, facts.height))
                setInteger(MediaFormat.KEY_FRAME_RATE, facts.frameRate?.coerceIn(12, 60) ?: 24)
                setInteger(MediaFormat.KEY_I_FRAME_INTERVAL, 2)
            }

        private fun videoBitrate(width: Int, height: Int): Int =
            max(1_500_000L, width.toLong() * height * 6L)
                .coerceAtMost(20_000_000L)
                .toInt()

        private fun audioBufferCapacity(format: MediaFormat): Int {
            val declared = if (format.containsKey(MediaFormat.KEY_MAX_INPUT_SIZE)) {
                format.getInteger(MediaFormat.KEY_MAX_INPUT_SIZE)
            } else {
                256 * 1024
            }
            return declared.coerceIn(1, MAXIMUM_AUDIO_SAMPLE_BYTES)
        }
    }
}
