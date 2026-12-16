package app.vocabulary.cipher_vault_toolbox

import java.nio.ByteBuffer
import java.security.MessageDigest
import java.util.zip.CRC32

/** One bounded connection-local capsule. Only complete, exact bytes earn a receipt. */
internal class SecureBleFrameInbox {
    companion object {
        const val MAX_FRAMES = 1024
        const val MAX_PAYLOAD = 480
        const val MAX_CAPSULE = MAX_FRAMES * MAX_PAYLOAD
        private val MAGIC = "CVTFRM01".toByteArray(Charsets.US_ASCII)
        private val RECEIPT_MAGIC = "CVTBLE01".toByteArray(Charsets.US_ASCII)
    }

    private var owner: String? = null
    private var streamId = 0L
    private var capsuleLength = 0
    private var fragmentCount = 0
    private var payloadBytes = 0
    private val frames = sortedMapOf<Int, ByteArray>()

    @Synchronized
    fun belongsTo(peer: String): Boolean = owner == peer

    @Synchronized
    fun accept(peer: String, encoded: ByteArray) {
        val frame = decode(encoded)
        if (owner != null && (owner != peer || streamId != frame.streamId ||
            capsuleLength != frame.length || fragmentCount != frame.count)) {
            throw SecureBleFailure("ble_frame_conflict")
        }
        val previous = frames[frame.index]
        if (previous != null) {
            if (!previous.contentEquals(encoded)) throw SecureBleFailure("ble_frame_conflict")
            return
        }
        val nextBytes = payloadBytes + encoded.size - 34
        val remaining = frame.count - frames.size - 1
        if (nextBytes + remaining > frame.length || nextBytes + remaining * MAX_PAYLOAD < frame.length) {
            throw SecureBleFailure("ble_frame_length_mismatch")
        }
        owner = peer
        streamId = frame.streamId
        capsuleLength = frame.length
        fragmentCount = frame.count
        frames[frame.index] = encoded.copyOf()
        payloadBytes = nextBytes
    }

    @Synchronized
    fun receipt(peer: String): ByteArray {
        requireComplete(peer)
        val digest = MessageDigest.getInstance("SHA-256")
        for (frame in frames.values) digest.update(frame, 30, frame.size - 34)
        return ByteBuffer.allocate(48).put(RECEIPT_MAGIC).putInt(streamId.toInt())
            .putInt(capsuleLength).put(digest.digest()).array()
    }

    @Synchronized
    fun takeFrames(peer: String): List<ByteArray> {
        requireComplete(peer)
        return frames.values.map { it.copyOf() }
    }

    @Synchronized
    fun clear() {
        frames.values.forEach { it.fill(0) }
        frames.clear()
        owner = null
        payloadBytes = 0
        fragmentCount = 0
        capsuleLength = 0
        streamId = 0
    }

    private fun requireComplete(peer: String) {
        if (owner != peer || frames.size != fragmentCount || frames.isEmpty() || payloadBytes != capsuleLength) {
            throw SecureBleFailure("ble_capsule_incomplete")
        }
    }

    private fun decode(bytes: ByteArray): Frame {
        if (bytes.size !in 35..514 || !bytes.copyOfRange(0, 8).contentEquals(MAGIC)) {
            throw SecureBleFailure("ble_invalid_frame")
        }
        val buffer = ByteBuffer.wrap(bytes)
        val crc = CRC32().apply { update(bytes, 0, bytes.size - 4) }.value
        if (unsigned(buffer.getInt(bytes.size - 4)) != crc || buffer.getShort(8).toInt() != 1) {
            throw SecureBleFailure("ble_invalid_frame")
        }
        val stream = unsigned(buffer.getInt(10))
        val length = unsigned(buffer.getInt(14))
        val index = unsigned(buffer.getInt(18))
        val count = unsigned(buffer.getInt(22))
        val payload = unsigned(buffer.getInt(26))
        if (stream == 0L || count !in 1L..MAX_FRAMES.toLong() || index >= count ||
            length !in count..count * MAX_PAYLOAD || payload !in 1L..MAX_PAYLOAD.toLong() ||
            bytes.size.toLong() != payload + 34) {
            throw SecureBleFailure("ble_invalid_frame")
        }
        return Frame(stream, length.toInt(), index.toInt(), count.toInt())
    }

    private fun unsigned(value: Int): Long = value.toLong() and 0xffffffffL
    private data class Frame(val streamId: Long, val length: Int, val index: Int, val count: Int)
}
