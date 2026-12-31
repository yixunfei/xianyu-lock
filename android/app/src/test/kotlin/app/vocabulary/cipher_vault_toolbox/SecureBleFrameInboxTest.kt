package app.vocabulary.cipher_vault_toolbox

import java.nio.ByteBuffer
import java.util.zip.CRC32
import org.junit.Assert.*
import org.junit.Test

class SecureBleFrameInboxTest {
    @Test(timeout = 1000)
    fun receiptMatchesDartOracleAndRequiresAllFragments() {
        val inbox = SecureBleFrameInbox()
        val first = frame(0, byteArrayOf(97, 98))
        inbox.accept("peer", frame(1, byteArrayOf(99)))
        assertThrows(SecureBleFailure::class.java) { inbox.receipt("peer") }
        inbox.accept("peer", first)
        assertEquals("435654424c4530311020304000000003" +
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", hex(inbox.receipt("peer")))
        assertEquals("43565446524d303100011020304000000003000000000000000200000002616226e89d04", hex(first))
    }

    @Test(timeout = 1000)
    fun duplicateFloodDoesNotGrowStorageAndConflictsCannotReplaceBytes() {
        val inbox = SecureBleFrameInbox()
        val first = frame(0, byteArrayOf(97, 98))
        repeat(5000) { inbox.accept("peer", first) }
        assertThrows(SecureBleFailure::class.java) { inbox.accept("peer", frame(0, byteArrayOf(97, 100))) }
        inbox.accept("peer", frame(1, byteArrayOf(99)))
        assertEquals(2, inbox.takeFrames("peer").size)
        assertArrayEquals(first, inbox.takeFrames("peer").first())
    }

    @Test(timeout = 1000)
    fun peerAndStreamCannotInterleaveOrReadAnotherReceipt() {
        val inbox = SecureBleFrameInbox()
        inbox.accept("peer", frame(0, byteArrayOf(97, 98)))
        assertThrows(SecureBleFailure::class.java) { inbox.accept("other", frame(1, byteArrayOf(99))) }
        val otherStream = frame(1, byteArrayOf(99), stream = 7)
        assertThrows(SecureBleFailure::class.java) { inbox.accept("peer", otherStream) }
        inbox.accept("peer", frame(1, byteArrayOf(99)))
        assertThrows(SecureBleFailure::class.java) { inbox.receipt("other") }
        assertEquals(48, inbox.receipt("peer").size)
    }

    @Test(timeout = 1000)
    fun invalidCrcAndImpossibleLengthsDoNotClaimOwnership() {
        val inbox = SecureBleFrameInbox()
        val corrupted = frame(0, byteArrayOf(97, 98)).also { it[30] = 0 }
        for (invalid in listOf(corrupted, ByteArray(0), ByteArray(515),
            frame(0, byteArrayOf(97, 98), length = 1),
            frame(0, byteArrayOf(97, 98), count = 1025))) {
            assertThrows(SecureBleFailure::class.java) { inbox.accept("bad", invalid) }
        }
        inbox.accept("peer", frame(0, byteArrayOf(97, 98)))
        assertTrue(inbox.belongsTo("peer"))
    }

    @Test(timeout = 1000)
    fun singleFrameCompletesAndCleanupForgetsOwnership() {
        val inbox = SecureBleFrameInbox()
        inbox.accept("peer", frame(0, byteArrayOf(97, 98, 99), count = 1))
        assertEquals(48, inbox.receipt("peer").size)
        inbox.clear()
        assertFalse(inbox.belongsTo("peer"))
        assertThrows(SecureBleFailure::class.java) { inbox.receipt("peer") }
        inbox.accept("other", frame(0, byteArrayOf(97, 98, 99), count = 1))
        assertEquals(1, inbox.takeFrames("other").size)
    }

    @Test(timeout = 1000)
    fun mtuReframingPreservesReceiptAndCapsCharacteristicValues() {
        val inbox = SecureBleFrameInbox()
        inbox.accept("peer", frame(0, ByteArray(478), length = 479))
        inbox.accept("peer", frame(1, byteArrayOf(1), length = 479))
        assertThrows(SecureBleFailure::class.java) { inbox.framesForMtu("peer", 23) }
        for (mtu in listOf(517, 247, 100)) {
            val receiver = SecureBleFrameInbox()
            inbox.framesForMtu("peer", mtu).forEach {
                assertTrue(it.size <= minOf(512, mtu - 3))
                receiver.accept("peer", it)
            }
            assertArrayEquals(inbox.receipt("peer"), receiver.receipt("peer"))
        }
    }

    private fun frame(index: Int, payload: ByteArray, stream: Int = 0x10203040,
        length: Int = 3, count: Int = 2): ByteArray {
        val buffer = ByteBuffer.allocate(payload.size + 34)
            .put("CVTFRM01".toByteArray()).putShort(1).putInt(stream).putInt(length)
            .putInt(index).putInt(count).putInt(payload.size).put(payload)
        val crc = CRC32().apply { update(buffer.array(), 0, buffer.capacity() - 4) }
        return buffer.putInt(crc.value.toInt()).array()
    }

    private fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it.toInt() and 255) }
}
