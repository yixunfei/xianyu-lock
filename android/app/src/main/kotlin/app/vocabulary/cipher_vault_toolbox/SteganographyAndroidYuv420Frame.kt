package app.vocabulary.cipher_vault_toolbox

import android.graphics.ImageFormat
import android.media.Image
import java.nio.ByteBuffer

internal class AndroidYuv420Frame private constructor(
    val width: Int,
    val height: Int,
    val luma: ByteArray,
    private val chromaU: ByteArray,
    private val chromaV: ByteArray,
) {
    val byteCount: Long
        get() = luma.size.toLong() + chromaU.size + chromaV.size

    fun toPlanarBytes(): ByteArray {
        val output = ByteArray(Math.addExact(luma.size, Math.addExact(chromaU.size, chromaV.size)))
        luma.copyInto(output)
        chromaU.copyInto(output, luma.size)
        chromaV.copyInto(output, luma.size + chromaU.size)
        return output
    }

    fun clear() {
        luma.fill(0)
        chromaU.fill(0)
        chromaV.fill(0)
    }

    companion object {
        fun copyFrom(
            image: Image,
            expectedWidth: Int,
            expectedHeight: Int,
            maximumBytes: Long,
        ): AndroidYuv420Frame {
            validateImage(image, expectedWidth, expectedHeight)
            val chromaWidth = expectedWidth / 2
            val chromaHeight = expectedHeight / 2
            val luma = copyPlane(image.planes[0], expectedWidth, expectedHeight, true)
            val chromaU = copyPlane(image.planes[1], chromaWidth, chromaHeight, false)
            val chromaV = copyPlane(image.planes[2], chromaWidth, chromaHeight, false)
            val frame = AndroidYuv420Frame(
                expectedWidth,
                expectedHeight,
                luma,
                chromaU,
                chromaV,
            )
            if (frame.byteCount > maximumBytes) {
                frame.clear()
                throw AndroidMediaSessionFailure("android-media-frame-budget-exceeded")
            }
            return frame
        }

        private fun validateImage(image: Image, width: Int, height: Int) {
            if (image.format != ImageFormat.YUV_420_888 || image.planes.size != 3) {
                throw AndroidMediaSessionFailure("android-media-yuv-layout-unsupported")
            }
            val crop = image.cropRect
            if (crop.left != 0 || crop.top != 0 ||
                crop.width() != width || crop.height() != height
            ) {
                throw AndroidMediaSessionFailure("android-media-visible-crop-unsupported")
            }
        }

        private fun copyPlane(
            plane: Image.Plane,
            columns: Int,
            rows: Int,
            requireUnitPixelStride: Boolean,
        ): ByteArray {
            val rowStride = plane.rowStride
            val pixelStride = plane.pixelStride
            if (rowStride <= 0 || pixelStride <= 0 ||
                requireUnitPixelStride && pixelStride != 1
            ) {
                throw AndroidMediaSessionFailure("android-media-plane-layout-invalid")
            }
            validatePlaneBounds(plane.buffer, columns, rows, rowStride, pixelStride)
            val output = ByteArray(Math.multiplyExact(columns, rows))
            val buffer = plane.buffer.duplicate()
            val base = buffer.position()
            var outputIndex = 0
            for (row in 0 until rows) {
                val rowStart = Math.addExact(base, Math.multiplyExact(row, rowStride))
                for (column in 0 until columns) {
                    output[outputIndex++] = buffer.get(
                        Math.addExact(rowStart, Math.multiplyExact(column, pixelStride)),
                    )
                }
            }
            return output
        }

        private fun validatePlaneBounds(
            buffer: ByteBuffer,
            columns: Int,
            rows: Int,
            rowStride: Int,
            pixelStride: Int,
        ) {
            val required = Math.addExact(
                Math.multiplyExact((rows - 1).toLong(), rowStride.toLong()),
                Math.addExact(
                    Math.multiplyExact((columns - 1).toLong(), pixelStride.toLong()),
                    1L,
                ),
            )
            if (required > buffer.remaining().toLong()) {
                throw AndroidMediaSessionFailure("android-media-plane-buffer-truncated")
            }
        }
    }
}
