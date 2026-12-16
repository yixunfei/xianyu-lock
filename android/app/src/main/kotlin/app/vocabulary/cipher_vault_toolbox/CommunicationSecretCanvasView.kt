package app.vocabulary.cipher_vault_toolbox

import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.os.Build
import android.view.View
import android.view.ViewStructure
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo

/**
 * Owns a wipeable UTF-16 buffer. No String, TextView, Layout or Spannable receives
 * the body. Software drawing prevents RenderNode from retaining text commands;
 * framework glyph caches contain glyphs, not a copy of the body. Line metadata
 * contains only offsets. Platform raster/GPU memory remains a device QA boundary.
 */
internal class CommunicationSecretCanvasView(context: Context) : View(context) {
    private var characters: CharArray? = null
    private val paint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.BLACK
        textSize = 18 * resources.displayMetrics.scaledDensity
    }
    private var lines = emptyList<Pair<Int, Int>>()
    private val lineHeight: Float get() = paint.fontSpacing

    init {
        isSaveEnabled = false
        isFocusable = false
        isLongClickable = false
        filterTouchesWhenObscured = true
        contentDescription = null
        importantForAccessibility = IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS
        importantForAutofill = IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
        if (Build.VERSION.SDK_INT >= 29) {
            importantForContentCapture = IMPORTANT_FOR_CONTENT_CAPTURE_NO_EXCLUDE_DESCENDANTS
        }
        if (Build.VERSION.SDK_INT >= 34) {
            setAccessibilityDataSensitive(ACCESSIBILITY_DATA_SENSITIVE_YES)
        }
        setLayerType(LAYER_TYPE_SOFTWARE, null)
    }

    /** Transfers ownership; every replacement wipes the previous allocation. */
    fun reveal(ownedCharacters: CharArray) {
        if (characters !== ownedCharacters) clearSecret()
        characters = ownedCharacters
        requestLayout()
        invalidate()
    }

    fun clearSecret() {
        characters?.fill('\u0000')
        characters = null
        lines = emptyList()
        destroyDrawingCache()
        requestLayout()
        invalidate()
    }

    override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
        val width = resolveSize(suggestedMinimumWidth, widthMeasureSpec)
        lines = layoutLines((width - paddingLeft - paddingRight).coerceAtLeast(1).toFloat())
        val height = paddingTop + paddingBottom + (lines.size * lineHeight).toInt()
        setMeasuredDimension(width, resolveSize(height, heightMeasureSpec))
    }

    private fun layoutLines(availableWidth: Float): List<Pair<Int, Int>> {
        val body = characters ?: return emptyList()
        val result = mutableListOf<Pair<Int, Int>>()
        var start = 0
        while (start < body.size) {
            var end = start
            while (end < body.size && body[end] != '\n') end++
            if (start == end) result.add(start to 0)
            while (start < end) {
                var count = paint.breakText(body, start, end - start, availableWidth, null)
                if (count == 0) count = if (Character.isHighSurrogate(body[start]) && start + 1 < end) 2 else 1
                if (start + count < end && Character.isHighSurrogate(body[start + count - 1])) count--
                if (count == 0) count = 2
                result.add(start to count)
                start += count
            }
            start = end + 1
        }
        return result
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val body = characters ?: return
        var baseline = paddingTop - paint.fontMetrics.ascent
        for ((start, count) in lines) {
            if (count > 0) canvas.drawText(body, start, count, paddingLeft.toFloat(), baseline, paint)
            baseline += lineHeight
        }
    }

    override fun onDetachedFromWindow() {
        clearSecret()
        super.onDetachedFromWindow()
    }

    override fun onInitializeAccessibilityNodeInfo(info: AccessibilityNodeInfo) {
        super.onInitializeAccessibilityNodeInfo(info)
        info.text = null
        info.contentDescription = null
        info.isEditable = false
        info.isPassword = true
        for (action in info.actionList.toList()) info.removeAction(action)
    }

    override fun onInitializeAccessibilityEvent(event: AccessibilityEvent) {
        super.onInitializeAccessibilityEvent(event)
        event.text.clear()
        event.contentDescription = null
        event.beforeText = null
        event.isPassword = true
    }

    override fun dispatchPopulateAccessibilityEvent(event: AccessibilityEvent): Boolean = false
    override fun sendAccessibilityEventUnchecked(event: AccessibilityEvent) {}
    override fun onProvideStructure(structure: ViewStructure) {}
    override fun onProvideAutofillStructure(structure: ViewStructure, flags: Int) {}
    override fun onProvideContentCaptureStructure(structure: ViewStructure, flags: Int) {}
    override fun performAccessibilityAction(action: Int, arguments: android.os.Bundle?): Boolean = false
}
