package app.vocabulary.cipher_vault_toolbox

import android.content.Context
import android.media.AudioAttributes
import android.media.AudioDeviceInfo
import android.media.AudioManager
import android.os.Build
import android.os.VibrationAttributes
import android.os.VibrationEffect
import android.os.Vibrator
import android.os.VibratorManager
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel

internal class SecureKeyboardSignalPlugin(private val context: Context) {
    private var channel: MethodChannel? = null

    fun register(messenger: BinaryMessenger) {
        channel?.setMethodCallHandler(null)
        val registered = MethodChannel(messenger, CHANNEL_NAME)
        registered.setMethodCallHandler(::handleCall)
        channel = registered
    }

    fun close() {
        cancelPlayback()
        channel?.setMethodCallHandler(null)
        channel = null
    }

    fun cancelPlayback() {
        try {
            vibrator()?.cancel()
        } catch (_: RuntimeException) {
            // The waveform has a bounded duration even if teardown is rejected.
        }
    }

    private fun handleCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            METHOD_CAPABILITIES -> handleCapabilities(call.arguments, result)
            METHOD_PLAY -> handlePlay(call.arguments, result)
            METHOD_PRIVATE_AUDIO_ROUTE -> handlePrivateAudioRoute(call.arguments, result)
            METHOD_CANCEL -> handleCancel(call.arguments, result)
            else -> result.notImplemented()
        }
    }

    private fun handleCapabilities(arguments: Any?, result: MethodChannel.Result) {
        if (!hasExactProtocol(arguments, CAPABILITY_KEYS)) {
            result.error(ERROR_PROTOCOL, "Invalid capability request.", null)
            return
        }
        val vibrator = vibrator()
        val available = hapticAvailable(vibrator)
        result.success(
            mapOf(
                KEY_PROTOCOL_VERSION to PROTOCOL_VERSION,
                KEY_HAPTIC_AVAILABLE to available,
                KEY_AMPLITUDE_CONTROL to
                    (available && Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
                        vibrator?.hasAmplitudeControl() == true),
            ),
        )
    }

    private fun handlePlay(arguments: Any?, result: MethodChannel.Result) {
        val request = decodePlayRequest(arguments)
        if (request == null) {
            result.error(ERROR_PROTOCOL, "Invalid haptic request.", null)
            return
        }
        val vibrator = vibrator()
        if (vibrator == null || !hapticAvailable(vibrator)) {
            result.error(ERROR_UNAVAILABLE, "Haptic cue is unavailable.", null)
            return
        }
        val pattern = buildPattern(request, vibrator)
        try {
            vibrator.cancel()
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                vibrateWaveform(
                    vibrator,
                    VibrationEffect.createWaveform(pattern.timings, pattern.amplitudes, -1),
                )
            } else {
                @Suppress("DEPRECATION")
                vibrator.vibrate(longArrayOf(0L) + pattern.timings, -1)
            }
            result.success(playbackResponse(pattern))
        } catch (_: SecurityException) {
            result.error(ERROR_PERMISSION, "Vibration permission was rejected.", null)
        } catch (_: RuntimeException) {
            result.error(ERROR_PLAYBACK, "Haptic playback was rejected.", null)
        }
    }

    private fun handlePrivateAudioRoute(arguments: Any?, result: MethodChannel.Result) {
        if (!hasExactProtocol(arguments, CAPABILITY_KEYS)) {
            result.error(ERROR_PROTOCOL, "Invalid private audio route request.", null)
            return
        }
        result.success(
            mapOf(
                KEY_PROTOCOL_VERSION to PROTOCOL_VERSION,
                KEY_PRIVATE_AUDIO_ROUTE to hasPrivateAudioRoute(),
            ),
        )
    }

    private fun hasPrivateAudioRoute(): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
            return false
        }
        return try {
            val audioManager = context.getSystemService(AudioManager::class.java)
                ?: return false
            val attributes = AudioAttributes.Builder()
                .setUsage(AudioAttributes.USAGE_MEDIA)
                .setContentType(AudioAttributes.CONTENT_TYPE_MUSIC)
                .build()
            val routes = audioManager.getAudioDevicesForAttributes(attributes)
            routes.isNotEmpty() && routes.all { route -> isPrivateAudioDevice(route.type) }
        } catch (_: RuntimeException) {
            false
        }
    }

    private fun isPrivateAudioDevice(type: Int): Boolean = when (type) {
        AudioDeviceInfo.TYPE_WIRED_HEADSET,
        AudioDeviceInfo.TYPE_WIRED_HEADPHONES,
        AudioDeviceInfo.TYPE_BLUETOOTH_A2DP,
        AudioDeviceInfo.TYPE_BLUETOOTH_SCO,
        AudioDeviceInfo.TYPE_USB_HEADSET,
        AudioDeviceInfo.TYPE_HEARING_AID,
        AudioDeviceInfo.TYPE_BLE_HEADSET -> true
        else -> false
    }

    private fun vibrateWaveform(vibrator: Vibrator, effect: VibrationEffect) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val attributes = VibrationAttributes.Builder()
                // This is an explicit, user-triggered security cue. Alarm usage
                // avoids OEM call/touch settings silently dropping the waveform.
                .setUsage(VibrationAttributes.USAGE_ALARM)
                .build()
            vibrator.vibrate(effect, attributes)
            return
        }
        val attributes = AudioAttributes.Builder()
            .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
            .setUsage(AudioAttributes.USAGE_ALARM)
            .build()
        vibrator.vibrate(effect, attributes)
    }

    private fun playbackResponse(pattern: HapticPattern): Map<String, Any> = mapOf(
        KEY_PROTOCOL_VERSION to PROTOCOL_VERSION,
        KEY_ACCEPTED to true,
        KEY_DURATION_MS to pattern.durationMs,
    )

    private fun handleCancel(arguments: Any?, result: MethodChannel.Result) {
        if (!hasExactProtocol(arguments, CAPABILITY_KEYS)) {
            result.error(ERROR_PROTOCOL, "Invalid cancel request.", null)
            return
        }
        cancelPlayback()
        result.success(null)
    }

    private fun buildPattern(request: PlayRequest, vibrator: Vibrator): HapticPattern {
        val pulseMs = when (request.strength) {
            Strength.GENTLE -> 45L
            Strength.BALANCED -> 72L
            Strength.STRONG -> 105L
        }
        val requestedAmplitude = when (request.strength) {
            Strength.GENTLE -> 90
            Strength.BALANCED -> 165
            Strength.STRONG -> 235
        }
        val amplitude = if (
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
            vibrator.hasAmplitudeControl()
        ) {
            requestedAmplitude
        } else {
            VibrationEffect.DEFAULT_AMPLITUDE
        }
        val timings = mutableListOf<Long>()
        val amplitudes = mutableListOf<Int>()
        repeat(request.repeats) { repeatIndex ->
            repeat(request.cue) { pulseIndex ->
                timings += pulseMs
                amplitudes += amplitude
                if (pulseIndex + 1 < request.cue) {
                    timings += PULSE_GAP_MS
                    amplitudes += 0
                }
            }
            if (repeatIndex + 1 < request.repeats) {
                timings += REPEAT_GAP_MS
                amplitudes += 0
            }
        }
        val maximumDuration = maximumPatternDurationMs(request)
        val trailingSilence = maximumDuration - timings.sum()
        if (trailingSilence > 0) {
            timings += trailingSilence
            amplitudes += 0
        }
        return HapticPattern(
            timings = timings.toLongArray(),
            amplitudes = amplitudes.toIntArray(),
            durationMs = maximumDuration.toInt(),
        )
    }

    private fun maximumPatternDurationMs(request: PlayRequest): Long {
        val pulseMs = when (request.strength) {
            Strength.GENTLE -> 45L
            Strength.BALANCED -> 72L
            Strength.STRONG -> 105L
        }
        val maximumGroup = MAXIMUM_CUE * pulseMs + (MAXIMUM_CUE - 1) * PULSE_GAP_MS
        return request.repeats * maximumGroup +
            (request.repeats - 1) * REPEAT_GAP_MS
    }

    private fun decodePlayRequest(arguments: Any?): PlayRequest? {
        val map = arguments as? Map<*, *> ?: return null
        if (map.keys != PLAY_KEYS || exactInt(map[KEY_PROTOCOL_VERSION]) != PROTOCOL_VERSION) {
            return null
        }
        val cue = exactInt(map[KEY_CUE])?.takeIf { it in 1..4 } ?: return null
        val repeats = exactInt(map[KEY_REPEATS])?.takeIf { it in 1..2 } ?: return null
        val strength = when (map[KEY_STRENGTH]) {
            "gentle" -> Strength.GENTLE
            "balanced" -> Strength.BALANCED
            "strong" -> Strength.STRONG
            else -> return null
        }
        return PlayRequest(cue, repeats, strength)
    }

    private fun hasExactProtocol(arguments: Any?, expectedKeys: Set<String>): Boolean {
        val map = arguments as? Map<*, *> ?: return false
        return map.keys == expectedKeys &&
            exactInt(map[KEY_PROTOCOL_VERSION]) == PROTOCOL_VERSION
    }

    private fun exactInt(value: Any?): Int? = when (value) {
        is Int -> value
        is Long -> value.takeIf { it in Int.MIN_VALUE..Int.MAX_VALUE }?.toInt()
        else -> null
    }

    @Suppress("DEPRECATION")
    private fun vibrator(): Vibrator? = try {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            context.getSystemService(VibratorManager::class.java)?.defaultVibrator
        } else {
            context.getSystemService(Context.VIBRATOR_SERVICE) as? Vibrator
        }
    } catch (_: RuntimeException) {
        null
    }

    private fun hapticAvailable(vibrator: Vibrator?): Boolean {
        if (vibrator == null) {
            return false
        }
        return try {
            vibrator.hasVibrator()
        } catch (_: RuntimeException) {
            false
        }
    }

    private enum class Strength { GENTLE, BALANCED, STRONG }

    private data class PlayRequest(
        val cue: Int,
        val repeats: Int,
        val strength: Strength,
    )

    private data class HapticPattern(
        val timings: LongArray,
        val amplitudes: IntArray,
        val durationMs: Int,
    )

    private companion object {
        const val CHANNEL_NAME = "cipher_vault/secure_keyboard_signal"
        const val PROTOCOL_VERSION = 1
        const val PULSE_GAP_MS = 185L
        const val REPEAT_GAP_MS = 520L
        const val MAXIMUM_CUE = 4L

        const val METHOD_CAPABILITIES = "getCapabilities"
        const val METHOD_PLAY = "playHapticCue"
        const val METHOD_PRIVATE_AUDIO_ROUTE = "getPrivateAudioRoute"
        const val METHOD_CANCEL = "cancel"

        const val KEY_PROTOCOL_VERSION = "protocolVersion"
        const val KEY_HAPTIC_AVAILABLE = "hapticAvailable"
        const val KEY_AMPLITUDE_CONTROL = "amplitudeControl"
        const val KEY_PRIVATE_AUDIO_ROUTE = "privateAudioRoute"
        const val KEY_CUE = "cue"
        const val KEY_REPEATS = "repeats"
        const val KEY_STRENGTH = "strength"
        const val KEY_ACCEPTED = "accepted"
        const val KEY_DURATION_MS = "durationMs"

        const val ERROR_PROTOCOL = "protocol_rejected"
        const val ERROR_UNAVAILABLE = "haptic_unavailable"
        const val ERROR_PERMISSION = "vibration_permission_rejected"
        const val ERROR_PLAYBACK = "haptic_playback_rejected"

        val CAPABILITY_KEYS = setOf(KEY_PROTOCOL_VERSION)
        val PLAY_KEYS = setOf(
            KEY_PROTOCOL_VERSION,
            KEY_CUE,
            KEY_REPEATS,
            KEY_STRENGTH,
        )
    }
}
