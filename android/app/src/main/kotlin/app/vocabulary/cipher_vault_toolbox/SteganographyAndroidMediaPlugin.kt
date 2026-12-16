package app.vocabulary.cipher_vault_toolbox

import android.content.Context
import android.os.Handler
import android.os.Looper
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.util.Collections
import java.util.LinkedHashSet
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

internal class SteganographyAndroidMediaPlugin(
    context: Context,
) : AutoCloseable {
    private val applicationContext = context.applicationContext
    private val mainHandler = Handler(Looper.getMainLooper())
    private val controlExecutor = namedSingleThreadExecutor("cvt-media-control")
    private val mediaExecutor = namedSingleThreadExecutor("cvt-media-worker")
    private val probe = SteganographyAndroidMediaProbe(applicationContext)
    private val sessions = ConcurrentHashMap<String, AndroidMediaWorkerSession>()
    private val closedSessionIds = Collections.synchronizedSet(LinkedHashSet<String>())
    private var channel: MethodChannel? = null

    fun register(messenger: BinaryMessenger) {
        check(channel == null) { "Android media plugin is already registered." }
        channel = MethodChannel(
            messenger,
            SteganographyAndroidMediaProtocol.CHANNEL,
        ).also { it.setMethodCallHandler(::handleCall) }
    }

    private fun handleCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            "getCapabilities" -> handleCapabilities(call.arguments, result)
            "probe" -> handleProbe(call.arguments, result)
            "startAnalysis" -> handleStartAnalysis(call.arguments, result)
            "startEmbed" -> handleStartEmbed(call.arguments, result)
            "startReveal" -> handleStartReveal(call.arguments, result)
            "pollSession" -> handlePollSession(call.arguments, result)
            "cancelSession" -> handleCancelSession(call.arguments, result)
            "closeSession" -> handleCloseSession(call.arguments, result)
            else -> result.notImplemented()
        }
    }

    private fun handleCapabilities(arguments: Any?, result: MethodChannel.Result) {
        val request = SteganographyAndroidMediaProtocol.parseBase(arguments)
        if (request == null) {
            result.error("invalid_request", null, null)
            return
        }
        submitControl(result) {
            if (SteganographyAndroidMediaProtocol.deadlineExpired(
                    request.deadlineEpochMicros,
                )
            ) {
                unavailableCapabilities("android-media-deadline-expired")
            } else {
                probe.stackCapabilities.toMap()
            }
        }
    }

    private fun handleProbe(arguments: Any?, result: MethodChannel.Result) {
        val request = SteganographyAndroidMediaProtocol.parseSource(arguments)
        if (request == null) {
            result.error("invalid_request", null, null)
            return
        }
        submitControl(result) { probe.probe(request).toMap() }
    }

    private fun handleStartAnalysis(arguments: Any?, result: MethodChannel.Result) {
        val request = SteganographyAndroidMediaProtocol.parseSource(arguments)
        if (request == null) {
            result.error("invalid_request", null, null)
            return
        }
        submitControl(result) { startAnalysis(request) }
    }

    private fun startAnalysis(request: AndroidMediaSourceRequest): Map<String, Any?> {
        if (sessions.size >= SteganographyAndroidMediaProtocol.MAXIMUM_CONCURRENT_SESSIONS) {
            throw AndroidMediaPluginFailure("session_limit")
        }
        val source = AndroidMediaSourceHandle.open(applicationContext, request)
            ?: throw AndroidMediaPluginFailure("source_unavailable")
        val admission = try {
            probe.probeOpened(request, source)
        } catch (error: Exception) {
            source.close()
            throw error
        }
        if (admission.status != "admitted") {
            source.close()
            throw AndroidMediaPluginFailure(admission.detailCode)
        }
        val sessionId = UUID.randomUUID().toString()
        val session = SteganographyAndroidMediaSession(
            sessionId = sessionId,
            request = request,
            source = source,
            admission = admission,
        )
        if (sessions.putIfAbsent(sessionId, session) != null) {
            source.close()
            throw AndroidMediaPluginFailure("session_conflict")
        }
        try {
            mediaExecutor.execute(session)
        } catch (error: Exception) {
            sessions.remove(sessionId)
            source.close()
            throw error
        }
        return session.snapshot().toMap()
    }

    private fun handleStartEmbed(arguments: Any?, result: MethodChannel.Result) {
        val request = SteganographyAndroidMediaProtocol.parseEmbed(arguments)
        if (request == null) {
            result.error("invalid_request", null, null)
            return
        }
        submitControl(result) { startEmbed(request) }
    }

    private fun startEmbed(request: AndroidMediaEmbedRequest): Map<String, Any?> {
        if (sessions.size >= SteganographyAndroidMediaProtocol.MAXIMUM_CONCURRENT_SESSIONS) {
            request.transportBlock.fill(0)
            throw AndroidMediaPluginFailure("session_limit")
        }
        val source = AndroidMediaSourceHandle.open(applicationContext, request.source)
        if (source == null) {
            request.transportBlock.fill(0)
            throw AndroidMediaPluginFailure("source_unavailable")
        }
        val admission = try {
            probe.probeOpened(request.source, source)
        } catch (error: Exception) {
            request.transportBlock.fill(0)
            source.close()
            throw error
        }
        if (admission.status != "admitted" || admission.facts?.outputStackAvailable != true) {
            request.transportBlock.fill(0)
            source.close()
            throw AndroidMediaPluginFailure(admission.detailCode)
        }
        val sessionId = UUID.randomUUID().toString()
        val session = SteganographyAndroidRobustEmbedSession(
            applicationContext = applicationContext,
            sessionId = sessionId,
            request = request,
            source = source,
            admission = admission,
        )
        if (sessions.putIfAbsent(sessionId, session) != null) {
            request.transportBlock.fill(0)
            source.close()
            throw AndroidMediaPluginFailure("session_conflict")
        }
        try {
            mediaExecutor.execute(session)
        } catch (error: Exception) {
            sessions.remove(sessionId)
            request.transportBlock.fill(0)
            source.close()
            throw error
        }
        return session.snapshot().toMap()
    }

    private fun handleStartReveal(arguments: Any?, result: MethodChannel.Result) {
        val request = SteganographyAndroidMediaProtocol.parseReveal(arguments)
        if (request == null) {
            result.error("invalid_request", null, null)
            return
        }
        submitControl(result) { startReveal(request) }
    }

    private fun startReveal(request: AndroidMediaRevealRequest): Map<String, Any?> {
        if (sessions.size >= SteganographyAndroidMediaProtocol.MAXIMUM_CONCURRENT_SESSIONS) {
            throw AndroidMediaPluginFailure("session_limit")
        }
        val source = AndroidMediaSourceHandle.open(applicationContext, request.source)
            ?: throw AndroidMediaPluginFailure("source_unavailable")
        val admission = try {
            probe.probeOpened(request.source, source)
        } catch (error: Exception) {
            source.close()
            throw error
        }
        if (admission.status != "admitted") {
            source.close()
            throw AndroidMediaPluginFailure(admission.detailCode)
        }
        val sessionId = UUID.randomUUID().toString()
        val session = SteganographyAndroidRobustRevealSession(
            sessionId = sessionId,
            request = request,
            source = source,
            admission = admission,
        )
        if (sessions.putIfAbsent(sessionId, session) != null) {
            source.close()
            throw AndroidMediaPluginFailure("session_conflict")
        }
        try {
            mediaExecutor.execute(session)
        } catch (error: Exception) {
            sessions.remove(sessionId)
            source.close()
            throw error
        }
        return session.snapshot().toMap()
    }

    private fun handlePollSession(arguments: Any?, result: MethodChannel.Result) {
        val request = SteganographyAndroidMediaProtocol.parseSession(arguments)
        val session = request?.let { sessions[it.sessionId] }
        if (request == null || session == null) {
            result.error("unknown_session", null, null)
            return
        }
        result.success(session.snapshot().toMap())
    }

    private fun handleCancelSession(arguments: Any?, result: MethodChannel.Result) {
        val request = SteganographyAndroidMediaProtocol.parseSession(arguments)
        val session = request?.let { sessions[it.sessionId] }
        if (request == null || session == null) {
            result.error("unknown_session", null, null)
            return
        }
        result.success(
            SteganographyAndroidMediaProtocol.acknowledgement(
                request.sessionId,
                session.cancel(),
            ),
        )
    }

    private fun handleCloseSession(arguments: Any?, result: MethodChannel.Result) {
        val request = SteganographyAndroidMediaProtocol.parseSession(arguments)
        if (request == null) {
            result.error("invalid_request", null, null)
            return
        }
        val session = sessions[request.sessionId]
        if (session == null) {
            val status = if (closedSessionIds.contains(request.sessionId)) {
                "alreadyClosed"
            } else {
                null
            }
            if (status == null) {
                result.error("unknown_session", null, null)
            } else {
                result.success(
                    SteganographyAndroidMediaProtocol.acknowledgement(
                        request.sessionId,
                        status,
                    ),
                )
            }
            return
        }
        session.cancel()
        submitControl(result) {
            if (!session.awaitFinished(CLOSE_TIMEOUT_SECONDS)) {
                throw AndroidMediaPluginFailure("close_timeout")
            }
            session.release()
            sessions.remove(request.sessionId, session)
            rememberClosed(request.sessionId)
            SteganographyAndroidMediaProtocol.acknowledgement(
                request.sessionId,
                "closed",
            )
        }
    }

    private fun submitControl(
        result: MethodChannel.Result,
        operation: () -> Any?,
    ) {
        try {
            controlExecutor.execute {
                try {
                    postSuccess(result, operation())
                } catch (error: AndroidMediaPluginFailure) {
                    postError(result, error.code)
                } catch (_: Exception) {
                    postError(result, "operation_failed")
                }
            }
        } catch (_: Exception) {
            result.error("plugin_closed", null, null)
        }
    }

    private fun rememberClosed(sessionId: String) {
        synchronized(closedSessionIds) {
            closedSessionIds.add(sessionId)
            while (closedSessionIds.size > MAXIMUM_CLOSED_SESSION_IDS) {
                val first = closedSessionIds.iterator()
                if (first.hasNext()) {
                    closedSessionIds.remove(first.next())
                }
            }
        }
    }

    private fun postSuccess(result: MethodChannel.Result, value: Any?) {
        mainHandler.post { result.success(value) }
    }

    private fun postError(result: MethodChannel.Result, code: String) {
        mainHandler.post { result.error(code, null, null) }
    }

    override fun close() {
        channel?.setMethodCallHandler(null)
        channel = null
        sessions.values.forEach { it.cancel() }
        controlExecutor.shutdownNow()
        mediaExecutor.shutdownNow()
        sessions.clear()
    }

    companion object {
        private const val CLOSE_TIMEOUT_SECONDS = 10L
        private const val MAXIMUM_CLOSED_SESSION_IDS = 64

        private fun namedSingleThreadExecutor(name: String): ExecutorService =
            Executors.newSingleThreadExecutor { task ->
                Thread(task, name).apply { isDaemon = true }
            }

        private fun unavailableCapabilities(detailCode: String): Map<String, Any> =
            AndroidMediaStackCapabilities(
                extractorAvailable = false,
                h264DecoderAvailable = false,
                hevcDecoderAvailable = false,
                h264EncoderAvailable = false,
                aacEncoderAvailable = false,
                mp4MuxerAvailable = false,
                rustSignalAvailable = false,
                detailCode = detailCode,
            ).toMap()
    }
}

private class AndroidMediaPluginFailure(val code: String) : Exception()
