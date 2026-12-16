package app.vocabulary.cipher_vault_toolbox

import android.system.Os
import android.util.Log
import androidx.test.platform.app.InstrumentationRegistry
import org.json.JSONObject
import org.junit.Assert.assertTrue
import org.junit.Test

/** Real storage facts only. No device key or capability is substituted. */
class SecureCommunicationReadinessTest {
    @Test(timeout = 30000)
    fun exactCheckpointWorksIndependentlyOfTheDeviceKeyGate() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val host = PasswordVaultRollbackAnchorPlugin(context)
        val first = SecureCommunicationCheckpointNative.probe(host)
        val root = context.noBackupFilesDir
        Log.i("CVTCommProbe", JSONObject(mapOf(
            "checkpoint" to first,
            "status" to SecureCommunicationCheckpointNative.lastProbeStatus(),
            "failureCode" to host.lastNativeFailure(),
            "rootCanonicalMatches" to (root.canonicalFile == root.absoluteFile),
            "rootMode" to (Os.lstat(root.absolutePath).st_mode and 511),
        )).toString())
        assertTrue("exact checkpoint probe failed; inspect bounded CVTCommProbe facts", first)
        assertTrue("exact checkpoint probe must be repeatable", SecureCommunicationCheckpointNative.probe(host))
    }
}
