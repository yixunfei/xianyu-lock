package app.vocabulary.cipher_vault_toolbox

import android.Manifest
import android.bluetooth.*
import android.bluetooth.le.*
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.ParcelUuid
import java.util.UUID
import java.util.concurrent.CountDownLatch

internal object SecureBleGattProtocol {
    val service: UUID = UUID.fromString("d5d4d7a1-3a35-4d3d-9c38-5f0d6a8f1101")
    val write: UUID = UUID.fromString("d5d4d7a1-3a35-4d3d-9c38-5f0d6a8f1102")
    val receipt: UUID = UUID.fromString("d5d4d7a1-3a35-4d3d-9c38-5f0d6a8f1103")
}

/** Explicit receive window with bounded reassembly and a peer-bound read receipt. */
internal class SecureBleGattReceiver(private val context: Context, private val timeout: Long) {
    private val operation = SecureBleSendOperation("receive", timeout)
    private val inbox = SecureBleFrameInbox()
    private val serviceReady = CountDownLatch(1)
    private val advertisingReady = CountDownLatch(1)
    private val receiptRead = CountDownLatch(1)
    private val disconnected = CountDownLatch(1)
    @Volatile private var receiptPeer: String? = null
    private var server: BluetoothGattServer? = null
    private var advertiser: BluetoothLeAdvertiser? = null
    @Volatile var cleanupFailed = false
        private set

    fun receive(deliver: (List<ByteArray>) -> Unit) {
        try {
            checkPermission()
            openServer()
            operation.await(serviceReady, 5000, "ble_receive_start_timeout")
            advertise()
            operation.await(advertisingReady, 5000, "ble_advertising_timeout")
            operation.await(receiptRead, timeout, "ble_receive_timeout")
            // Commit an independent copy before disconnect or slow server shutdown.
            deliver(inbox.takeFrames(receiptPeer ?: throw SecureBleFailure("ble_capsule_incomplete")))
            // Keep the response alive until the sender closes, with only a short grace period.
            try {
                operation.await(disconnected, 150L, "ble_receive_timeout")
            } catch (error: SecureBleFailure) {
                if (error.code != "ble_total_timeout" && error.code != "ble_receive_timeout") throw error
            }
        } finally {
            try { closeResources() } finally {
                inbox.clear()
                operation.finish()
            }
        }
    }

    fun cancel() {
        operation.cancel()
        closeResources()
    }

    @Synchronized
    private fun openServer() {
        operation.checkActive()
        val manager = context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
            ?: throw SecureBleFailure("bluetooth_manager_unavailable")
        val adapter = manager.adapter ?: throw SecureBleFailure("bluetooth_adapter_unavailable")
        if (!adapter.isEnabled) throw SecureBleFailure("bluetooth_le_unavailable")
        advertiser = adapter.bluetoothLeAdvertiser ?: throw SecureBleFailure("ble_advertiser_unavailable")
        val opened = manager.openGattServer(context, callback)
            ?: throw SecureBleFailure("ble_receive_server_unavailable")
        server = opened
        val service = BluetoothGattService(SecureBleGattProtocol.service, BluetoothGattService.SERVICE_TYPE_PRIMARY)
        service.addCharacteristic(BluetoothGattCharacteristic(SecureBleGattProtocol.write,
            BluetoothGattCharacteristic.PROPERTY_WRITE, BluetoothGattCharacteristic.PERMISSION_WRITE))
        service.addCharacteristic(BluetoothGattCharacteristic(SecureBleGattProtocol.receipt,
            BluetoothGattCharacteristic.PROPERTY_READ, BluetoothGattCharacteristic.PERMISSION_READ))
        if (!opened.addService(service)) throw SecureBleFailure("ble_receive_service_unavailable")
    }

    @Synchronized
    private fun advertise() {
        operation.checkActive()
        advertiser?.startAdvertising(
            AdvertiseSettings.Builder().setAdvertiseMode(AdvertiseSettings.ADVERTISE_MODE_LOW_LATENCY)
                .setConnectable(true).setTimeout(minOf(timeout, 120_000).toInt()).build(),
            AdvertiseData.Builder().setIncludeDeviceName(false)
                .addServiceUuid(ParcelUuid(SecureBleGattProtocol.service)).build(), advertisement)
    }

    private val advertisement = object : AdvertiseCallback() {
        override fun onStartSuccess(settingsInEffect: AdvertiseSettings?) { advertisingReady.countDown() }
        override fun onStartFailure(errorCode: Int) { operation.cancel("ble_advertising_failed") }
    }

    private val callback = object : BluetoothGattServerCallback() {
        override fun onServiceAdded(status: Int, service: BluetoothGattService?) {
            if (status != BluetoothGatt.GATT_SUCCESS) operation.cancel("ble_receive_service_unavailable")
            serviceReady.countDown()
        }

        override fun onCharacteristicWriteRequest(device: BluetoothDevice, requestId: Int,
            characteristic: BluetoothGattCharacteristic, preparedWrite: Boolean,
            responseNeeded: Boolean, offset: Int, value: ByteArray) {
            if (!responseNeeded) return
            respond(device, requestId) {
                if (characteristic.uuid != SecureBleGattProtocol.write || preparedWrite ||
                    !responseNeeded || offset != 0 || receiptRead.count == 0L) {
                    throw SecureBleFailure("ble_invalid_frame")
                }
                inbox.accept(device.address, value)
                null
            }
        }

        override fun onCharacteristicReadRequest(device: BluetoothDevice, requestId: Int,
            offset: Int, characteristic: BluetoothGattCharacteristic) {
            readReceipt(device, requestId, offset, characteristic)
        }

        override fun onConnectionStateChange(device: BluetoothDevice, status: Int, newState: Int) {
            if (newState == BluetoothGatt.STATE_DISCONNECTED) peerDisconnected(device.address)
        }
    }

    @Synchronized
    private fun readReceipt(device: BluetoothDevice, request: Int, offset: Int,
        characteristic: BluetoothGattCharacteristic) {
        val sent = respond(device, request) {
            if (characteristic.uuid != SecureBleGattProtocol.receipt || offset != 0) {
                throw SecureBleFailure("ble_receipt_rejected")
            }
            inbox.receipt(device.address)
        }
        if (sent) {
            receiptPeer = device.address
            receiptRead.countDown()
        }
    }

    @Synchronized
    private fun peerDisconnected(address: String) {
        if (!inbox.belongsTo(address)) return
        if (receiptRead.count == 0L) disconnected.countDown() else operation.cancel("ble_disconnected")
    }

    @Synchronized
    private fun respond(device: BluetoothDevice, request: Int, content: () -> ByteArray?): Boolean {
        val current = server ?: return false
        return try {
            operation.checkActive()
            current.sendResponse(device, request, BluetoothGatt.GATT_SUCCESS, 0, content())
        } catch (_: Exception) {
            try { current.sendResponse(device, request, BluetoothGatt.GATT_FAILURE, 0, null) } catch (_: Exception) { }
            false
        }
    }

    @Synchronized
    private fun closeResources() {
        var failed = false
        try {
            advertiser?.stopAdvertising(advertisement)
            advertiser = null
        } catch (_: Exception) { failed = true }
        try {
            server?.close()
            server = null
        } catch (_: Exception) { failed = true }
        if (failed) {
            cleanupFailed = true
            operation.cancel("ble_cleanup_failed")
            throw SecureBleFailure("ble_cleanup_failed")
        }
    }

    private fun checkPermission() {
        val permissions = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            listOf(Manifest.permission.BLUETOOTH_CONNECT, Manifest.permission.BLUETOOTH_ADVERTISE)
        } else listOf(Manifest.permission.BLUETOOTH, Manifest.permission.BLUETOOTH_ADMIN)
        if (permissions.any { context.checkSelfPermission(it) != PackageManager.PERMISSION_GRANTED }) {
            throw SecureBleFailure("bluetooth_permission_missing")
        }
    }
}
