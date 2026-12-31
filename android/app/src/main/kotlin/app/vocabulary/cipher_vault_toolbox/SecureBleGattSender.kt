package app.vocabulary.cipher_vault_toolbox

import android.Manifest
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothManager
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import java.security.MessageDigest
import java.util.concurrent.CountDownLatch

internal class SecureBleGattSender(
    private val context: Context,
    private val operation: SecureBleSendOperation,
) {
    private val connected = CountDownLatch(1)
    private val services = CountDownLatch(1)
    private val mtuReady = CountDownLatch(1)
    private val receiptReady = CountDownLatch(1)
    @Volatile private var receipt: ByteArray? = null
    @Volatile private var writes = CountDownLatch(1)
    @Volatile private var writeSucceeded = false
    @Volatile private var mtu = 23
    private var characteristic: BluetoothGattCharacteristic? = null

    fun send(address: String, frames: List<ByteArray>): ByteArray {
        val expected = expectedReceipt(address, frames)
        checkPermission()
        val manager = context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
            ?: throw SecureBleFailure("bluetooth_manager_unavailable")
        val adapter = manager.adapter ?: throw SecureBleFailure("bluetooth_adapter_unavailable")
        operation.checkActive()
        val device = adapter.getRemoteDevice(address)
        val gatt = device.connectGatt(context, false, callback(), BluetoothDevice.TRANSPORT_LE)
            ?: throw SecureBleFailure("ble_connection_unavailable")
        operation.attach { try { gatt.disconnect() } finally { gatt.close() } }
        operation.await(connected, 10_000, "ble_connection_timeout")
        checkPermission()
        if (!gatt.discoverServices()) throw SecureBleFailure("ble_service_discovery_failed")
        operation.await(services, 10_000, "ble_service_discovery_timeout")
        val service = gatt.getService(SecureBleGattProtocol.service)
            ?: throw SecureBleFailure("ble_service_unavailable")
        characteristic = service.getCharacteristic(SecureBleGattProtocol.write)
            ?: throw SecureBleFailure("ble_service_unavailable")
        val acknowledgment = service.getCharacteristic(SecureBleGattProtocol.receipt)
            ?: throw SecureBleFailure("ble_receipt_unavailable")
        if (!gatt.requestMtu(517)) throw SecureBleFailure("ble_mtu_unavailable")
        operation.await(mtuReady, 5_000, "ble_mtu_timeout")
        val inbox = SecureBleFrameInbox()
        val outgoing = try {
            frames.forEach { inbox.accept(address, it) }
            inbox.framesForMtu(address, mtu)
        } finally { inbox.clear() }
        for (frame in outgoing) {
            operation.checkActive()
            checkPermission()
            if (frame.size > minOf(SecureBleFrameInbox.MAX_FRAME_BYTES, mtu - 3)) throw SecureBleFailure("ble_mtu_too_small")
            write(gatt, frame)
            operation.bytesTransferred.addAndGet(frame.size - 34)
        }
        checkPermission()
        if (!gatt.readCharacteristic(acknowledgment)) throw SecureBleFailure("ble_receipt_rejected")
        operation.await(receiptReady, 15_000, "ble_receipt_timeout")
        val actual = receipt ?: throw SecureBleFailure("ble_receipt_rejected")
        if (!MessageDigest.isEqual(actual, expected)) throw SecureBleFailure("ble_receipt_mismatch")
        operation.checkActive()
        return actual
    }

    private fun expectedReceipt(address: String, frames: List<ByteArray>): ByteArray {
        val inbox = SecureBleFrameInbox()
        try {
            frames.forEach { inbox.accept(address, it) }
            if (inbox.takeFrames(address).size != frames.size) throw SecureBleFailure("ble_invalid_frame")
            return inbox.receipt(address)
        } finally { inbox.clear() }
    }

    private fun write(gatt: BluetoothGatt, frame: ByteArray) {
        val target = characteristic ?: throw SecureBleFailure("ble_service_unavailable")
        writes = CountDownLatch(1)
        writeSucceeded = false
        val status = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            gatt.writeCharacteristic(target, frame, BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT)
        } else {
            @Suppress("DEPRECATION")
            target.value = frame
            @Suppress("DEPRECATION")
            if (gatt.writeCharacteristic(target)) BluetoothGatt.GATT_SUCCESS else BluetoothGatt.GATT_FAILURE
        }
        if (status != BluetoothGatt.GATT_SUCCESS) throw SecureBleFailure("ble_frame_write_rejected")
        operation.await(writes, 15_000, "ble_frame_write_timeout")
        if (!writeSucceeded) throw SecureBleFailure("ble_frame_write_failed")
    }

    private fun callback() = object : BluetoothGattCallback() {
        override fun onConnectionStateChange(gatt: BluetoothGatt, status: Int, newState: Int) {
            if (status != BluetoothGatt.GATT_SUCCESS || newState == BluetoothGatt.STATE_DISCONNECTED) {
                operation.cancel("ble_disconnected")
            } else if (newState == BluetoothGatt.STATE_CONNECTED) {
                connected.countDown()
            }
        }

        override fun onServicesDiscovered(gatt: BluetoothGatt, status: Int) {
            if (status != BluetoothGatt.GATT_SUCCESS) operation.cancel("ble_service_discovery_failed")
            services.countDown()
        }

        override fun onMtuChanged(gatt: BluetoothGatt, value: Int, status: Int) {
            if (status != BluetoothGatt.GATT_SUCCESS) operation.cancel("ble_mtu_unavailable")
            mtu = value
            mtuReady.countDown()
        }

        override fun onCharacteristicWrite(
            gatt: BluetoothGatt, target: BluetoothGattCharacteristic, status: Int,
        ) {
            if (target.uuid != SecureBleGattProtocol.write) return
            writeSucceeded = status == BluetoothGatt.GATT_SUCCESS
            writes.countDown()
        }

        override fun onCharacteristicRead(gatt: BluetoothGatt, target: BluetoothGattCharacteristic,
            value: ByteArray, status: Int) {
            recordReceipt(target, value, status)
        }

        @Suppress("DEPRECATION", "OVERRIDE_DEPRECATION")
        override fun onCharacteristicRead(gatt: BluetoothGatt, target: BluetoothGattCharacteristic, status: Int) {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) recordReceipt(target, target.value, status)
        }
    }

    private fun recordReceipt(target: BluetoothGattCharacteristic, value: ByteArray?, status: Int) {
        if (target.uuid != SecureBleGattProtocol.receipt) return
        if (status == BluetoothGatt.GATT_SUCCESS && value?.size == 48) receipt = value.copyOf()
        receiptReady.countDown()
    }

    private fun checkPermission() {
        val permission = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            Manifest.permission.BLUETOOTH_CONNECT
        } else Manifest.permission.BLUETOOTH
        if (context.checkSelfPermission(permission) != PackageManager.PERMISSION_GRANTED) {
            throw SecureBleFailure("bluetooth_permission_missing")
        }
    }
}
