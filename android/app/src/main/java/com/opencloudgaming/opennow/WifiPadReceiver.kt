package com.opencloudgaming.opennow

import android.os.SystemClock
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.NetworkInterface
import java.nio.charset.StandardCharsets

/**
 * wifipad-mod: ONPAD v1 receiver — gamepad input from a phone over local WiFi (UDP).
 *
 * Protocol (LAPORAN.md §4), 22-byte little-endian state packets on port [PORT]:
 *   offset 0: magic 0x50 0x4F ("OP"), offset 2: version = 1, offset 3: type
 *   (0x01 state, 0x02 hello/pair, 0x03 heartbeat, 0x04 bye),
 *   offset 4: sequence uint16, offset 6: session token uint16,
 *   offset 8: buttons uint32 (exact [GamepadButtonMapping] mask; bits 16/17 are the
 *   digital LT/RT flags and are folded into the analog triggers, never forwarded),
 *   offset 12: LT uint8, offset 13: RT uint8,
 *   offset 14..21: leftStickX/Y, rightStickX/Y int16.
 *
 * Pairing token (MUST match the phone sender app exactly):
 *   token = ((pin * 2654435761) ushr 16) and 0xFFFF, where pin is the 4-digit PIN
 *   parsed as an integer (e.g. PIN "1234" -> pin 1234). 2654435761 is the Knuth
 *   multiplicative hash constant; the multiply is done in 64-bit (Long) and the
 *   top 16 bits of the shifted value are kept. See [tokenForPin].
 *
 * Axis convention (verified against Streaming.kt, not guessed): Android MotionEvent
 * axes are down-positive; `dispatchJoystick` stores
 * `leftStickY = normalizeToInt16(-leftY)`, so [PhysicalGamepadState] stick Y is
 * UP-positive — the same XInput convention ONPAD uses on the wire. The receiver
 * therefore copies stick values verbatim, with NO Y inversion.
 *
 * Discovery / binding decisions (simplified, per design):
 *  - Any packet with valid magic and type 0x02 (hello/probe) gets a unicast reply:
 *    magic + version + type 0x82 + this device's name as UTF-8 ("ONPAD_HERE").
 *    The reply is sent even when the token is wrong, so the phone can discover
 *    the device before pairing.
 *  - State is accepted ONLY from the sender IP bound by a hello whose token
 *    matches the configured PIN. Heartbeats (0x03) from the bound IP keep the
 *    session alive but carry no state. Bye (0x04) from the bound IP neutralizes
 *    the snapshot immediately and ends the session.
 *  - Sequence: packets with a sequence not newer than the last accepted one
 *    (16-bit wrap-aware comparison) are dropped.
 *
 * Watchdog: if no valid state packet arrives for [WATCHDOG_MS] the snapshot
 * returns to neutral (checked on the receive loop's socket timeout and lazily in
 * [latestState]) so a dead phone can never leave a button stuck.
 *
 * [isActive] definition (drives the host "controller connected" bitmap):
 * a session is bound AND any valid packet (hello/state/heartbeat) from the bound
 * sender arrived within [SESSION_TIMEOUT_MS]. This mirrors a physical pad, which
 * also reports "connected" while idle.
 *
 * Threading: the socket loop runs on its own daemon thread. [onStateChanged] is
 * invoked on that thread after every accepted state change (including watchdog
 * neutralization); the client merges the snapshot and re-sends through the
 * existing burst limiter, which is lock-guarded and safe to call from here.
 */
/** Keyboard / mouse events forwarded from the paired phone (ONPAD 0x06-0x09). */
internal sealed interface WifiPadInputEvent {
    data class Key(
        val keyCode: Int, val down: Boolean,
        val shift: Boolean, val ctrl: Boolean, val alt: Boolean, val meta: Boolean,
    ) : WifiPadInputEvent
    data class MouseMove(val dx: Int, val dy: Int) : WifiPadInputEvent
    data class MouseButton(val button: Int, val down: Boolean) : WifiPadInputEvent
    data class Wheel(val delta: Int) : WifiPadInputEvent
}

internal class WifiPadReceiver(
    pin: String,
    private val deviceName: String,
    private val onStateChanged: (PhysicalGamepadState) -> Unit,
    private val onInputEvent: (WifiPadInputEvent) -> Unit = {},
) {
    @Volatile
    private var expectedToken: Int = tokenForPin(pin)

    private val stateLock = Any()
    private val snapshot = PhysicalGamepadState()
    private var boundAddress: InetAddress? = null
    private var lastSeq: Int = -1
    private var lastStateAtMs: Long = 0L
    private var lastValidAtMs: Long = 0L

    @Volatile
    private var running = false
    private var socket: DatagramSocket? = null
    private var thread: Thread? = null

    fun start() {
        if (running) return
        running = true
        thread = Thread({ runLoop() }, "opennow-wifipad").apply {
            isDaemon = true
            start()
        }
    }

    fun stop() {
        running = false
        socket?.close()
        socket = null
        thread = null
        synchronized(stateLock) {
            snapshot.reset()
            boundAddress = null
            lastSeq = -1
            lastStateAtMs = 0L
            lastValidAtMs = 0L
        }
    }

    /** Updates the pairing PIN; any bound session must pair again. */
    fun setPin(pin: String) {
        expectedToken = tokenForPin(pin)
        synchronized(stateLock) {
            snapshot.reset()
            boundAddress = null
            lastSeq = -1
            lastStateAtMs = 0L
            lastValidAtMs = 0L
        }
    }

    /** Latest snapshot as an independent copy; neutral once the watchdog expires. */
    fun latestState(): PhysicalGamepadState {
        val copy = PhysicalGamepadState()
        synchronized(stateLock) {
            if (lastStateAtMs == 0L || SystemClock.elapsedRealtime() - lastStateAtMs > WATCHDOG_MS) {
                return copy
            }
            copy.buttons = snapshot.buttons
            copy.hatButtons = snapshot.hatButtons
            copy.leftTrigger = snapshot.leftTrigger
            copy.rightTrigger = snapshot.rightTrigger
            copy.leftStickX = snapshot.leftStickX
            copy.leftStickY = snapshot.leftStickY
            copy.rightStickX = snapshot.rightStickX
            copy.rightStickY = snapshot.rightStickY
        }
        return copy
    }

    fun isActive(): Boolean = synchronized(stateLock) {
        boundAddress != null && lastValidAtMs != 0L &&
            SystemClock.elapsedRealtime() - lastValidAtMs <= SESSION_TIMEOUT_MS
    }

    private fun runLoop() {
        val sock = runCatching {
            DatagramSocket(PORT).apply {
                reuseAddress = true
                broadcast = true
                soTimeout = WATCHDOG_TICK_MS
            }
        }.getOrElse {
            running = false
            return
        }
        socket = sock
        val buffer = ByteArray(MAX_PACKET_BYTES)
        while (running) {
            val packet = DatagramPacket(buffer, buffer.size)
            val received = runCatching { sock.receive(packet); true }.getOrDefault(false)
            if (received) {
                runCatching { handlePacket(sock, packet) }
            }
            checkWatchdog()
        }
        runCatching { sock.close() }
    }

    private fun checkWatchdog() {
        var neutralized = false
        synchronized(stateLock) {
            // Liveness is ANY valid packet from the bound sender (state OR
            // heartbeat): a perfectly steady hold sends heartbeats only, and
            // must NOT be neutralized. (Previously this used lastStateAtMs,
            // which dropped steady holds after WATCHDOG_MS.)
            if (lastValidAtMs != 0L &&
                SystemClock.elapsedRealtime() - lastValidAtMs > WATCHDOG_MS &&
                !snapshot.isNeutral()
            ) {
                snapshot.reset()
                neutralized = true
            }
        }
        if (neutralized) onStateChanged(latestState())
    }

    private fun handlePacket(sock: DatagramSocket, packet: DatagramPacket) {
        val data = packet.data
        val offset = packet.offset
        // wifipad-mod coordinator fix: the phone app's discovery probe is only
        // 4 bytes (magic + version + type 0x05); answer it before the header
        // length check below would drop it.
        if (packet.length >= 4 &&
            data[offset] == MAGIC_0 && data[offset + 1] == MAGIC_1 &&
            data[offset + 2] == PROTOCOL_VERSION &&
            (data[offset + 3].toInt() and 0xFF) == TYPE_DISCOVERY
        ) {
            val probeSender = packet.address ?: return
            replyHere(sock, probeSender, packet.port)
            return
        }
        if (packet.length < HEADER_BYTES) return
        if (data[offset] != MAGIC_0 || data[offset + 1] != MAGIC_1) return
        if (data[offset + 2] != PROTOCOL_VERSION) return
        val type = data[offset + 3].toInt() and 0xFF
        val sender = packet.address ?: return
        when (type) {
            TYPE_HELLO -> {
                val token = readU16(data, offset + 6)
                if (packet.length >= PACKET_BYTES && token == expectedToken) {
                    synchronized(stateLock) {
                        boundAddress = sender
                        lastSeq = -1
                        lastValidAtMs = SystemClock.elapsedRealtime()
                    }
                    // PAIRED ack: only a correct PIN gets this reply, so the
                    // phone can refuse to show "connected" on a wrong PIN.
                    replyTyped(sock, sender, packet.port, TYPE_PAIRED)
                } else {
                    replyHere(sock, sender, packet.port)
                }
            }
            TYPE_STATE, TYPE_HEARTBEAT, TYPE_BYE -> {
                if (packet.length < PACKET_BYTES) return
                val token = readU16(data, offset + 6)
                val now = SystemClock.elapsedRealtime()
                var changed: PhysicalGamepadState? = null
                synchronized(stateLock) {
                    if (boundAddress != sender || token != expectedToken) return
                    lastValidAtMs = now
                    when (type) {
                        TYPE_BYE -> {
                            snapshot.reset()
                            boundAddress = null
                            lastSeq = -1
                            lastStateAtMs = 0L
                            changed = latestStateLocked()
                        }
                        TYPE_STATE -> {
                            val seq = readU16(data, offset + 4)
                            if (lastSeq >= 0) {
                                val diff = (seq - lastSeq) and 0xFFFF
                                if (diff == 0 || diff > 0x7FFF) return
                            }
                            lastSeq = seq
                            applyStatePacket(data, offset)
                            lastStateAtMs = now
                            changed = latestStateLocked()
                        }
                        // TYPE_HEARTBEAT: session keep-alive only, no state.
                    }
                }
                changed?.let(onStateChanged)
            }
            TYPE_KEY, TYPE_MOUSE_MOVE, TYPE_MOUSE_BUTTON, TYPE_WHEEL -> {
                if (packet.length < PACKET_BYTES) return
                val token = readU16(data, offset + 6)
                synchronized(stateLock) {
                    if (boundAddress != sender || token != expectedToken) return
                    lastValidAtMs = SystemClock.elapsedRealtime()
                }
                when (type) {
                    TYPE_KEY -> {
                        val flags = data[offset + 10].toInt() and 0xFF
                        onInputEvent(
                            WifiPadInputEvent.Key(
                                keyCode = readU16(data, offset + 8),
                                down = flags and 0x01 != 0,
                                shift = flags and 0x02 != 0,
                                ctrl = flags and 0x04 != 0,
                                alt = flags and 0x08 != 0,
                                meta = flags and 0x10 != 0,
                            ),
                        )
                    }
                    TYPE_MOUSE_MOVE -> onInputEvent(
                        WifiPadInputEvent.MouseMove(
                            dx = readI16(data, offset + 8),
                            dy = readI16(data, offset + 10),
                        ),
                    )
                    TYPE_MOUSE_BUTTON -> onInputEvent(
                        WifiPadInputEvent.MouseButton(
                            button = data[offset + 8].toInt() and 0xFF,
                            down = (data[offset + 9].toInt() and 0xFF) != 0,
                        ),
                    )
                    TYPE_WHEEL -> onInputEvent(
                        WifiPadInputEvent.Wheel(delta = readI16(data, offset + 8)),
                    )
                }
            }
            else -> Unit
        }
    }

    /** Caller must hold [stateLock]. Stick Y copied verbatim: see header (no inversion). */
    private fun applyStatePacket(data: ByteArray, offset: Int) {
        var buttons = readU32(data, offset + 8)
        var leftTrigger = data[offset + 12].toInt() and 0xFF
        var rightTrigger = data[offset + 13].toInt() and 0xFF
        // Bits 16/17 are digital LT/RT flags: fold into analog, strip from the mask
        // so they never reach the host as phantom buttons.
        if (buttons and BUTTON_BIT_LT_DIGITAL != 0) leftTrigger = maxOf(leftTrigger, 255)
        if (buttons and BUTTON_BIT_RT_DIGITAL != 0) rightTrigger = maxOf(rightTrigger, 255)
        buttons = buttons and (BUTTON_BIT_LT_DIGITAL or BUTTON_BIT_RT_DIGITAL).inv()
        snapshot.buttons = buttons
        snapshot.hatButtons = 0
        snapshot.leftTrigger = leftTrigger
        snapshot.rightTrigger = rightTrigger
        snapshot.leftStickX = readI16(data, offset + 14)
        snapshot.leftStickY = readI16(data, offset + 16)
        snapshot.rightStickX = readI16(data, offset + 18)
        snapshot.rightStickY = readI16(data, offset + 20)
    }

    /** Caller must hold [stateLock]. */
    private fun latestStateLocked(): PhysicalGamepadState {
        val copy = PhysicalGamepadState()
        copy.buttons = snapshot.buttons
        copy.hatButtons = snapshot.hatButtons
        copy.leftTrigger = snapshot.leftTrigger
        copy.rightTrigger = snapshot.rightTrigger
        copy.leftStickX = snapshot.leftStickX
        copy.leftStickY = snapshot.leftStickY
        copy.rightStickX = snapshot.rightStickX
        copy.rightStickY = snapshot.rightStickY
        return copy
    }

    private fun replyHere(sock: DatagramSocket, target: InetAddress, port: Int) =
        replyTyped(sock, target, port, TYPE_HERE)

    private fun replyTyped(sock: DatagramSocket, target: InetAddress, port: Int, type: Byte) {
        val name = deviceName.ifBlank { "OpenNOW" }.toByteArray(StandardCharsets.UTF_8)
        val payload = ByteArray(4 + name.size)
        payload[0] = MAGIC_0
        payload[1] = MAGIC_1
        payload[2] = PROTOCOL_VERSION
        payload[3] = type
        name.copyInto(payload, destinationOffset = 4)
        runCatching { sock.send(DatagramPacket(payload, payload.size, target, port)) }
    }

    private fun readU16(data: ByteArray, offset: Int): Int =
        (data[offset].toInt() and 0xFF) or ((data[offset + 1].toInt() and 0xFF) shl 8)

    private fun readI16(data: ByteArray, offset: Int): Int =
        readU16(data, offset).toShort().toInt()

    private fun readU32(data: ByteArray, offset: Int): Int =
        (data[offset].toInt() and 0xFF) or
            ((data[offset + 1].toInt() and 0xFF) shl 8) or
            ((data[offset + 2].toInt() and 0xFF) shl 16) or
            ((data[offset + 3].toInt() and 0xFF) shl 24)

    companion object {
        const val PORT = 42420
        const val DEFAULT_PIN = "1234"

        private const val MAGIC_0: Byte = 0x50
        private const val MAGIC_1: Byte = 0x4F
        private const val PROTOCOL_VERSION: Byte = 1
        private const val TYPE_STATE = 0x01
        private const val TYPE_HELLO = 0x02
        private const val TYPE_HEARTBEAT = 0x03
        private const val TYPE_BYE = 0x04
        private const val TYPE_DISCOVERY = 0x05
        private const val TYPE_KEY = 0x06
        private const val TYPE_MOUSE_MOVE = 0x07
        private const val TYPE_MOUSE_BUTTON = 0x08
        private const val TYPE_WHEEL = 0x09
        private const val TYPE_HERE: Byte = 0x82.toByte()
        private const val TYPE_PAIRED: Byte = 0x83.toByte()
        private const val HEADER_BYTES = 8
        private const val PACKET_BYTES = 22
        private const val MAX_PACKET_BYTES = 64
        private const val BUTTON_BIT_LT_DIGITAL = 1 shl 16
        private const val BUTTON_BIT_RT_DIGITAL = 1 shl 17
        private const val WATCHDOG_MS = 250L
        private const val WATCHDOG_TICK_MS = 50
        private const val SESSION_TIMEOUT_MS = 2000L

        /**
         * ONPAD v1 pairing token, shared verbatim with the phone sender app:
         * token = ((pin * 2654435761) ushr 16) and 0xFFFF, pin = PIN digits as Int.
         */
        fun tokenForPin(pin: String): Int {
            val pinValue = pin.filter(Char::isDigit).toIntOrNull() ?: 0
            return (((pinValue.toLong() * 2654435761L) ushr 16) and 0xFFFFL).toInt()
        }

        /** First non-loopback IPv4 LAN address, or null. Used by Settings to show where to point the phone. */
        fun localIpv4Address(): String? = runCatching {
            NetworkInterface.getNetworkInterfaces().asSequence()
                .filter { it.isUp && !it.isLoopback }
                .flatMap { it.inetAddresses.asSequence() }
                .firstOrNull { !it.isLoopbackAddress && it.hostAddress?.contains('.') == true }
                ?.hostAddress
        }.getOrNull()
    }
}

private fun PhysicalGamepadState.isNeutral(): Boolean =
    buttons == 0 && hatButtons == 0 && leftTrigger == 0 && rightTrigger == 0 &&
        leftStickX == 0 && leftStickY == 0 && rightStickX == 0 && rightStickY == 0
