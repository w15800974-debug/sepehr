package org.sepehr.app.vpn

import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.IpPrefix
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.service.quicksettings.TileService
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import org.json.JSONObject
import org.sepehr.app.MainActivity
import org.sepehr.app.NativeCore
import org.sepehr.app.R
import org.sepehr.app.SepehrApp
import java.net.Inet4Address
import java.net.InetAddress
import java.util.Locale
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

class SepehrVpnService : VpnService() {
    private val lifecycleLock = Any()
    private val controlExecutor: ExecutorService = Executors.newSingleThreadExecutor { r ->
        Thread(r, "sepehr-vpn-ctrl")
    }
    private val running = AtomicBoolean(false)
    private val generation = AtomicLong(0L)
    @Volatile
    private var wantRunning: Boolean = false
    @Volatile
    private var activeStartGen: Long = 0L
    private var workerThread: Thread? = null
    private var notifThread: Thread? = null
    private var tunInterface: ParcelFileDescriptor? = null
    private var netCallback: ConnectivityManager.NetworkCallback? = null
    @Volatile
    private var lastPhysicalNet: Network? = null
    @Volatile
    private var currentLanguage: String = "fa"
    @Volatile
    private var lastNotifTitle: String = ""
    @Volatile
    private var lastNotifBody: String = ""

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            val stopGen = synchronized(lifecycleLock) {
                wantRunning = false
                generation.incrementAndGet()
            }
            stopVpn(stopGen)
            return START_NOT_STICKY
        }

        val settingsJson = intent?.getStringExtra(EXTRA_SETTINGS_JSON).orEmpty()
        currentLanguage = readLanguage(settingsJson)
        enterForeground(initialConnectingTitle(), "")

        if (VpnService.prepare(this) != null) {
            synchronized(lifecycleLock) {
                wantRunning = false
                val gen = generation.incrementAndGet()
                stopSelfSafeLocked(gen)
            }
            return START_NOT_STICKY
        }

        val startGen = synchronized(lifecycleLock) {
            wantRunning = true
            val gen = generation.incrementAndGet()
            running.set(true)
            if (netCallback == null) {
                registerNetworkCallback()
            }
            startWorkerIfNeededLocked()
            startNotificationUpdaterIfNeededLocked()
            gen
        }
        controlExecutor.execute {
            synchronized(lifecycleLock) {
                if (!wantRunning || generation.get() != startGen) return@execute
            }
            currentLanguage = readLanguage(settingsJson)
            val startRes = NativeCore.startSession(settingsJson)
            val ok = runCatching { JSONObject(startRes).optBoolean("ok", false) }.getOrDefault(false)
            synchronized(lifecycleLock) {
                if (!ok) {
                    if (!wantRunning || generation.get() == startGen) {
                        wantRunning = false
                        stopSelfSafeLocked(generation.get())
                    }
                } else if (wantRunning && generation.get() == startGen) {
                    activeStartGen = startGen
                }
            }
        }
        return START_STICKY
    }

    private fun startWorkerIfNeededLocked() {
        if (workerThread?.isAlive == true) return
        workerThread = Thread({
            while (running.get()) {
                val ev = NativeCore.awaitTunEvent(2500)
                when {
                    ev.startsWith("up:") -> {
                        val mtu = ev.removePrefix("up:").toIntOrNull() ?: 1280
                        val (fd, err) = establishTunnel(mtu)
                        NativeCore.attachTunFd(mtu, fd, err)
                    }
                    ev == "down" -> {
                        closeTunInterface()
                        NativeCore.ackTunDown()
                    }
                    ev == "exit" -> {
                        closeTunInterface()
                        val shouldExit = synchronized(lifecycleLock) {
                            val cur = generation.get()
                            val unexpectedExit = wantRunning && activeStartGen == cur
                            if (!wantRunning || unexpectedExit) {
                                wantRunning = false
                                stopSelfSafeLocked(cur)
                                true
                            } else {
                                false
                            }
                        }
                        if (shouldExit) break
                    }
                }
            }
            synchronized(lifecycleLock) {
                workerThread = null
                if (!wantRunning && running.get()) {
                    stopSelfSafeLocked(generation.get())
                }
            }
        }, "sepehr-vpn-loop").apply { start() }
    }

    private fun startNotificationUpdaterIfNeededLocked() {
        if (notifThread?.isAlive == true) return
        notifThread = Thread({
            var lastPhase = ""
            while (running.get()) {
                val st = readStatus()
                if (st != null && running.get()) {
                    val phase = st.optString("phase", "idle")
                    if (!(phase == "idle" && lastPhase.isEmpty())) {
                        val title = formatNotifTitle(st, phase)
                        val body = formatNotifBody(st, phase)
                        updateNotification(title, body)
                        if (phase != lastPhase) {
                            lastPhase = phase
                            requestTileRefresh(this)
                        }
                    }
                }
                if (!running.get()) {
                    break
                }
                try {
                    Thread.sleep(1500)
                } catch (_: InterruptedException) {
                    break
                }
            }
        }, "sepehr-notif-loop").apply { start() }
    }

    private fun establishTunnel(mtu: Int): Pair<Int, String> {
        closeTunInterface()
        return try {
            val settings = readBootstrapSettings()
            currentLanguage = settings.optString("lang", "fa")

            val builder = Builder()
                .setSession("Sepehr")
                .setMtu(mtu.coerceIn(576, 1500))
                .addAddress("198.18.0.1", 30)
                .addDnsServer("198.18.0.2")
                .addAddress("fdfe:dcba:9876::1", 126)
                .addRoute("::", 0)

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                builder.setMetered(false)
            }

            val openIntent = PendingIntent.getActivity(
                this,
                0,
                Intent(this, MainActivity::class.java),
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )
            builder.setConfigureIntent(openIntent)

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                builder.addRoute(IpPrefix(InetAddress.getByName("0.0.0.0"), 0))
                val lanCidrs = listOf(
                    "10.0.0.0/8",
                    "172.16.0.0/12",
                    "192.168.0.0/16",
                    "169.254.0.0/16"
                )
                for (cidr in lanCidrs) {
                    excludeCidr(builder, cidr)
                }
                val userCidrs = settings.optJSONArray("split_bypass_cidrs")
                if (userCidrs != null) {
                    val limit = minOf(userCidrs.length(), 128)
                    for (i in 0 until limit) {
                        val c = userCidrs.optString(i).trim()
                        if (c.isNotEmpty() && !overlapsVirtualDns(c)) {
                            excludeCidr(builder, c)
                        }
                    }
                }
            } else {
                builder.addRoute("0.0.0.0", 0)
            }

            // Guarantee zero routing loop: all sockets opened by Sepehr (aether, psiphon,
            // wgstack, bridge Direct lane) bypass the VPN TUN.
            runCatching { builder.addDisallowedApplication(packageName) }

            val bypassPkgs = settings.optJSONArray("split_bypass_packages")
            if (bypassPkgs != null) {
                for (i in 0 until bypassPkgs.length()) {
                    val pkg = bypassPkgs.optString(i).trim()
                    if (pkg.isNotEmpty() && pkg != packageName) {
                        try {
                            builder.addDisallowedApplication(pkg)
                        } catch (_: PackageManager.NameNotFoundException) {
                        }
                    }
                }
            }

            val pfd = builder.establish() ?: return Pair(-1, "VpnService.Builder.establish() returned null")
            tunInterface = pfd
            Pair(pfd.fd, "")
        } catch (e: Throwable) {
            Pair(-1, e.message ?: e.javaClass.simpleName)
        }
    }

    private fun excludeCidr(builder: Builder, cidr: String) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return
        val parts = cidr.split('/', limit = 2)
        val ipStr = parts[0]
        val prefix = if (parts.size == 2) parts[1].toIntOrNull() ?: return else 32
        if (prefix !in 0..32) return
        val addr = runCatching { InetAddress.getByName(ipStr) }.getOrNull() as? Inet4Address ?: return
        runCatching { builder.excludeRoute(IpPrefix(addr, prefix)) }
    }

    private fun closeTunInterface() {
        val pfd = tunInterface
        tunInterface = null
        if (pfd != null) {
            runCatching { pfd.close() }
        }
    }

    private fun registerNetworkCallback() {
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                val prev = lastPhysicalNet
                lastPhysicalNet = network
                val key = networkKey(cm, network)
                NativeCore.notifyNetworkChanged(key, prev != null && prev != network)
            }

            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                if (lastPhysicalNet == network) {
                    NativeCore.notifyNetworkChanged(networkKeyFromCaps(network, caps), false)
                }
            }

            override fun onLost(network: Network) {
                if (lastPhysicalNet == network) {
                    lastPhysicalNet = null
                    NativeCore.notifyNetworkChanged("", true)
                }
            }
        }
        netCallback = cb
        runCatching { cm.registerNetworkCallback(req, cb) }
    }

    private fun unregisterNetworkCallback() {
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        val cb = netCallback
        netCallback = null
        if (cb != null) {
            runCatching { cm.unregisterNetworkCallback(cb) }
        }
    }

    private fun networkKey(cm: ConnectivityManager, network: Network): String {
        val caps = runCatching { cm.getNetworkCapabilities(network) }.getOrNull()
        return networkKeyFromCaps(network, caps)
    }

    private fun networkKeyFromCaps(network: Network, caps: NetworkCapabilities?): String {
        val kind = when {
            caps == null -> "net"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "cell"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "eth"
            else -> "net"
        }
        return "$kind:${network.networkHandle}"
    }

    private fun enterForeground(title: String, body: String) {
        lastNotifTitle = title
        lastNotifBody = body
        val notif = buildNotification(title, body)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            ServiceCompat.startForeground(
                this,
                NOTIF_ID,
                notif,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            startForeground(NOTIF_ID, notif)
        }
    }

    private fun updateNotification(title: String, body: String) {
        if (title == lastNotifTitle && body == lastNotifBody) return
        val nm = getSystemService(android.app.NotificationManager::class.java) ?: return
        lastNotifTitle = title
        lastNotifBody = body
        runCatching { nm.notify(NOTIF_ID, buildNotification(title, body)) }
    }

    private fun initialConnectingTitle(): String =
        if (currentLanguage == "fa") "در حال اتصال…" else getString(R.string.notif_connecting)

    private fun disconnectActionLabel(): String =
        if (currentLanguage == "fa") "قطع اتصال" else getString(R.string.notif_disconnect)

    private fun buildNotification(title: String, body: String): android.app.Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            1,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val stopIntent = PendingIntent.getService(
            this,
            2,
            Intent(this, SepehrVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        return NotificationCompat.Builder(this, SepehrApp.CHANNEL_VPN)
            .setSmallIcon(R.drawable.ic_sepehr_tile)
            .setContentTitle(title)
            .setContentText(body.ifBlank { null })
            .setContentIntent(openIntent)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setSilent(true)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .addAction(0, disconnectActionLabel(), stopIntent)
            .build()
    }

    private fun formatNotifTitle(st: JSONObject, phase: String): String {
        val fa = currentLanguage == "fa"
        val mode = when (st.optString("mode")) {
            "chain" -> if (fa) "اتر + سایفون" else "Aether + Psiphon"
            "windscribe" -> if (fa) "ویندسکرایب" else "Windscribe"
            "aether_windscribe" -> if (fa) "اتر + ویندسکرایب" else "Aether + Windscribe"
            else -> if (fa) "اتر" else "Aether"
        }
        return when (phase) {
            "connected" -> {
                val ip = st.optString("exit_ip")
                val cc = st.optString("exit_country")
                val loc = listOf(cc, ip).filter { it.isNotBlank() }.joinToString(" · ")
                if (loc.isNotBlank()) "Sepehr · $mode · $loc" else "Sepehr · $mode"
            }
            "connecting" -> if (fa) "در حال اتصال ($mode)…" else "Connecting ($mode)…"
            "reconnecting" -> if (fa) "اتصال مجدد ($mode)…" else "Reconnecting ($mode)…"
            "disconnecting" -> if (fa) "در حال قطع…" else "Disconnecting…"
            "error" -> if (fa) "خطای اتصال" else "Connection error"
            else -> "Sepehr"
        }
    }

    private fun formatNotifBody(st: JSONObject, phase: String): String {
        if (phase != "connected") {
            return st.optString("message", "")
        }
        val down = formatRate(st.optDouble("down_bps", 0.0))
        val up = formatRate(st.optDouble("up_bps", 0.0))
        val ping = st.optDouble("ping_ms", 0.0)
        val pingPart = if (ping > 0) " · ${ping.toInt()} ms" else ""
        return "↓ $down  ↑ $up$pingPart"
    }

    private fun formatRate(bps: Double): String {
        return when {
            bps >= 1024.0 * 1024.0 -> String.format(Locale.US, "%.1f MB/s", bps / (1024.0 * 1024.0))
            bps >= 1024.0 -> String.format(Locale.US, "%.0f KB/s", bps / 1024.0)
            else -> String.format(Locale.US, "%.0f B/s", bps)
        }
    }

    private fun readStatus(): JSONObject? {
        return runCatching {
            val res = JSONObject(NativeCore.getStatusJson())
            if (res.optBoolean("ok", false)) res.optJSONObject("data") else null
        }.getOrNull()
    }

    private fun readBootstrapSettings(): JSONObject {
        return runCatching {
            val res = JSONObject(NativeCore.bootstrapJson())
            res.optJSONObject("data")?.optJSONObject("settings") ?: JSONObject()
        }.getOrDefault(JSONObject())
    }

    private fun readLanguage(raw: String): String {
        if (raw.isNotBlank()) {
            val l = runCatching { JSONObject(raw).optString("lang", "") }.getOrDefault("")
            if (l == "fa" || l == "en") return l
        }
        return readBootstrapSettings().optString("lang", "fa")
    }

    private fun stopVpn(targetGen: Long) {
        controlExecutor.execute {
            NativeCore.stopSession()
            synchronized(lifecycleLock) {
                if (!wantRunning && generation.get() == targetGen) {
                    stopSelfSafeLocked(targetGen)
                }
            }
        }
    }

    private fun stopSelfSafeLocked(expectedGen: Long) {
        if (generation.get() != expectedGen) return
        running.set(false)
        notifThread?.interrupt()
        notifThread = null
        lastNotifTitle = ""
        lastNotifBody = ""
        unregisterNetworkCallback()
        closeTunInterface()
        requestTileRefresh(this)
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onRevoke() {
        val targetGen = synchronized(lifecycleLock) {
            wantRunning = false
            generation.incrementAndGet()
        }
        controlExecutor.execute {
            NativeCore.onVpnRevoked()
            synchronized(lifecycleLock) {
                if (!wantRunning && generation.get() == targetGen) {
                    stopSelfSafeLocked(targetGen)
                }
            }
        }
        super.onRevoke()
    }

    override fun onDestroy() {
        val needStop = synchronized(lifecycleLock) {
            val prevWant = wantRunning
            wantRunning = false
            generation.incrementAndGet()
            running.set(false)
            notifThread?.interrupt()
            notifThread = null
            workerThread?.interrupt()
            workerThread = null
            unregisterNetworkCallback()
            closeTunInterface()
            prevWant
        }
        if (needStop) {
            runCatching { controlExecutor.execute { NativeCore.stopSession() } }
        }
        controlExecutor.shutdown()
        super.onDestroy()
    }

    companion object {
        const val ACTION_START = "org.sepehr.app.vpn.START"
        const val ACTION_STOP = "org.sepehr.app.vpn.STOP"
        const val EXTRA_SETTINGS_JSON = "settings_json"
        private const val NOTIF_ID = 1001

        fun start(context: Context, settingsJson: String?) {
            val i = Intent(context, SepehrVpnService::class.java).setAction(ACTION_START)
            if (!settingsJson.isNullOrBlank()) {
                i.putExtra(EXTRA_SETTINGS_JSON, settingsJson)
            }
            ContextCompat.startForegroundService(context, i)
        }

        fun stop(context: Context) {
            val i = Intent(context, SepehrVpnService::class.java).setAction(ACTION_STOP)
            runCatching { context.startService(i) }
        }

        fun requestTileRefresh(context: Context) {
            runCatching {
                TileService.requestListeningState(
                    context,
                    ComponentName(context, SepehrTileService::class.java)
                )
            }
        }

        internal fun overlapsVirtualDns(cidr: String): Boolean {
            val parts = cidr.split('/', limit = 2)
            val prefix = if (parts.size == 2) parts[1].toIntOrNull() ?: return true else 32
            if (prefix !in 0..32) return true
            val octets = parts[0].split('.')
            if (octets.size != 4) return true
            var ip = 0L
            for (o in octets) {
                val n = o.toLongOrNull() ?: return true
                if (n !in 0..255) return true
                ip = (ip shl 8) or n
            }
            val mask = if (prefix == 0) 0L else (0xFFFF_FFFFL shl (32 - prefix)) and 0xFFFF_FFFFL
            val start = ip and mask
            val end = start or (mask.inv() and 0xFFFF_FFFFL)
            val dnsStart = 0xC612_0000L // 198.18.0.0
            val dnsEnd = 0xC613_FFFFL   // 198.19.255.255
            return start <= dnsEnd && end >= dnsStart
        }
    }
}
