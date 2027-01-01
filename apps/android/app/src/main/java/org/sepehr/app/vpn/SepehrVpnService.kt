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
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.os.SystemClock
import android.service.quicksettings.TileService
import android.telephony.SubscriptionManager
import android.telephony.TelephonyManager
import android.util.Log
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
    private val netHandler = Handler(Looper.getMainLooper())
    private val running = AtomicBoolean(false)
    private val generation = AtomicLong(0L)
    @Volatile
    private var wantRunning: Boolean = false
    @Volatile
    private var destroyed: Boolean = false
    @Volatile
    private var revoked: Boolean = false
    @Volatile
    private var activeStartGen: Long = 0L
    private var workerSeq: Long = 0L
    private var activeWorkerGen: Long = 0L
    private var workerThread: Thread? = null
    private var notifSeq: Long = 0L
    private var activeNotifGen: Long = 0L
    private var notifThread: Thread? = null
    private var tunInterface: ParcelFileDescriptor? = null
    private var netCallback: ConnectivityManager.NetworkCallback? = null
    @Volatile
    private var lastPhysicalNet: Network? = null
    @Volatile
    private var lostAllNetworks = false
    @Volatile
    private var lastNotifiedNetKey: String = ""
    @Volatile
    private var isUnderlyingMetered: Boolean = false
    private var pendingNetNotify: Runnable? = null
    private var pendingSignalChange = false
    @Volatile
    private var currentLanguage: String = "fa"
    @Volatile
    private var lastNotifTitle: String = ""
    @Volatile
    private var lastNotifBody: String = ""

    override fun onCreate() {
        super.onCreate()
        destroyed = false
        revoked = false
        activeInstance = this
    }

    // Android 12+ hides these from Settings.Secure; only the VpnService itself can ask.
    private fun rememberAlwaysOn() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return
        runCatching {
            getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).edit()
                .putBoolean(KEY_ALWAYS_ON, isAlwaysOn)
                .putBoolean(KEY_LOCKDOWN, isLockdownEnabled)
                .apply()
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            requestStop()
            return START_NOT_STICKY
        }

        handleStartOrRestart()
        return START_STICKY
    }

    private fun handleStartOrRestart() {
        currentLanguage = readLanguageFast()
        enterForeground(initialConnectingTitle(), "")
        rememberAlwaysOn()

        if (VpnService.prepare(this) != null) {
            synchronized(lifecycleLock) {
                wantRunning = false
                activeWorkerGen = 0L
                activeNotifGen = 0L
                val gen = generation.incrementAndGet()
                stopSelfSafeLocked(gen)
            }
            // consent is gone: a session that is still running must not linger without a TUN
            NativeCore.cancelTunWait()
            controlExecutor.execute { NativeCore.stopSession() }
            return
        }

        revoked = false
        val startGen = synchronized(lifecycleLock) {
            if (destroyed) return
            wantRunning = true
            val gen = generation.incrementAndGet()
            running.set(true)
            if (netCallback == null) {
                registerNetworkCallback()
            }
            startNotificationUpdaterIfNeededLocked()
            gen
        }
        controlExecutor.execute {
            val prevWorkerToJoin: Thread? = synchronized(lifecycleLock) {
                if (!wantRunning || generation.get() != startGen || destroyed || revoked) {
                    return@execute
                }
                if (activeWorkerGen == 0L && workerThread?.isAlive == true) {
                    workerThread
                } else {
                    null
                }
            }
            if (prevWorkerToJoin != null) {
                runCatching { prevWorkerToJoin.join(6000L) }
            }
            // The worker of a destroyed instance may still be waiting inside the (process-wide)
            // native core: it would take, and refuse, this session's "up" request.
            retiringWorker?.let { old -> runCatching { old.join(6000L) } }
            retiringWorker = null
            synchronized(lifecycleLock) {
                if (!wantRunning || generation.get() != startGen || destroyed || revoked) {
                    return@execute
                }
                startWorkerIfNeededLocked()
            }
            currentLanguage = readLanguageFast()
            // Always pass "" so NativeCore reads the persisted settings.json (avoids TransactionTooLargeException).
            val startRes = NativeCore.startSession("")
            val ok = runCatching { JSONObject(startRes).optBoolean("ok", false) }.getOrDefault(false)
            synchronized(lifecycleLock) {
                if (!ok) {
                    if (!wantRunning || generation.get() == startGen) {
                        wantRunning = false
                        activeWorkerGen = 0L
                        activeNotifGen = 0L
                        stopSelfSafeLocked(generation.get())
                    }
                } else if (wantRunning && generation.get() == startGen) {
                    activeStartGen = startGen
                }
            }
        }
    }

    internal fun requestStop() {
        val stopGen = synchronized(lifecycleLock) {
            wantRunning = false
            activeWorkerGen = 0L
            activeNotifGen = 0L
            generation.incrementAndGet()
        }
        NativeCore.cancelTunWait()
        stopVpn(stopGen)
    }

    private fun isActiveWorker(myWorkerGen: Long): Boolean =
        synchronized(lifecycleLock) { activeWorkerGen == myWorkerGen }

    private fun isActiveNotif(myNotifGen: Long): Boolean =
        synchronized(lifecycleLock) { activeNotifGen == myNotifGen }

    private fun startWorkerIfNeededLocked() {
        if (activeWorkerGen != 0L && workerThread?.isAlive == true) return
        val myWorkerGen = ++workerSeq
        activeWorkerGen = myWorkerGen
        workerThread = Thread({
            try {
                while (running.get() && !destroyed && isActiveWorker(myWorkerGen)) {
                    val ev = NativeCore.awaitTunEvent(2500)
                    if (!isActiveWorker(myWorkerGen)) {
                        if (ev == "exit") break
                        if (ev.startsWith("up:")) {
                            val mtu = ev.removePrefix("up:").toIntOrNull() ?: 1280
                            NativeCore.attachTunFd(mtu, -1, "TUN worker superseded")
                        } else if (ev == "down") {
                            NativeCore.ackTunDown()
                        }
                        break
                    }
                    when {
                        ev.startsWith("up:") -> {
                            val mtu = ev.removePrefix("up:").toIntOrNull() ?: 1280
                            if (destroyed || revoked) {
                                NativeCore.attachTunFd(mtu, -1, "VPN service stopping")
                                break
                            }
                            val (fd, err) = establishTunnel(mtu, myWorkerGen)
                            val attachRes = NativeCore.attachTunFd(mtu, fd, err)
                            val attachOk = runCatching {
                                JSONObject(attachRes).optBoolean("ok", false)
                            }.getOrDefault(false)
                            if (!attachOk && fd >= 0) {
                                // the session closes it ("down") or holds it for the next attempt
                                Log.w(TAG, "attachTunFd failed: $attachRes")
                            }
                        }
                        ev == "down" -> {
                            closeTunInterface()
                            NativeCore.ackTunDown()
                        }
                        ev == "exit" -> {
                            closeTunInterface()
                            val shouldExit = synchronized(lifecycleLock) {
                                if (activeWorkerGen != myWorkerGen) {
                                    true
                                } else {
                                    val cur = generation.get()
                                    val unexpectedExit = wantRunning && activeStartGen == cur
                                    if (!wantRunning || unexpectedExit) {
                                        wantRunning = false
                                        activeWorkerGen = 0L
                                        activeNotifGen = 0L
                                        stopSelfSafeLocked(cur)
                                        true
                                    } else {
                                        false
                                    }
                                }
                            }
                            if (shouldExit) break
                        }
                    }
                }
            } finally {
                synchronized(lifecycleLock) {
                    if (activeWorkerGen == myWorkerGen) {
                        workerThread = null
                        activeWorkerGen = 0L
                        if (!wantRunning && running.get()) {
                            stopSelfSafeLocked(generation.get())
                        }
                    }
                }
            }
        }, "sepehr-vpn-loop-$myWorkerGen").apply { start() }
    }

    private fun startNotificationUpdaterIfNeededLocked() {
        if (activeNotifGen != 0L && notifThread?.isAlive == true) return
        val myNotifGen = ++notifSeq
        activeNotifGen = myNotifGen
        notifThread = Thread({
            var lastPhase = ""
            var lastLang = currentLanguage
            var lastSpeedUpdateMs = 0L
            val pm = getSystemService(PowerManager::class.java)
            try {
                while (running.get() && !destroyed && isActiveNotif(myNotifGen)) {
                    val interactive = pm?.isInteractive ?: true
                    val lang = readLanguageFast()
                    currentLanguage = lang
                    val st = readStatus()
                    if (st != null && running.get() && isActiveNotif(myNotifGen)) {
                        val phase = st.optString("phase", "idle")
                        val phaseChanged = phase != lastPhase
                        val langChanged = lang != lastLang
                        val nowMs = SystemClock.elapsedRealtime()
                        val shouldUpdateSpeed = interactive &&
                            phase == "connected" &&
                            (lastSpeedUpdateMs == 0L || nowMs - lastSpeedUpdateMs >= SPEED_UPDATE_INTERVAL_MS)

                        if (!(phase == "idle" && lastPhase.isEmpty()) &&
                            (phaseChanged || langChanged || shouldUpdateSpeed)
                        ) {
                            val title = formatNotifTitle(st, phase)
                            val body = formatNotifBody(st, phase, interactive)
                            // under the lock: a notify after stopForeground would stick forever
                            synchronized(lifecycleLock) {
                                if (running.get() && activeNotifGen == myNotifGen) {
                                    updateNotification(title, body)
                                }
                            }
                            if (phase == "connected" && interactive) {
                                lastSpeedUpdateMs = nowMs
                            }
                            lastLang = lang
                            if (phaseChanged) {
                                lastPhase = phase
                                requestTileRefresh(this)
                            }
                        }
                    }
                    if (!running.get() || !isActiveNotif(myNotifGen)) {
                        break
                    }
                    try {
                        Thread.sleep(if (interactive) NOTIF_POLL_ACTIVE_MS else NOTIF_POLL_IDLE_MS)
                    } catch (_: InterruptedException) {
                        break
                    }
                }
            } finally {
                synchronized(lifecycleLock) {
                    if (activeNotifGen == myNotifGen) {
                        notifThread = null
                        activeNotifGen = 0L
                    }
                }
            }
        }, "sepehr-notif-loop-$myNotifGen").apply { start() }
    }

    private fun establishTunnel(mtu: Int, myWorkerGen: Long): Pair<Int, String> {
        // A held interface (reconnect) stays open until the new one replaces it: closing it first
        // would let traffic out around the VPN.
        if (destroyed || revoked || !isActiveWorker(myWorkerGen)) {
            closeTunInterface()
            return Pair(-1, "VPN service stopping")
        }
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
                val cm = getSystemService(ConnectivityManager::class.java)
                val net = lastPhysicalNet ?: cm?.activeNetwork
                val caps = net?.let { n -> runCatching { cm?.getNetworkCapabilities(n) }.getOrNull() }
                val metered = if (caps != null) {
                    !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
                } else {
                    isUnderlyingMetered
                }
                isUnderlyingMetered = metered
                builder.setMetered(metered)
            }

            val openIntent = PendingIntent.getActivity(
                this,
                0,
                Intent(this, MainActivity::class.java),
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )
            builder.setConfigureIntent(openIntent)

            val lanCidrs = listOf(
                "10.0.0.0/8",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "169.254.0.0/16"
            )
            val userExcludes = ArrayList<String>()
            val userCidrs = settings.optJSONArray("split_bypass_cidrs")
            if (userCidrs != null) {
                val limit = minOf(userCidrs.length(), 128)
                for (i in 0 until limit) {
                    val c = userCidrs.optString(i).trim()
                    if (c.isNotEmpty() && !overlapsVirtualDns(c)) {
                        userExcludes.add(c)
                    }
                }
            }
            val allExcludes = lanCidrs + userExcludes

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                builder.addRoute(IpPrefix(InetAddress.getByName("0.0.0.0"), 0))
                for (cidr in allExcludes) {
                    excludeCidr(builder, cidr)
                }
            } else {
                val includeRoutes = excludeCidrsToIncludeRoutes(allExcludes)
                for ((ip, prefix) in includeRoutes) {
                    runCatching { builder.addRoute(ip, prefix) }
                        .onFailure { e -> Log.w(TAG, "addRoute($ip/$prefix) failed: ${e.message}") }
                }
            }

            val splitMode = settings.optString("split_bypass_mode", "exclude")
                .trim()
                .lowercase(Locale.ROOT)
            val splitPkgs = settings.optJSONArray("split_bypass_packages")

            if (splitMode == "include") {
                var added = 0
                if (splitPkgs != null) {
                    for (i in 0 until splitPkgs.length()) {
                        val pkg = splitPkgs.optString(i).trim()
                        if (pkg.isNotEmpty() && pkg != packageName) {
                            try {
                                builder.addAllowedApplication(pkg)
                                added++
                            } catch (_: PackageManager.NameNotFoundException) {
                            } catch (e: Throwable) {
                                Log.w(TAG, "addAllowedApplication($pkg) failed: ${e.message}")
                            }
                        }
                    }
                }
                if (added == 0) {
                    Log.w(TAG, "split_bypass_mode=include had no installed apps; excluding self to avoid loop")
                    runCatching { builder.addDisallowedApplication(packageName) }
                }
            } else {
                // Guarantee zero routing loop: all sockets opened by Sepehr bypass the VPN TUN.
                runCatching { builder.addDisallowedApplication(packageName) }
                if (splitPkgs != null) {
                    for (i in 0 until splitPkgs.length()) {
                        val pkg = splitPkgs.optString(i).trim()
                        if (pkg.isNotEmpty() && pkg != packageName) {
                            try {
                                builder.addDisallowedApplication(pkg)
                            } catch (_: PackageManager.NameNotFoundException) {
                            } catch (e: Throwable) {
                                Log.w(TAG, "addDisallowedApplication($pkg) failed: ${e.message}")
                            }
                        }
                    }
                }
            }

            if (destroyed || revoked || !isActiveWorker(myWorkerGen)) {
                return Pair(-1, "VPN service stopping")
            }
            val pfd = builder.establish()
                ?: return Pair(-1, "VpnService.Builder.establish() returned null")
            if (destroyed || revoked || !isActiveWorker(myWorkerGen)) {
                runCatching { pfd.close() }
                return Pair(-1, "VPN service stopped during establish")
            }
            val previous = synchronized(lifecycleLock) {
                val old = tunInterface
                tunInterface = pfd
                old
            }
            previous?.let { runCatching { it.close() } }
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
            .onFailure { e -> Log.w(TAG, "excludeRoute($cidr) failed: ${e.message}") }
    }

    private fun closeTunInterface() {
        val pfd = synchronized(lifecycleLock) {
            val cur = tunInterface
            tunInterface = null
            cur
        }
        if (pfd != null) {
            runCatching { pfd.close() }
        }
    }

    private fun registerNetworkCallback() {
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                val caps = runCatching { cm.getNetworkCapabilities(network) }.getOrNull() ?: return
                if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) return
                if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) return
                onValidatedPhysicalNetwork(network, caps)
            }

            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) return
                if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) return
                onValidatedPhysicalNetwork(network, caps)
            }

            override fun onLost(network: Network) {
                if (lastPhysicalNet != network) return
                val fallback = findOtherValidatedPhysicalNetwork(cm, network)
                if (fallback != null) {
                    val (fbNet, fbCaps) = fallback
                    onValidatedPhysicalNetwork(fbNet, fbCaps)
                } else {
                    lastPhysicalNet = null
                    lostAllNetworks = true
                    runCatching { setUnderlyingNetworks(null) }
                        .onFailure { e -> Log.w(TAG, "setUnderlyingNetworks(null) failed: ${e.message}") }
                    scheduleNetworkNotify("", true)
                }
            }
        }
        // Follow the one network that carries traffic (Sepehr is excluded from its own VPN).
        // Watching every network would flip between Wi-Fi and an idle mobile link on each
        // capability update and reconnect the tunnel every time.
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                val req = NetworkRequest.Builder()
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                    .build()
                cm.registerBestMatchingNetworkCallback(req, cb, netHandler)
            } else {
                cm.registerDefaultNetworkCallback(cb, netHandler)
            }
            netCallback = cb
        } catch (e: Throwable) {
            Log.w(TAG, "registerNetworkCallback failed", e)
            netCallback = null
        }
    }

    private fun onValidatedPhysicalNetwork(network: Network, caps: NetworkCapabilities) {
        val prev = lastPhysicalNet
        val metered = !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
        isUnderlyingMetered = metered
        if (prev != network) {
            lastPhysicalNet = network
            runCatching { setUnderlyingNetworks(arrayOf(network)) }
                .onFailure { e -> Log.w(TAG, "setUnderlyingNetworks failed: ${e.message}") }
        }
        val key = networkKeyFromCaps(network, caps)
        // also after a total loss, so a waiting reconnect retries at once
        val switched = (prev != null && prev != network) || lostAllNetworks
        lostAllNetworks = false
        if (switched || key != lastNotifiedNetKey) {
            scheduleNetworkNotify(key, switched)
        }
    }

    private fun scheduleNetworkNotify(key: String, signalChange: Boolean) {
        pendingNetNotify?.let { netHandler.removeCallbacks(it) }
        // a capability update right after a switch must not debounce the switch away
        pendingSignalChange = pendingSignalChange || signalChange
        val r = Runnable {
            if (destroyed || !wantRunning) return@Runnable
            val signal = pendingSignalChange
            pendingSignalChange = false
            if (signal || key != lastNotifiedNetKey) {
                lastNotifiedNetKey = key
                NativeCore.notifyNetworkChanged(key, signal)
            }
        }
        pendingNetNotify = r
        netHandler.postDelayed(r, NET_DEBOUNCE_MS)
    }

    @Suppress("DEPRECATION")
    private fun findOtherValidatedPhysicalNetwork(
        cm: ConnectivityManager,
        excluded: Network
    ): Pair<Network, NetworkCapabilities>? {
        val nets = runCatching { cm.allNetworks }.getOrNull() ?: return null
        for (n in nets) {
            if (n == excluded) continue
            val caps = runCatching { cm.getNetworkCapabilities(n) }.getOrNull() ?: continue
            if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
            ) {
                return n to caps
            }
        }
        return null
    }

    private fun unregisterNetworkCallback() {
        pendingNetNotify?.let { netHandler.removeCallbacks(it) }
        pendingNetNotify = null
        pendingSignalChange = false
        lastPhysicalNet = null
        lostAllNetworks = false
        lastNotifiedNetKey = ""
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        val cb = netCallback
        netCallback = null
        if (cb != null) {
            runCatching { cm.unregisterNetworkCallback(cb) }
                .onFailure { e -> Log.w(TAG, "unregisterNetworkCallback failed: ${e.message}") }
        }
    }

    // The key names the network for the per-network tactic memory, so it must be the same each
    // time the phone joins that network again (a network handle never is).
    private fun networkKeyFromCaps(network: Network, caps: NetworkCapabilities?): String {
        if (caps?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true) {
            val operator = runCatching {
                var tm: TelephonyManager? = getSystemService(TelephonyManager::class.java)
                val sub = SubscriptionManager.getDefaultDataSubscriptionId()
                if (sub != SubscriptionManager.INVALID_SUBSCRIPTION_ID) {
                    tm = tm?.createForSubscriptionId(sub)
                }
                tm?.networkOperator
            }.getOrNull().orEmpty()
            return "cell:$operator"
        }
        val kind = when {
            caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true -> "wifi"
            caps?.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) == true -> "eth"
            else -> "net"
        }
        val link = runCatching {
            getSystemService(ConnectivityManager::class.java)?.getLinkProperties(network)
        }.getOrNull() ?: return kind
        // IPv4 only: IPv6 resolvers and routers change with the delegated prefix
        val gateways = link.routes.filter { it.isDefaultRoute }
            .mapNotNull { (it.gateway as? Inet4Address)?.hostAddress }
        val dns = link.dnsServers.filterIsInstance<Inet4Address>().mapNotNull { it.hostAddress }
        return "$kind:${gateways.sorted().joinToString(",")}|${dns.sorted().joinToString(",")}"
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
            .onFailure { e -> Log.w(TAG, "notify failed: ${e.message}") }
    }

    private fun initialConnectingTitle(): String =
        if (currentLanguage == "fa") "در حال اتصال…" else "Connecting…"

    private fun disconnectActionLabel(): String =
        if (currentLanguage == "fa") "قطع اتصال" else "Disconnect"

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

    private fun formatNotifBody(st: JSONObject, phase: String, interactive: Boolean): String {
        if (phase != "connected") {
            return st.optString("message", "")
        }
        if (!interactive) {
            return ""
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

    private fun readLanguageFast(): String {
        return runCatching {
            val res = JSONObject(NativeCore.getLang())
            val l = res.optJSONObject("data")?.optString("lang", "").orEmpty()
            if (l == "fa" || l == "en") l else "fa"
        }.getOrDefault("fa")
    }

    private fun stopVpn(targetGen: Long) {
        runCatching {
            controlExecutor.execute {
                NativeCore.stopSession()
                synchronized(lifecycleLock) {
                    if (!wantRunning && generation.get() == targetGen) {
                        stopSelfSafeLocked(targetGen)
                    }
                }
            }
        }
    }

    private fun stopSelfSafeLocked(expectedGen: Long) {
        if (generation.get() != expectedGen) return
        running.set(false)
        activeWorkerGen = 0L
        activeNotifGen = 0L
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
        revoked = true
        val targetGen = synchronized(lifecycleLock) {
            wantRunning = false
            activeWorkerGen = 0L
            activeNotifGen = 0L
            generation.incrementAndGet()
        }
        // Immediately wake any blocked awaitTunEvent/request_up outside controlExecutor.
        NativeCore.cancelTunWait()
        runCatching {
            controlExecutor.execute {
                NativeCore.onVpnRevoked()
                synchronized(lifecycleLock) {
                    if (!wantRunning && generation.get() == targetGen) {
                        stopSelfSafeLocked(targetGen)
                    }
                }
            }
        }
        super.onRevoke()
    }

    override fun onDestroy() {
        destroyed = true
        // Immediately wake any blocked awaitTunEvent/request_up outside controlExecutor.
        NativeCore.cancelTunWait()
        val needStop = synchronized(lifecycleLock) {
            val prevWant = wantRunning
            wantRunning = false
            activeWorkerGen = 0L
            activeNotifGen = 0L
            generation.incrementAndGet()
            running.set(false)
            notifThread?.interrupt()
            notifThread = null
            retiringWorker = workerThread
            workerThread = null
            unregisterNetworkCallback()
            closeTunInterface()
            prevWant
        }
        if (activeInstance === this) {
            activeInstance = null
        }
        if (needStop) {
            runCatching { controlExecutor.execute { NativeCore.stopSession() } }
        }
        super.onDestroy()
    }

    companion object {
        private const val TAG = "SepehrVpn"
        const val ACTION_START = "org.sepehr.app.vpn.START"
        const val ACTION_RESTART = "org.sepehr.app.vpn.RESTART"
        const val ACTION_STOP = "org.sepehr.app.vpn.STOP"
        private const val NOTIF_ID = 1001
        private const val NOTIF_POLL_ACTIVE_MS = 1500L
        private const val NOTIF_POLL_IDLE_MS = 5000L
        private const val SPEED_UPDATE_INTERVAL_MS = 4000L
        private const val NET_DEBOUNCE_MS = 400L
        private const val PREFS_NAME = "sepehr_vpn_state"
        private const val KEY_ALWAYS_ON = "always_on"
        private const val KEY_LOCKDOWN = "lockdown"

        // Process-wide, like the native core: a stop queued by a destroyed instance must run
        // before (never after) the start of the next one.
        private val controlExecutor: ExecutorService = Executors.newSingleThreadExecutor { r ->
            Thread(r, "sepehr-vpn-ctrl")
        }

        @Volatile
        private var retiringWorker: Thread? = null

        /** (always-on, lockdown) as last seen by the service, or null below Android 10. */
        fun alwaysOnState(context: Context): Pair<Boolean, Boolean>? {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return null
            activeInstance?.takeIf { !it.destroyed }?.let { s ->
                runCatching { return s.isAlwaysOn to s.isLockdownEnabled }
            }
            val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            if (!prefs.contains(KEY_ALWAYS_ON)) return null
            return prefs.getBoolean(KEY_ALWAYS_ON, false) to prefs.getBoolean(KEY_LOCKDOWN, false)
        }

        @Volatile
        private var activeInstance: SepehrVpnService? = null

        fun isServiceActive(): Boolean =
            activeInstance?.let { !it.destroyed && !it.revoked && it.wantRunning } == true

        fun start(context: Context, @Suppress("UNUSED_PARAMETER") settingsJson: String? = null) {
            val i = Intent(context, SepehrVpnService::class.java).setAction(ACTION_START)
            ContextCompat.startForegroundService(context, i)
        }

        // Always through onStartCommand: an instance that already called stopSelf() would
        // otherwise be destroyed right after a direct restart, dropping it.
        fun restart(context: Context) {
            val i = Intent(context, SepehrVpnService::class.java).setAction(ACTION_RESTART)
            ContextCompat.startForegroundService(context, i)
        }

        fun stop(context: Context) {
            val inst = activeInstance
            if (inst != null && !inst.destroyed) {
                inst.requestStop()
                return
            }
            val i = Intent(context, SepehrVpnService::class.java).setAction(ACTION_STOP)
            runCatching { context.startService(i) }
                .onFailure { e -> Log.w(TAG, "stop startService failed: ${e.message}") }
        }

        fun requestTileRefresh(context: Context) {
            runCatching {
                TileService.requestListeningState(
                    context,
                    ComponentName(context, SepehrTileService::class.java)
                )
            }
        }

        internal fun parseIpv4Cidr(cidr: String): LongRange? {
            val s = cidr.trim()
            if (s.isEmpty()) return null
            val parts = s.split('/', limit = 2)
            val prefix = if (parts.size == 2) parts[1].toIntOrNull() ?: return null else 32
            if (prefix !in 0..32) return null
            val octets = parts[0].split('.')
            if (octets.size != 4) return null
            var ip = 0L
            for (o in octets) {
                val n = o.toLongOrNull() ?: return null
                if (n !in 0..255) return null
                ip = (ip shl 8) or n
            }
            val mask = if (prefix == 0) 0L else (0xFFFF_FFFFL shl (32 - prefix)) and 0xFFFF_FFFFL
            val start = ip and mask
            val end = start or (mask.inv() and 0xFFFF_FFFFL)
            return start..end
        }

        internal fun rangeToCidrs(startIn: Long, endIn: Long): List<Pair<String, Int>> {
            val out = ArrayList<Pair<String, Int>>()
            var cur = startIn.coerceIn(0L, 0xFFFF_FFFFL)
            val end = endIn.coerceIn(0L, 0xFFFF_FFFFL)
            while (cur <= end) {
                val maxAlignBits = if (cur == 0L) 32 else java.lang.Long.numberOfTrailingZeros(cur)
                val remaining = end - cur + 1L
                val maxSizeBits = 63 - java.lang.Long.numberOfLeadingZeros(remaining)
                val bits = minOf(maxAlignBits, maxSizeBits)
                val prefix = 32 - bits
                val ip = "${(cur ushr 24) and 0xFF}.${(cur ushr 16) and 0xFF}.${(cur ushr 8) and 0xFF}.${cur and 0xFF}"
                out.add(ip to prefix)
                cur += 1L shl bits
            }
            return out
        }

        internal fun excludeCidrsToIncludeRoutes(excludes: List<String>): List<Pair<String, Int>> {
            val ranges = excludes.mapNotNull { parseIpv4Cidr(it) }
                .sortedWith(compareBy({ it.first }, { it.last }))
            if (ranges.isEmpty()) return listOf("0.0.0.0" to 0)
            val merged = ArrayList<LongRange>(ranges.size)
            for (r in ranges) {
                val last = merged.lastOrNull()
                if (last == null || r.first > last.last + 1L) {
                    merged.add(r)
                } else if (r.last > last.last) {
                    merged[merged.lastIndex] = last.first..r.last
                }
            }
            val out = ArrayList<Pair<String, Int>>()
            var cursor = 0L
            val maxIp = 0xFFFF_FFFFL
            for (ex in merged) {
                if (ex.first > cursor) {
                    out.addAll(rangeToCidrs(cursor, ex.first - 1L))
                }
                if (ex.last >= maxIp) {
                    cursor = maxIp + 1L
                    break
                }
                cursor = ex.last + 1L
            }
            if (cursor <= maxIp) {
                out.addAll(rangeToCidrs(cursor, maxIp))
            }
            return out
        }

        internal fun overlapsVirtualDns(cidr: String): Boolean {
            val range = parseIpv4Cidr(cidr) ?: return true
            val dnsStart = 0xC612_0000L // 198.18.0.0
            val dnsEnd = 0xC613_FFFFL   // 198.19.255.255
            return range.first <= dnsEnd && range.last >= dnsStart
        }
    }
}
