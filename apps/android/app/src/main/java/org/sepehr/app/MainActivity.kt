package org.sepehr.app

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.PowerManager
import android.provider.Settings
import android.view.ViewGroup
import android.webkit.RenderProcessGoneDetail
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.FrameLayout
import androidx.activity.OnBackPressedCallback
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.app.ActivityCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import androidx.core.content.pm.PackageInfoCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.view.WindowInsetsControllerCompat
import androidx.webkit.WebViewAssetLoader
import org.json.JSONObject
import org.sepehr.app.ui.AppBridge
import org.sepehr.app.vpn.SepehrVpnService
import java.io.ByteArrayInputStream

class MainActivity : AppCompatActivity() {
    private lateinit var rootLayout: FrameLayout
    private lateinit var webView: WebView
    private lateinit var bridge: AppBridge
    private var rendererGone = false

    private var pendingVpnAction: String? = null
    private var pendingVpnCallback: ((Boolean, String?) -> Unit)? = null
    private var pendingNotifCallback: ((Boolean) -> Unit)? = null

    private val vpnConsentLauncher =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            val cb = pendingVpnCallback
            val action = pendingVpnAction
            pendingVpnCallback = null
            pendingVpnAction = null
            val granted = result.resultCode == Activity.RESULT_OK || VpnService.prepare(this) == null
            if (granted) {
                when (action) {
                    ACTION_PREPARE_ONLY -> cb?.invoke(true, null)
                    ACTION_RESTART_VPN -> {
                        val started = runCatching { SepehrVpnService.restart(this) }
                        if (started.isSuccess) {
                            cb?.invoke(true, null)
                        } else {
                            cb?.invoke(false, started.exceptionOrNull()?.message ?: "Failed to restart VPN service")
                        }
                    }
                    else -> {
                        val started = runCatching { SepehrVpnService.start(this) }
                        if (started.isSuccess) {
                            cb?.invoke(true, null)
                        } else {
                            cb?.invoke(false, started.exceptionOrNull()?.message ?: "Failed to start VPN service")
                        }
                    }
                }
            } else {
                cb?.invoke(false, "VPN permission was refused by user")
            }
            notifyWebViewResume()
        }

    private val notifPermLauncher =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
            val cb = pendingNotifCallback
            pendingNotifCallback = null
            val allowed = granted && isNotificationAllowed(this)
            cb?.invoke(allowed)
            notifyWebViewResume()
        }

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        WindowCompat.setDecorFitsSystemWindows(window, false)

        rootLayout = FrameLayout(this).apply {
            setBackgroundColor(Color.parseColor("#0A0D14"))
            layoutParams = ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
            )
        }

        ViewCompat.setOnApplyWindowInsetsListener(rootLayout) { v, insets ->
            val bars = insets.getInsets(
                WindowInsetsCompat.Type.systemBars() or
                    WindowInsetsCompat.Type.displayCutout() or
                    WindowInsetsCompat.Type.ime()
            )
            v.setPadding(bars.left, bars.top, bars.right, bars.bottom)
            insets
        }

        webView = WebView(this).apply {
            setBackgroundColor(Color.TRANSPARENT)
            overScrollMode = WebView.OVER_SCROLL_NEVER
            isVerticalScrollBarEnabled = false
            isHorizontalScrollBarEnabled = false
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT
            )
            settings.apply {
                javaScriptEnabled = true
                domStorageEnabled = false
                allowFileAccess = false
                allowContentAccess = false
                mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
                setSupportZoom(false)
                builtInZoomControls = false
                displayZoomControls = false
            }
        }

        val assetLoader = WebViewAssetLoader.Builder()
            .addPathHandler("/assets/", WebViewAssetLoader.AssetsPathHandler(this))
            .build()

        webView.webViewClient = object : WebViewClient() {
            override fun shouldInterceptRequest(
                view: WebView,
                request: WebResourceRequest
            ): WebResourceResponse? {
                val local = assetLoader.shouldInterceptRequest(request.url)
                if (local != null) return local
                // The UI is fully bundled: nothing from the network may load into the bridged
                // WebView. `data:` URLs (the CAPTCHA images) also come through here.
                val scheme = request.url.scheme
                if (scheme != "http" && scheme != "https") return null
                return WebResourceResponse("text/plain", "utf-8", ByteArrayInputStream(ByteArray(0)))
            }

            override fun shouldOverrideUrlLoading(
                view: WebView,
                request: WebResourceRequest
            ): Boolean {
                val host = request.url.host
                if (host == "appassets.androidplatform.net") {
                    return false
                }
                if (request.url.scheme == "https" || request.url.scheme == "http") {
                    runCatching {
                        startActivity(Intent(Intent.ACTION_VIEW, request.url))
                    }
                }
                return true
            }

            // Without this the system kills the whole process (and with it the VPN
            // service) when it reclaims the WebView renderer in the background.
            override fun onRenderProcessGone(
                view: WebView,
                detail: RenderProcessGoneDetail
            ): Boolean {
                rendererGone = true
                bridge.shutdown()
                rootLayout.removeView(view)
                view.destroy()
                recreate()
                return true
            }
        }

        bridge = AppBridge(this, webView)
        webView.addJavascriptInterface(bridge, "__SEPEHR_ANDROID_NATIVE__")
        rootLayout.addView(webView)
        setContentView(rootLayout)

        applySystemBarsTheme(false)
        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                if (rendererGone) return
                webView.evaluateJavascript(
                    "window.__onAndroidBack ? window.__onAndroidBack() : false"
                ) { res ->
                    if (res != "true") {
                        moveTaskToBack(true)
                    }
                }
            }
        })

        webView.loadUrl("https://appassets.androidplatform.net/assets/ui/index.html")
    }

    override fun onResume() {
        super.onResume()
        notifyWebViewResume()
    }

    private fun notifyWebViewResume() {
        if (isDestroyed || isFinishing || rendererGone || !::webView.isInitialized) return
        webView.post {
            if (!isDestroyed && !isFinishing) {
                webView.evaluateJavascript(
                    "window.__onAndroidResume && window.__onAndroidResume();",
                    null
                )
            }
        }
    }

    fun applySystemBarsTheme(light: Boolean) {
        val bg = if (light) Color.parseColor("#F6F3EC") else Color.parseColor("#0A0D14")
        rootLayout.setBackgroundColor(bg)
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.VANILLA_ICE_CREAM) {
            @Suppress("DEPRECATION")
            window.statusBarColor = bg
            @Suppress("DEPRECATION")
            window.navigationBarColor = bg
        }
        val controller = WindowInsetsControllerCompat(window, window.decorView)
        controller.isAppearanceLightStatusBars = light
        controller.isAppearanceLightNavigationBars = light
    }

    fun ensureVpnAndStart(callback: (Boolean, String?) -> Unit) {
        launchVpnAction(ACTION_START_VPN, callback)
    }

    fun ensureVpnAndRestart(callback: (Boolean, String?) -> Unit) {
        launchVpnAction(ACTION_RESTART_VPN, callback)
    }

    private fun launchVpnAction(action: String, callback: (Boolean, String?) -> Unit) {
        val intent = VpnService.prepare(this)
        if (intent == null) {
            val started = runCatching {
                when (action) {
                    ACTION_PREPARE_ONLY -> Unit
                    ACTION_RESTART_VPN -> SepehrVpnService.restart(this)
                    else -> SepehrVpnService.start(this)
                }
            }
            if (started.isSuccess) {
                callback(true, null)
            } else {
                callback(false, started.exceptionOrNull()?.message ?: "Failed to start VPN service")
            }
            notifyWebViewResume()
        } else {
            if (pendingVpnCallback != null) {
                callback(false, "VPN permission dialog is already open")
                return
            }
            pendingVpnAction = action
            pendingVpnCallback = callback
            val launched = runCatching { vpnConsentLauncher.launch(intent) }
            if (launched.isFailure) {
                pendingVpnAction = null
                pendingVpnCallback = null
                callback(
                    false,
                    launched.exceptionOrNull()?.message ?: "Unable to open VPN permission dialog"
                )
            }
        }
    }

    fun requestVpnPermissionOnly(callback: (Boolean, String?) -> Unit) {
        launchVpnAction(ACTION_PREPARE_ONLY, callback)
    }

    fun requestNotificationPermissionIfNeeded(callback: (Boolean) -> Unit) {
        if (pendingNotifCallback != null) {
            callback(isNotificationAllowed(this))
            return
        }
        if (isNotificationAllowed(this)) {
            callback(true)
            return
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val permGranted = ContextCompat.checkSelfPermission(
                this,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
            if (permGranted) {
                if (isNotificationChannelMuted(this)) {
                    openChannelNotificationSettings()
                } else {
                    openAppNotificationSettings()
                }
                callback(false)
                return
            }
            val prefs = getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            val asked = prefs.getBoolean(KEY_ASKED_NOTIF_PERM, false)
            val shouldRationale = ActivityCompat.shouldShowRequestPermissionRationale(
                this,
                Manifest.permission.POST_NOTIFICATIONS
            )
            if (!asked || shouldRationale) {
                prefs.edit().putBoolean(KEY_ASKED_NOTIF_PERM, true).apply()
                pendingNotifCallback = callback
                val launched = runCatching {
                    notifPermLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                }
                if (launched.isFailure) {
                    pendingNotifCallback = null
                    openAppNotificationSettings()
                    callback(isNotificationAllowed(this))
                }
            } else {
                openAppNotificationSettings()
                callback(false)
            }
        } else {
            if (isNotificationChannelMuted(this)) {
                openChannelNotificationSettings()
            } else {
                openAppNotificationSettings()
            }
            callback(false)
        }
    }

    private fun openChannelNotificationSettings() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channelIntent = Intent(Settings.ACTION_CHANNEL_NOTIFICATION_SETTINGS).apply {
                putExtra(Settings.EXTRA_APP_PACKAGE, packageName)
                putExtra(Settings.EXTRA_CHANNEL_ID, SepehrApp.CHANNEL_VPN)
            }
            if (runCatching { startActivity(channelIntent) }.isSuccess) {
                return
            }
        }
        openAppNotificationSettings()
    }

    private fun openAppNotificationSettings() {
        val appNotifIntent = Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).apply {
            putExtra(Settings.EXTRA_APP_PACKAGE, packageName)
        }
        if (runCatching { startActivity(appNotifIntent) }.isFailure) {
            val detailsIntent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
                data = Uri.fromParts("package", packageName, null)
            }
            runCatching { startActivity(detailsIntent) }
        }
    }

    fun openBatterySettings() {
        val reqIntent = Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS).apply {
            data = Uri.fromParts("package", packageName, null)
        }
        if (runCatching { startActivity(reqIntent) }.isSuccess) return
        val listIntent = Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)
        if (runCatching { startActivity(listIntent) }.isSuccess) return
        val detailsIntent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
            data = Uri.fromParts("package", packageName, null)
        }
        runCatching { startActivity(detailsIntent) }
    }

    fun shareText(title: String, text: String) {
        val send = Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            if (title.isNotBlank()) putExtra(Intent.EXTRA_SUBJECT, title)
            putExtra(Intent.EXTRA_TEXT, text)
        }
        val chooserTitle = title.ifBlank { getString(R.string.share_chooser_title) }
        runCatching { startActivity(Intent.createChooser(send, chooserTitle)) }
    }

    fun openAllowedUrl(url: String): Boolean {
        if (!isAllowedSepehrUrl(url)) return false
        return runCatching {
            startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
        }.isSuccess
    }

    override fun onDestroy() {
        pendingVpnCallback = null
        pendingVpnAction = null
        pendingNotifCallback = null
        if (!rendererGone) {
            webView.removeJavascriptInterface("__SEPEHR_ANDROID_NATIVE__")
            bridge.shutdown()
            webView.destroy()
        }
        super.onDestroy()
    }

    companion object {
        private const val PREFS_NAME = "sepehr_prefs"
        private const val KEY_ASKED_NOTIF_PERM = "asked_notif_perm"
        private const val ACTION_PREPARE_ONLY = "prepare_only"
        private const val ACTION_START_VPN = "start_vpn"
        private const val ACTION_RESTART_VPN = "restart_vpn"
        const val ALLOWED_REPO_URL = "https://github.com/w15800974-debug/sepehr"

        fun isAllowedSepehrUrl(url: String): Boolean {
            val trimmed = url.trim()
            if (trimmed != ALLOWED_REPO_URL && !trimmed.startsWith("$ALLOWED_REPO_URL/")) {
                return false
            }
            val uri = runCatching { Uri.parse(trimmed) }.getOrNull() ?: return false
            return uri.scheme == "https" &&
                uri.host.equals("github.com", ignoreCase = true) &&
                uri.userInfo == null
        }

        fun isNotificationChannelMuted(context: Context): Boolean {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return false
            val nm = context.getSystemService(NotificationManager::class.java) ?: return false
            val ch = nm.getNotificationChannel(SepehrApp.CHANNEL_VPN) ?: return false
            return ch.importance == NotificationManager.IMPORTANCE_NONE
        }

        fun isNotificationAllowed(context: Context): Boolean {
            if (!NotificationManagerCompat.from(context).areNotificationsEnabled()) {
                return false
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                val granted = ContextCompat.checkSelfPermission(
                    context,
                    Manifest.permission.POST_NOTIFICATIONS
                ) == PackageManager.PERMISSION_GRANTED
                if (!granted) return false
            }
            return !isNotificationChannelMuted(context)
        }

        fun getPrivateDnsMode(context: Context): String {
            return runCatching {
                Settings.Global.getString(context.contentResolver, "private_dns_mode").orEmpty()
            }.getOrDefault("")
        }

        fun getAppVersionInfo(context: Context): Pair<String, Long> {
            return runCatching {
                val info = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    context.packageManager.getPackageInfo(
                        context.packageName,
                        PackageManager.PackageInfoFlags.of(0L)
                    )
                } else {
                    @Suppress("DEPRECATION")
                    context.packageManager.getPackageInfo(context.packageName, 0)
                }
                val name = info.versionName.orEmpty().ifBlank { "0.0.0" }
                val code = PackageInfoCompat.getLongVersionCode(info)
                name to code
            }.getOrDefault("0.0.0" to 0L)
        }

        fun getSystemStatusJson(context: Context): JSONObject {
            val notifAllowed = isNotificationAllowed(context)
            val channelMuted = isNotificationChannelMuted(context)
            val batteryIgnored = runCatching {
                val pm = context.getSystemService(PowerManager::class.java)
                pm?.isIgnoringBatteryOptimizations(context.packageName) ?: false
            }.getOrDefault(false)
            val vpnState = SepehrVpnService.alwaysOnState(context)
            val alwaysOn = vpnState?.first ?: runCatching {
                val app = Settings.Secure.getString(context.contentResolver, "always_on_vpn_app")
                app == context.packageName
            }.getOrDefault(false)
            val lockdown = vpnState?.second ?: (alwaysOn && runCatching {
                Settings.Secure.getInt(context.contentResolver, "always_on_vpn_lockdown", 0) != 0
            }.getOrDefault(false))
            val privateDns = getPrivateDnsMode(context)
            val abi = Build.SUPPORTED_ABIS.firstOrNull().orEmpty()
            val (verName, verCode) = getAppVersionInfo(context)
            return JSONObject()
                .put("notif_allowed", notifAllowed)
                .put("notif_channel_muted", channelMuted)
                .put("battery_opt_ignored", batteryIgnored)
                .put("always_on_vpn", alwaysOn)
                .put("lockdown_vpn", lockdown)
                .put("private_dns_mode", privateDns)
                .put("sdk_int", Build.VERSION.SDK_INT)
                .put("abi", abi)
                .put("version_name", verName)
                .put("version_code", verCode)
        }
    }
}
