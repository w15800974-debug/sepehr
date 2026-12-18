package org.sepehr.app

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.SystemClock
import android.provider.Settings
import android.view.ViewGroup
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
import androidx.core.view.ViewCompat
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.view.WindowInsetsControllerCompat
import androidx.webkit.WebViewAssetLoader
import org.sepehr.app.ui.AppBridge
import org.sepehr.app.vpn.SepehrVpnService

class MainActivity : AppCompatActivity() {
    private lateinit var rootLayout: FrameLayout
    private lateinit var webView: WebView
    private lateinit var bridge: AppBridge

    private var pendingSettingsJson: String? = null
    private var pendingVpnCallback: ((Boolean, String?) -> Unit)? = null
    private var pendingNotifCallback: ((Boolean) -> Unit)? = null
    private var notifLaunchAtMs: Long = 0L

    private val vpnConsentLauncher =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            val cb = pendingVpnCallback
            val settings = pendingSettingsJson
            pendingVpnCallback = null
            pendingSettingsJson = null
            val granted = result.resultCode == Activity.RESULT_OK || VpnService.prepare(this) == null
            if (granted) {
                if (settings == PREPARE_ONLY_SENTINEL) {
                    cb?.invoke(true, null)
                } else {
                    val started = runCatching { SepehrVpnService.start(this, settings) }
                    if (started.isSuccess) {
                        cb?.invoke(true, null)
                    } else {
                        cb?.invoke(false, started.exceptionOrNull()?.message ?: "Failed to start VPN service")
                    }
                }
            } else {
                cb?.invoke(false, "VPN permission was refused by user")
            }
            notifyWebViewResume()
        }

    private val notifPermLauncher =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
            val elapsedMs = SystemClock.elapsedRealtime() - notifLaunchAtMs
            val cb = pendingNotifCallback
            pendingNotifCallback = null
            val allowed = granted && isNotificationAllowed(this)
            if (!allowed && elapsedMs < 350L) {
                openAppNotificationSettings()
            }
            cb?.invoke(allowed)
            notifyWebViewResume()
        }

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        WindowCompat.setDecorFitsSystemWindows(window, false)

        rootLayout = FrameLayout(this).apply {
            setBackgroundColor(Color.parseColor("#070A10"))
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
                return assetLoader.shouldInterceptRequest(request.url)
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
        }

        bridge = AppBridge(this, webView)
        webView.addJavascriptInterface(bridge, "__SEPEHR_ANDROID_NATIVE__")
        rootLayout.addView(webView)
        setContentView(rootLayout)

        applySystemBarsTheme(false)
        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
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
        if (isDestroyed || isFinishing || !::webView.isInitialized) return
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
        val bg = if (light) Color.parseColor("#EDF2F8") else Color.parseColor("#070A10")
        rootLayout.setBackgroundColor(bg)
        window.statusBarColor = bg
        window.navigationBarColor = bg
        val controller = WindowInsetsControllerCompat(window, window.decorView)
        controller.isAppearanceLightStatusBars = light
        controller.isAppearanceLightNavigationBars = light
    }

    fun ensureVpnAndStart(settingsJson: String, callback: (Boolean, String?) -> Unit) {
        val intent = VpnService.prepare(this)
        if (intent == null) {
            val started = runCatching { SepehrVpnService.start(this, settingsJson) }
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
            pendingSettingsJson = settingsJson
            pendingVpnCallback = callback
            val launched = runCatching { vpnConsentLauncher.launch(intent) }
            if (launched.isFailure) {
                pendingSettingsJson = null
                pendingVpnCallback = null
                callback(
                    false,
                    launched.exceptionOrNull()?.message ?: "Unable to open VPN permission dialog"
                )
            }
        }
    }

    fun requestVpnPermissionOnly(callback: (Boolean, String?) -> Unit) {
        val intent = VpnService.prepare(this)
        if (intent == null) {
            callback(true, null)
            notifyWebViewResume()
            return
        }
        if (pendingVpnCallback != null) {
            callback(false, "VPN permission dialog is already open")
            return
        }
        pendingSettingsJson = PREPARE_ONLY_SENTINEL
        pendingVpnCallback = callback
        val launched = runCatching { vpnConsentLauncher.launch(intent) }
        if (launched.isFailure) {
            pendingSettingsJson = null
            pendingVpnCallback = null
            callback(
                false,
                launched.exceptionOrNull()?.message ?: "Unable to open VPN permission dialog"
            )
        }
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
                openAppNotificationSettings()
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
                notifLaunchAtMs = SystemClock.elapsedRealtime()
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
            openAppNotificationSettings()
            callback(false)
        }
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

    override fun onDestroy() {
        pendingVpnCallback = null
        pendingSettingsJson = null
        pendingNotifCallback = null
        bridge.shutdown()
        webView.removeJavascriptInterface("__SEPEHR_ANDROID_NATIVE__")
        webView.destroy()
        super.onDestroy()
    }

    companion object {
        private const val PREFS_NAME = "sepehr_prefs"
        private const val KEY_ASKED_NOTIF_PERM = "asked_notif_perm"
        private const val PREPARE_ONLY_SENTINEL = "__SEPEHR_PREPARE_ONLY__"

        fun isNotificationAllowed(context: Context): Boolean {
            if (!NotificationManagerCompat.from(context).areNotificationsEnabled()) {
                return false
            }
            return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                ContextCompat.checkSelfPermission(
                    context,
                    Manifest.permission.POST_NOTIFICATIONS
                ) == PackageManager.PERMISSION_GRANTED
            } else {
                true
            }
        }
    }
}
