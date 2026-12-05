package org.sepehr.app

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.net.VpnService
import android.os.Build
import android.os.Bundle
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

    private val vpnConsentLauncher =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            val cb = pendingVpnCallback
            val settings = pendingSettingsJson
            pendingVpnCallback = null
            pendingSettingsJson = null
            if (result.resultCode == Activity.RESULT_OK) {
                SepehrVpnService.start(this, settings)
                cb?.invoke(true, null)
            } else {
                cb?.invoke(false, "VPN permission was refused by user")
            }
        }

    private val notifPermLauncher =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
            val cb = pendingNotifCallback
            pendingNotifCallback = null
            cb?.invoke(granted)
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
                WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.ime()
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
        requestInitialNotificationsIfNeeded()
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
            SepehrVpnService.start(this, settingsJson)
            callback(true, null)
        } else {
            pendingSettingsJson = settingsJson
            pendingVpnCallback = callback
            vpnConsentLauncher.launch(intent)
        }
    }

    fun requestNotificationPermissionIfNeeded(callback: (Boolean) -> Unit) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
            callback(true)
            return
        }
        val granted = ContextCompat.checkSelfPermission(
            this,
            Manifest.permission.POST_NOTIFICATIONS
        ) == PackageManager.PERMISSION_GRANTED
        if (granted) {
            callback(true)
        } else {
            pendingNotifCallback = callback
            notifPermLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
    }

    private fun requestInitialNotificationsIfNeeded() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                this,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                notifPermLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
    }

    override fun onDestroy() {
        bridge.shutdown()
        webView.removeJavascriptInterface("__SEPEHR_ANDROID_NATIVE__")
        webView.destroy()
        super.onDestroy()
    }
}
