package org.sepehr.app.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.provider.Settings
import android.webkit.JavascriptInterface
import android.webkit.WebView
import org.json.JSONObject
import org.sepehr.app.InstalledApps
import org.sepehr.app.MainActivity
import org.sepehr.app.NativeCore
import org.sepehr.app.vpn.SepehrVpnService
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

class AppBridge(
    private val activity: MainActivity,
    private val webView: WebView
) {
    private val pool: ExecutorService = Executors.newCachedThreadPool()
    @Volatile
    private var destroyed: Boolean = false

    @JavascriptInterface
    fun postMessage(callId: String, cmd: String, argsJson: String) {
        pool.execute {
            val args = runCatching {
                if (argsJson.isBlank()) JSONObject() else JSONObject(argsJson)
            }.getOrDefault(JSONObject())

            try {
                when (cmd) {
                    "connect" -> {
                        val settingsObj = args.optJSONObject("settings") ?: JSONObject()
                        val rawSettings = settingsObj.toString()
                        val saveRes = JSONObject(NativeCore.saveSettings(rawSettings))
                        if (!saveRes.optBoolean("ok", false)) {
                            reply(callId, false, null, saveRes.optString("error", "save failed"))
                            return@execute
                        }
                        activity.runOnUiThread {
                            activity.ensureVpnAndStart(rawSettings) { ok, err ->
                                if (ok) {
                                    reply(callId, true, JSONObject().put("started", true), null)
                                } else {
                                    reply(callId, false, null, err ?: "VPN consent cancelled")
                                }
                            }
                        }
                        return@execute
                    }
                    "disconnect" -> {
                        SepehrVpnService.stop(activity)
                        reply(callId, true, JSONObject().put("stopped", true), null)
                        return@execute
                    }
                    "get_installed_apps" -> {
                        val list = InstalledApps.listJson(activity)
                        reply(callId, true, list, null)
                        return@execute
                    }
                    "open_vpn_settings" -> {
                        activity.runOnUiThread {
                            runCatching {
                                activity.startActivity(Intent(Settings.ACTION_VPN_SETTINGS))
                            }
                        }
                        reply(callId, true, JSONObject(), null)
                        return@execute
                    }
                    "copy_text" -> {
                        val text = args.optString("text", "")
                        activity.runOnUiThread {
                            val cm = activity.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                            cm?.setPrimaryClip(ClipData.newPlainText("Sepehr", text))
                        }
                        reply(callId, true, JSONObject().put("copied", true), null)
                        return@execute
                    }
                    "apply_theme" -> {
                        val theme = args.optString("theme", "dark")
                        activity.runOnUiThread {
                            activity.applySystemBarsTheme(theme == "light")
                        }
                        reply(callId, true, JSONObject(), null)
                        return@execute
                    }
                    "notif_status" -> {
                        val granted = MainActivity.isNotificationAllowed(activity)
                        val vpnReady = VpnService.prepare(activity) == null
                        reply(
                            callId,
                            true,
                            JSONObject()
                                .put("notifications", granted)
                                .put("vpn_ready", vpnReady)
                                .put("sdk", Build.VERSION.SDK_INT),
                            null
                        )
                        return@execute
                    }
                    "request_notif_perm" -> {
                        activity.runOnUiThread {
                            activity.requestNotificationPermissionIfNeeded { granted ->
                                reply(callId, true, JSONObject().put("granted", granted), null)
                            }
                        }
                        return@execute
                    }
                    "request_vpn_perm" -> {
                        activity.runOnUiThread {
                            activity.requestVpnPermissionOnly { ok, err ->
                                if (ok) {
                                    reply(callId, true, JSONObject().put("vpn_ready", true), null)
                                } else {
                                    reply(callId, false, null, err ?: "VPN consent cancelled")
                                }
                            }
                        }
                        return@execute
                    }
                }

                val rawResp = when (cmd) {
                    "bootstrap" -> NativeCore.bootstrapJson()
                    "status" -> NativeCore.getStatusJson()
                    "save_settings" -> NativeCore.saveSettings(
                        (args.optJSONObject("settings") ?: args).toString()
                    )
                    "set_mode_live" -> NativeCore.setModeLive(args.str("mode"))
                    "rotate_server" -> NativeCore.rotateServer()
                    "lan_info" -> NativeCore.lanInfo()
                    "test_domain_route" -> NativeCore.testDomainRoute(args.str("domain"))
                    "quick_ping_test" -> NativeCore.quickPingTest()
                    "run_diagnostics" -> NativeCore.runDiagnostics()
                    "logs" -> NativeCore.getLogs(args.optInt("limit", 300))
                    "reset_memory" -> NativeCore.resetMemory(args.optBoolean("warp", false))
                    "ws_status" -> NativeCore.wsStatus(args.optBoolean("refresh", false))
                    "ws_accounts" -> NativeCore.wsAccounts()
                    "ws_accounts_refresh" -> NativeCore.wsAccountsRefresh()
                    "ws_account_use" -> NativeCore.wsAccountUse(args.str("id"))
                    "ws_account_remove" -> NativeCore.wsAccountRemove(args.str("id"))
                    "ws_account_reveal" -> NativeCore.wsAccountReveal(args.str("id"))
                    "ws_login" -> NativeCore.wsLogin(
                        args.str("username"),
                        args.str("password"),
                        args.str("code"),
                        args.optBoolean("via_aether", false)
                    )
                    "ws_login_captcha" -> NativeCore.wsLoginCaptcha(
                        args.str("answer"),
                        (args.optJSONArray("trail_x") ?: args.optJSONArray("trailX"))?.toString().orEmpty(),
                        (args.optJSONArray("trail_y") ?: args.optJSONArray("trailY"))?.toString().orEmpty(),
                        args.str("code")
                    )
                    "ws_login_captcha_new" -> NativeCore.wsLoginCaptchaNew()
                    "ws_login_cancel" -> NativeCore.wsLoginCancel()
                    "ws_login_hash" -> NativeCore.wsLoginHash(
                        args.str("hash"),
                        args.optBoolean("via_aether", false)
                    )
                    "ws_signup" -> NativeCore.wsSignup(args.optBoolean("via_aether", false))
                    "ws_signup_captcha" -> NativeCore.wsSignupCaptcha(
                        args.str("answer"),
                        (args.optJSONArray("trail_x") ?: args.optJSONArray("trailX"))?.toString().orEmpty(),
                        (args.optJSONArray("trail_y") ?: args.optJSONArray("trailY"))?.toString().orEmpty()
                    )
                    "ws_signup_captcha_new" -> NativeCore.wsSignupCaptchaNew()
                    "ws_signup_cancel" -> NativeCore.wsSignupCancel()
                    "ws_logout" -> NativeCore.wsLogout()
                    "ws_locations" -> NativeCore.wsLocations(args.optBoolean("refresh", false))
                    else -> JSONObject()
                        .put("ok", false)
                        .put("error", "unknown command: $cmd")
                        .toString()
                }

                val parsed = JSONObject(rawResp)
                if (parsed.optBoolean("ok", false)) {
                    reply(callId, true, parsed.opt("data"), null)
                } else {
                    reply(callId, false, null, parsed.optString("error", "unknown error"))
                }
            } catch (e: Throwable) {
                reply(callId, false, null, e.message ?: e.javaClass.simpleName)
            }
        }
    }

    private fun reply(callId: String, ok: Boolean, data: Any?, err: String?) {
        if (destroyed) return
        val payload = JSONObject()
            .put("id", callId)
            .put("ok", ok)
        if (ok) {
            payload.put("data", data ?: JSONObject.NULL)
        } else {
            payload.put("error", err ?: "error")
        }
        val quotedId = JSONObject.quote(callId)
        val script = "window.__onNativeReply && window.__onNativeReply($quotedId, $payload);"
        activity.runOnUiThread {
            if (!destroyed && !activity.isDestroyed && !activity.isFinishing) {
                webView.evaluateJavascript(script, null)
            }
        }
    }

    private fun JSONObject.str(key: String): String =
        if (isNull(key)) "" else optString(key, "")

    fun shutdown() {
        destroyed = true
        pool.shutdownNow()
    }
}
