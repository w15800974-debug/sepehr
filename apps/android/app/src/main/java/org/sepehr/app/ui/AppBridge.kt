package org.sepehr.app.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.PersistableBundle
import android.provider.Settings
import android.webkit.JavascriptInterface
import android.webkit.WebView
import org.json.JSONArray
import org.json.JSONObject
import org.sepehr.app.InstalledApps
import org.sepehr.app.MainActivity
import org.sepehr.app.NativeCore
import org.sepehr.app.vpn.SepehrVpnService
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URL
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

class AppBridge(
    private val activity: MainActivity,
    private val webView: WebView
) {
    private val fastPool: ExecutorService = Executors.newSingleThreadExecutor { r ->
        Thread(r, "sepehr-bridge-fast")
    }
    private val workerPool: ExecutorService = Executors.newFixedThreadPool(4) { r ->
        Thread(r, "sepehr-bridge-work")
    }
    @Volatile
    private var destroyed: Boolean = false

    private fun isFastCmd(cmd: String): Boolean = cmd == "status" ||
        cmd == "logs" ||
        cmd == "notif_status" ||
        cmd == "get_system_status" ||
        cmd == "apply_theme" ||
        cmd == "copy_text" ||
        // never queued behind a slow command of the worker pool
        cmd == "disconnect" ||
        // one thread, so settings are written in the order the UI sent them
        cmd == "save_settings" ||
        cmd == "set_mode_live" ||
        cmd == "connect"

    @JavascriptInterface
    fun postMessage(callId: String, cmd: String, argsJson: String) {
        if (destroyed) return
        val executor = if (isFastCmd(cmd)) fastPool else workerPool
        runCatching {
            executor.execute {
                if (destroyed) return@execute
                handleCommand(callId, cmd, argsJson)
            }
        }
    }

    private fun handleCommand(callId: String, cmd: String, argsJson: String) {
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
                        return
                    }
                    activity.runOnUiThread {
                        activity.ensureVpnAndStart { ok, err ->
                            if (ok) {
                                reply(callId, true, JSONObject().put("started", true), null)
                            } else {
                                reply(callId, false, null, err ?: "VPN consent cancelled")
                            }
                        }
                    }
                    return
                }
                "restart_vpn" -> {
                    activity.runOnUiThread {
                        activity.ensureVpnAndRestart { ok, err ->
                            if (ok) {
                                reply(callId, true, JSONObject().put("restarted", true), null)
                            } else {
                                reply(callId, false, null, err ?: "Failed to restart VPN")
                            }
                        }
                    }
                    return
                }
                "disconnect" -> {
                    SepehrVpnService.stop(activity)
                    reply(callId, true, JSONObject().put("stopped", true), null)
                    return
                }
                "get_installed_apps" -> {
                    val forceRefresh = args.optBoolean("force_refresh", args.optBoolean("refresh", false))
                    val list = InstalledApps.listJson(activity, forceRefresh)
                    reply(callId, true, list, null)
                    return
                }
                "get_system_status" -> {
                    reply(callId, true, MainActivity.getSystemStatusJson(activity), null)
                    return
                }
                "open_vpn_settings" -> {
                    activity.runOnUiThread {
                        runCatching {
                            activity.startActivity(Intent(Settings.ACTION_VPN_SETTINGS))
                        }
                    }
                    reply(callId, true, JSONObject(), null)
                    return
                }
                "open_battery_settings" -> {
                    activity.runOnUiThread {
                        activity.openBatterySettings()
                    }
                    reply(callId, true, JSONObject(), null)
                    return
                }
                "share_text" -> {
                    val title = args.optString("title", "Sepehr")
                    val text = args.optString("text", "")
                    if (text.isBlank()) {
                        reply(callId, false, null, "nothing to share")
                        return
                    }
                    activity.runOnUiThread {
                        activity.shareText(title, text)
                        reply(callId, true, JSONObject().put("shared", true), null)
                    }
                    return
                }
                "check_update" -> {
                    val info = checkUpdate()
                    if (info != null) {
                        reply(callId, true, info, null)
                    } else {
                        reply(callId, false, null, "failed to check for updates")
                    }
                    return
                }
                "open_url" -> {
                    val url = args.str("url").trim()
                    if (!MainActivity.isAllowedSepehrUrl(url)) {
                        reply(callId, false, null, "URL is not allowed")
                        return
                    }
                    activity.runOnUiThread {
                        val ok = activity.openAllowedUrl(url)
                        if (ok) {
                            reply(callId, true, JSONObject().put("opened", true), null)
                        } else {
                            reply(callId, false, null, "could not open URL")
                        }
                    }
                    return
                }
                "copy_text" -> {
                    val text = args.optString("text", "")
                    val sensitive = args.optBoolean("sensitive", false)
                    activity.runOnUiThread {
                        val res = runCatching {
                            val cm = activity.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                            val clip = ClipData.newPlainText("Sepehr", text)
                            if (sensitive && Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                                // keeps passwords out of the Android 13+ clipboard preview
                                clip.description.extras = PersistableBundle().apply {
                                    putBoolean("android.content.extra.IS_SENSITIVE", true)
                                }
                            }
                            cm?.setPrimaryClip(clip)
                        }
                        if (res.isSuccess) {
                            reply(callId, true, JSONObject().put("copied", true), null)
                        } else {
                            reply(callId, false, null, res.exceptionOrNull()?.message ?: "copy failed")
                        }
                    }
                    return
                }
                "apply_theme" -> {
                    val theme = args.optString("theme", "dark")
                    activity.runOnUiThread {
                        activity.applySystemBarsTheme(theme == "light")
                    }
                    reply(callId, true, JSONObject(), null)
                    return
                }
                "notif_status" -> {
                    val granted = MainActivity.isNotificationAllowed(activity)
                    val channelMuted = MainActivity.isNotificationChannelMuted(activity)
                    val vpnReady = VpnService.prepare(activity) == null
                    reply(
                        callId,
                        true,
                        JSONObject()
                            .put("notifications", granted)
                            .put("notif_channel_muted", channelMuted)
                            .put("vpn_ready", vpnReady)
                            .put("sdk", Build.VERSION.SDK_INT),
                        null
                    )
                    return
                }
                "request_notif_perm" -> {
                    activity.runOnUiThread {
                        activity.requestNotificationPermissionIfNeeded { granted ->
                            reply(callId, true, JSONObject().put("granted", granted), null)
                        }
                    }
                    return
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
                    return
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
                "run_diagnostics" -> NativeCore.runDiagnosticsWithContext(
                    MainActivity.getPrivateDnsMode(activity)
                )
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

    private fun checkUpdate(): JSONObject? {
        val (currentVersion, _) = MainActivity.getAppVersionInfo(activity)
        val url = URL("https://api.github.com/repos/w15800974-debug/sepehr/releases/latest")
        val proxy = activeHttpProxy()
        val body = (if (proxy != null) fetchReleaseJson(url, proxy, currentVersion) else null)
            ?: fetchReleaseJson(url, Proxy.NO_PROXY, currentVersion)
            ?: return null

        val json = runCatching { JSONObject(body) }.getOrNull() ?: return null
        val tagName = json.optString("tag_name", "").trim()
        val latest = tagName.removePrefix("v").removePrefix("V")
        val htmlUrlRaw = json.optString("html_url", "").trim()
        val htmlUrl = if (MainActivity.isAllowedSepehrUrl(htmlUrlRaw)) htmlUrlRaw else MainActivity.ALLOWED_REPO_URL
        val notes = json.optString("body", "").take(4000)
        val assets = json.optJSONArray("assets") ?: JSONArray()
        val (assetName, downloadUrl, assetSize) = pickMatchingApkAsset(assets)

        return JSONObject()
            .put("current", currentVersion)
            .put("latest", latest)
            .put("newer", compareVersions(currentVersion, latest) < 0)
            .put("release_url", htmlUrl)
            .put("html_url", htmlUrl)
            .put("asset_name", assetName)
            .put("download_url", downloadUrl)
            .put("asset_size", assetSize)
            .put("notes", notes)
    }

    private fun activeHttpProxy(): Proxy? {
        return runCatching {
            val st = JSONObject(NativeCore.getStatusJson()).optJSONObject("data") ?: return null
            if (st.optString("phase") != "connected") return null
            val bridge = st.optString("bridge", "").trim()
            val idx = bridge.lastIndexOf(':')
            if (idx <= 0 || idx >= bridge.length - 1) return null
            val host = bridge.substring(0, idx)
            val port = bridge.substring(idx + 1).toIntOrNull() ?: return null
            Proxy(Proxy.Type.HTTP, InetSocketAddress(host, port))
        }.getOrNull()
    }

    private fun fetchReleaseJson(url: URL, proxy: Proxy, version: String): String? {
        var conn: HttpURLConnection? = null
        return try {
            conn = (url.openConnection(proxy) as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = 10_000
                readTimeout = 10_000
                setRequestProperty("Accept", "application/vnd.github+json")
                setRequestProperty("User-Agent", "Sepehr-Android/$version")
            }
            if (conn.responseCode !in 200..299) return null
            conn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
        } catch (_: Throwable) {
            null
        } finally {
            conn?.disconnect()
        }
    }

    private fun pickMatchingApkAsset(assets: JSONArray): Triple<String, String, Long> {
        data class Apk(val name: String, val url: String, val size: Long)
        val apks = ArrayList<Apk>()
        for (i in 0 until assets.length()) {
            val a = assets.optJSONObject(i) ?: continue
            val name = a.optString("name", "").trim()
            val dl = a.optString("browser_download_url", "").trim()
            if (name.endsWith(".apk", ignoreCase = true) && MainActivity.isAllowedSepehrUrl(dl)) {
                apks.add(Apk(name, dl, a.optLong("size", 0L)))
            }
        }
        if (apks.isEmpty()) return Triple("", "", 0L)
        for (abi in Build.SUPPORTED_ABIS) {
            val hit = apks.firstOrNull { it.name.contains("$abi.", ignoreCase = true) || it.name.contains("$abi-", ignoreCase = true) }
            if (hit != null) return Triple(hit.name, hit.url, hit.size)
        }
        val universal = apks.firstOrNull { it.name.contains("universal", ignoreCase = true) } ?: apks.first()
        return Triple(universal.name, universal.url, universal.size)
    }

    private fun compareVersions(a: String, b: String): Int {
        fun parse(v: String): IntArray? {
            val core = v.trim().trimStart('v', 'V').substringBefore('-').substringBefore('+')
            val parts = core.split('.')
            if (parts.isEmpty() || parts.size > 4) return null
            val out = IntArray(3)
            for (i in 0 until minOf(parts.size, 3)) {
                out[i] = parts[i].toIntOrNull() ?: return null
            }
            return out
        }
        val pa = parse(a) ?: return 0
        val pb = parse(b) ?: return 0
        for (i in 0..2) {
            if (pa[i] != pb[i]) return pa[i].compareTo(pb[i])
        }
        val aPre = a.contains('-')
        val bPre = b.contains('-')
        return when {
            aPre && !bPre -> -1
            !aPre && bPre -> 1
            else -> 0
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
        val quotedId = escapeJsSeparators(JSONObject.quote(callId))
        val safePayload = escapeJsSeparators(payload.toString())
        val script = "window.__onNativeReply && window.__onNativeReply($quotedId, $safePayload);"
        activity.runOnUiThread {
            if (!destroyed && !activity.isDestroyed && !activity.isFinishing) {
                webView.evaluateJavascript(script, null)
            }
        }
    }

    private fun escapeJsSeparators(s: String): String =
        s.replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")

    private fun JSONObject.str(key: String): String =
        if (isNull(key)) "" else optString(key, "")

    fun shutdown() {
        destroyed = true
        fastPool.shutdownNow()
        workerPool.shutdownNow()
    }
}
