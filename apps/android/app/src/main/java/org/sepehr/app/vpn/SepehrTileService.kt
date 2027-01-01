package org.sepehr.app.vpn

import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import org.json.JSONObject
import org.sepehr.app.MainActivity
import org.sepehr.app.NativeCore

class SepehrTileService : TileService() {
    private val handler = Handler(Looper.getMainLooper())

    // requestListeningState() only reaches "active mode" tiles, so while the shade is open
    // this tile has to follow the connection itself.
    private val poll = object : Runnable {
        override fun run() {
            syncTile()
            handler.postDelayed(this, POLL_MS)
        }
    }

    override fun onStartListening() {
        super.onStartListening()
        handler.removeCallbacks(poll)
        poll.run()
    }

    override fun onStopListening() {
        handler.removeCallbacks(poll)
        super.onStopListening()
    }

    override fun onDestroy() {
        handler.removeCallbacks(poll)
        super.onDestroy()
    }

    override fun onClick() {
        super.onClick()
        if (isLocked) {
            unlockAndRun { handleTileClick() }
        } else {
            handleTileClick()
        }
    }

    private fun handleTileClick() {
        // the service counts as active before the session reports "connecting"
        val phase = currentPhase()
        val active = SepehrVpnService.isServiceActive() ||
            phase == "connected" ||
            phase == "connecting" ||
            phase == "reconnecting"
        if (active) {
            SepehrVpnService.stop(this)
            syncTile(Tile.STATE_INACTIVE, "")
            return
        }

        val prepare = VpnService.prepare(this)
        if (prepare == null) {
            val started = runCatching { SepehrVpnService.start(this) }
            if (started.isSuccess) {
                syncTile(Tile.STATE_ACTIVE, "…")
            } else {
                openMainActivity()
            }
        } else {
            openMainActivity()
        }
    }

    private fun openMainActivity() {
        val intent = Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            val pi = PendingIntent.getActivity(
                this,
                3,
                intent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )
            startActivityAndCollapse(pi)
        } else {
            @Suppress("DEPRECATION")
            startActivityAndCollapse(intent)
        }
    }

    private fun currentPhase(): String {
        return runCatching {
            val res = JSONObject(NativeCore.getStatusJson())
            res.optJSONObject("data")?.optString("phase", "idle") ?: "idle"
        }.getOrDefault("idle")
    }

    private fun readLanguage(): String {
        return runCatching {
            val res = JSONObject(NativeCore.getLang())
            res.optJSONObject("data")?.optString("lang", "fa") ?: "fa"
        }.getOrDefault("fa")
    }

    private fun syncTile(forcedState: Int? = null, forcedSubtitle: String? = null) {
        val tile = qsTile ?: return
        val status = runCatching {
            val res = JSONObject(NativeCore.getStatusJson())
            res.optJSONObject("data")
        }.getOrNull()
        val fa = readLanguage() == "fa"
        var phase = status?.optString("phase", "idle") ?: "idle"
        if (phase == "idle" && SepehrVpnService.isServiceActive()) phase = "connecting"
        val serviceRetrying = phase == "error" && SepehrVpnService.isServiceActive()
        val active = phase == "connected" ||
            phase == "connecting" ||
            phase == "reconnecting" ||
            serviceRetrying
        tile.state = forcedState ?: if (active) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = forcedSubtitle ?: when (phase) {
                "connected" -> status?.optString("exit_country").orEmpty().ifBlank {
                    if (fa) "متصل" else "Connected"
                }
                "connecting" -> if (fa) "در حال اتصال…" else "Connecting…"
                "reconnecting" -> if (fa) "اتصال مجدد…" else "Reconnecting…"
                "error" -> if (serviceRetrying) {
                    if (fa) "خطا · تلاش مجدد…" else "Error · Retrying…"
                } else {
                    if (fa) "خطای اتصال" else "Error"
                }
                else -> ""
            }
        }
        tile.updateTile()
    }

    private companion object {
        const val POLL_MS = 1500L
    }
}
