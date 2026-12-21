package org.sepehr.app.vpn

import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import org.json.JSONObject
import org.sepehr.app.MainActivity
import org.sepehr.app.NativeCore
import org.sepehr.app.R

class SepehrTileService : TileService() {
    override fun onStartListening() {
        super.onStartListening()
        syncTile()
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
        val phase = currentPhase()
        val serviceRetrying = phase == "error" && SepehrVpnService.isServiceActive()
        val active = phase == "connected" ||
            phase == "connecting" ||
            phase == "reconnecting" ||
            serviceRetrying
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
        val phase = status?.optString("phase", "idle") ?: "idle"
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
                    if (fa) getString(R.string.tile_retrying) else "Error · Retrying…"
                } else {
                    if (fa) getString(R.string.tile_error) else "Error"
                }
                else -> ""
            }
        }
        tile.updateTile()
    }
}
