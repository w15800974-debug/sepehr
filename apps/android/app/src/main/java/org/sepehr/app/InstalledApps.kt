package org.sepehr.app

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import org.json.JSONArray
import org.json.JSONObject

object InstalledApps {
    @Volatile
    private var cachedJson: String? = null
    private val cacheLock = Any()

    fun listJson(context: Context, forceRefresh: Boolean = false): JSONArray {
        if (!forceRefresh) {
            cachedJson?.let { return JSONArray(it) }
        }
        synchronized(cacheLock) {
            if (!forceRefresh) {
                cachedJson?.let { return JSONArray(it) }
            }
            val pm = context.packageManager
            val selfPkg = context.packageName
            val apps = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getInstalledApplications(PackageManager.ApplicationInfoFlags.of(0L))
            } else {
                @Suppress("DEPRECATION")
                pm.getInstalledApplications(PackageManager.GET_META_DATA)
            }

            data class Entry(val label: String, val pkg: String, val system: Boolean)

            val items = ArrayList<Entry>(apps.size)
            for (info in apps) {
                if (info.packageName == selfPkg) continue
                val isSys = (info.flags and ApplicationInfo.FLAG_SYSTEM) != 0 &&
                    (info.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) == 0
                val label = runCatching { pm.getApplicationLabel(info).toString().trim() }
                    .getOrDefault("")
                    .ifEmpty { info.packageName }
                items.add(Entry(label, info.packageName, isSys))
            }

            items.sortWith(compareBy<Entry>({ it.system }, { it.label.lowercase() }, { it.pkg }))

            val arr = JSONArray()
            for (item in items) {
                arr.put(
                    JSONObject()
                        .put("label", item.label)
                        .put("pkg", item.pkg)
                        .put("system", item.system)
                        .put("is_system", item.system)
                )
            }
            cachedJson = arr.toString()
            return arr
        }
    }
}
