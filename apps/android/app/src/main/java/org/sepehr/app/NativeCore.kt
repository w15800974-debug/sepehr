package org.sepehr.app

object NativeCore {
    init {
        runCatching { System.loadLibrary("c++_shared") }
        System.loadLibrary("sepehr_android")
    }

    @JvmStatic external fun init(filesDir: String, nativeLibDir: String): String
    @JvmStatic external fun getLang(): String
    @JvmStatic external fun cancelTunWait(): String
    @JvmStatic external fun bootstrapJson(): String
    @JvmStatic external fun saveSettings(settingsJson: String): String
    @JvmStatic external fun startSession(settingsJson: String): String
    @JvmStatic external fun stopSession(): String
    @JvmStatic external fun awaitTunEvent(timeoutMs: Int): String
    @JvmStatic external fun attachTunFd(mtu: Int, tunFd: Int, errMsg: String): String
    @JvmStatic external fun ackTunDown(): String
    @JvmStatic external fun onVpnRevoked(): String
    @JvmStatic external fun getStatusJson(): String
    @JvmStatic external fun setModeLive(mode: String): String
    @JvmStatic external fun rotateServer(): String
    @JvmStatic external fun notifyNetworkChanged(netKey: String, signalChange: Boolean): String
    @JvmStatic external fun testDomainRoute(domain: String): String
    @JvmStatic external fun quickPingTest(): String
    @JvmStatic external fun runDiagnostics(): String
    @JvmStatic external fun runDiagnosticsWithContext(privateDns: String): String
    @JvmStatic external fun getLogs(limit: Int): String
    @JvmStatic external fun resetMemory(warp: Boolean): String
    @JvmStatic external fun lanInfo(): String

    @JvmStatic external fun wsStatus(refresh: Boolean): String
    @JvmStatic external fun wsAccounts(): String
    @JvmStatic external fun wsAccountsRefresh(): String
    @JvmStatic external fun wsAccountUse(id: String): String
    @JvmStatic external fun wsAccountRemove(id: String): String
    @JvmStatic external fun wsAccountReveal(id: String): String
    @JvmStatic external fun wsLogin(username: String, password: String, code: String, viaAether: Boolean): String
    @JvmStatic external fun wsLoginCaptcha(answer: String, trailXJson: String, trailYJson: String, code: String): String
    @JvmStatic external fun wsLoginCaptchaNew(): String
    @JvmStatic external fun wsLoginCancel(): String
    @JvmStatic external fun wsLoginHash(hash: String, viaAether: Boolean): String
    @JvmStatic external fun wsSignup(viaAether: Boolean): String
    @JvmStatic external fun wsSignupCaptcha(answer: String, trailXJson: String, trailYJson: String): String
    @JvmStatic external fun wsSignupCaptchaNew(): String
    @JvmStatic external fun wsSignupCancel(): String
    @JvmStatic external fun wsLogout(): String
    @JvmStatic external fun wsLocations(refresh: Boolean): String
}
