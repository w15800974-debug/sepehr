-keep class org.sepehr.app.NativeCore { *; }
-keep class org.sepehr.app.ui.AppBridge { *; }
-keepclassmembers class * {
    @android.webkit.JavascriptInterface <methods>;
}
