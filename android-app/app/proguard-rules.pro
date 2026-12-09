# UniFFI + JNA bindings for libcore_crypto.so
-keep class uniffi.core_crypto.** { *; }
-keep class com.sun.jna.** { *; }
-keep class * implements com.sun.jna.Library { *; }
-keep class * implements com.sun.jna.Callback { *; }
-keepclassmembers class * extends com.sun.jna.Structure {
    public <fields>;
}

# Direct JNI QR decoder export consumed by QrDecoderService
-keep class org.kyberpipe.client.QrNative {
    public static ** decodeQrCode(...);
    <methods>;
}

# Isolated QR decoder service instantiated by Android runtime
-keep class org.kyberpipe.client.service.QrDecoderService { *; }

# Keep Jetpack Compose / AndroidX / Kotlin reflection metadata required at runtime
-dontwarn com.sun.jna.**
-dontwarn java.awt.**
-dontwarn javax.naming.**
-dontwarn org.slf4j.**

# Strip verbose/debug/info logs from release builds so decrypted frames or tokens
# cannot leak via logcat. Warnings and errors are retained cleanly.
-assumenosideeffects class android.util.Log {
    public static boolean isLoggable(java.lang.String, int);
    public static int v(...);
    public static int d(...);
    public static int i(...);
}
