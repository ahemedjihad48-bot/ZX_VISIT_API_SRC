-optimizationpasses 5
-allowaccessmodification
-repackageclasses 'z'
-overloadaggressively
-flattenpackagehierarchy 'x'
-renamesourcefileattribute SourceFile
-keepattributes *Annotation*

-keep class com.zx.visit.core.NativeShield {
    native <methods>;
}

-assumenosideeffects class android.util.Log {
    public static boolean isLoggable(java.lang.String, int);
    public static int v(...);
    public static int d(...);
    public static int i(...);
    public static int w(...);
    public static int e(...);
}

-dontwarn okhttp3.**
-dontwarn okio.**
