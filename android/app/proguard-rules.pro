# Keep UniFFI generated bindings and JNA runtime symbols under R8 full-mode.
-keep class uniffi.sealbox_ffi.** { *; }
-keep interface uniffi.sealbox_ffi.** { *; }

-keep class com.sun.jna.** { *; }
-keepclassmembers class * extends com.sun.jna.Structure {
    public <fields>;
    public <init>(...);
}
-keepclassmembers class * implements com.sun.jna.Library {
    public <methods>;
}
-keepclassmembers class * implements com.sun.jna.Callback {
    public <methods>;
}
-dontwarn java.awt.**
-dontwarn com.sun.jna.**
