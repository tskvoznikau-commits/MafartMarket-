package market.client;

/** Мост Java -> C++ (core/mkcore.cpp, собирается через CMake в libmkcore.so). */
public final class NativeCore {
    static { System.loadLibrary("mkcore"); }
    private NativeCore() {}

    /** 0 = OK, 1 = IO, 2 = плохой патч, 3 = не та база, 4 = результат не совпал с target. */
    public static native int applyPatch(String baseApk, String patchFile, String outApk);
}
