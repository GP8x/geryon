package corpus;

/**
 * Native methods for the JNI corpus: natives.c implements them, most as Java_
 * exports (one overloaded pair, one in a nested class, one with an underscore in its name) and two
 * through a RegisterNatives table its JNI_OnLoad registers.
 */
public class Natives {
    static {
        System.loadLibrary("natives");
    }

    int count;

    public native int add(int a, int b);

    public static native String greet(String name);

    public native long scale(long v);

    public native double scale(double v, int[] by);

    public native byte[] digest(byte[] data);

    public native int under_score(int x);

    public static native boolean registered(Object o, String s);

    public native void reset();

    public static class Inner {
        public native int value();
    }
}
