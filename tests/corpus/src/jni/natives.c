/* The native side of Natives.java: Java_ exports, an overloaded pair with their
 * argument suffixes, a nested class's, a name with an underscore, and two static functions that
 * JNI_OnLoad registers through a JNINativeMethod table (const, so a relocated table where the
 * library is position-independent). Built against the JDK's jni.h; nothing from it is kept. */
#include <jni.h>
#include <stddef.h>

#if defined(_WIN32) && !defined(_WIN64)
/* The native methods as 32-bit Windows JDKs (before 24) called them: the standard call, so the
 * exports are decorated ("Java_corpus_Natives_add@16"). The JDK's jni.h has JNICALL empty now. */
#define NATIVE __stdcall
#else
#define NATIVE JNICALL
#endif

JNIEXPORT jint NATIVE Java_corpus_Natives_add(JNIEnv *env, jobject thiz, jint a, jint b) {
  (void)env;
  (void)thiz;
  return a + b;
}

JNIEXPORT jstring NATIVE Java_corpus_Natives_greet(JNIEnv *env, jclass clazz, jstring name) {
  (void)clazz;
  const char *utf = (*env)->GetStringUTFChars(env, name, NULL);
  if (utf == NULL) return NULL;
  jstring out = (*env)->NewStringUTF(env, utf);
  (*env)->ReleaseStringUTFChars(env, name, utf);
  return out;
}

JNIEXPORT jlong NATIVE Java_corpus_Natives_scale__J(JNIEnv *env, jobject thiz, jlong v) {
  (void)env;
  (void)thiz;
  return v * 3;
}

JNIEXPORT jdouble NATIVE Java_corpus_Natives_scale__D_3I(JNIEnv *env, jobject thiz, jdouble v, jintArray by) {
  (void)thiz;
  const jsize n = (*env)->GetArrayLength(env, by);
  jint *each = (*env)->GetIntArrayElements(env, by, NULL);
  if (each == NULL) return v;
  for (jsize i = 0; i < n; ++i) v *= each[i];
  (*env)->ReleaseIntArrayElements(env, by, each, JNI_ABORT);
  return v;
}

JNIEXPORT jbyteArray NATIVE Java_corpus_Natives_digest(JNIEnv *env, jobject thiz, jbyteArray data) {
  (void)thiz;
  const jsize n = (*env)->GetArrayLength(env, data);
  jbyte sum = 0;
  jbyte *bytes = (*env)->GetPrimitiveArrayCritical(env, data, NULL);
  if (bytes == NULL) return NULL;
  for (jsize i = 0; i < n; ++i) sum = (jbyte)(sum ^ bytes[i]);
  (*env)->ReleasePrimitiveArrayCritical(env, data, bytes, JNI_ABORT);
  jbyteArray out = (*env)->NewByteArray(env, 1);
  if (out != NULL) (*env)->SetByteArrayRegion(env, out, 0, 1, &sum);
  return out;
}

JNIEXPORT jint NATIVE Java_corpus_Natives_under_1score(JNIEnv *env, jobject thiz, jint x) {
  (void)env;
  (void)thiz;
  return x * x;
}

JNIEXPORT jint NATIVE Java_corpus_Natives_00024Inner_value(JNIEnv *env, jobject thiz) {
  jclass c = (*env)->GetObjectClass(env, thiz);
  jmethodID hash = (*env)->GetMethodID(env, c, "hashCode", "()I");
  return hash == NULL ? 0 : (*env)->CallIntMethod(env, thiz, hash);
}

static jboolean NATIVE registered(JNIEnv *env, jclass clazz, jobject o, jstring s) {
  (void)clazz;
  jclass string = (*env)->FindClass(env, "java/lang/String");
  return string != NULL && s != NULL && (*env)->IsInstanceOf(env, o, string);
}

static void NATIVE reset(JNIEnv *env, jobject thiz) {
  jclass c = (*env)->GetObjectClass(env, thiz);
  jfieldID count = (*env)->GetFieldID(env, c, "count", "I");
  if (count != NULL) (*env)->SetIntField(env, thiz, count, 0);
}

static const JNINativeMethod methods[] = {
    {"registered", "(Ljava/lang/Object;Ljava/lang/String;)Z", (void *)registered},
    {"reset", "()V", (void *)reset},
};

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
  (void)reserved;
  JNIEnv *env;
  if ((*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK) return JNI_ERR;
  jclass c = (*env)->FindClass(env, "corpus/Natives");
  if (c == NULL || (*env)->RegisterNatives(env, c, methods, (jint)(sizeof methods / sizeof methods[0])) != 0) return JNI_ERR;
  return JNI_VERSION_1_6;
}

JNIEXPORT void JNICALL JNI_OnUnload(JavaVM *vm, void *reserved) {
  (void)vm;
  (void)reserved;
}
