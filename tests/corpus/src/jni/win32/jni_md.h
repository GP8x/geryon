/* The machine-dependent part of jni.h as Windows has it, for the JNI corpus's MinGW builds (the
 * JDK here is Linux's): exports by __declspec, jlong 64 bits. */
#ifndef CORPUS_JNI_MD_H
#define CORPUS_JNI_MD_H

#define JNIEXPORT __declspec(dllexport)
#define JNIIMPORT __declspec(dllimport)

typedef int jint;
typedef long long jlong;
typedef signed char jbyte;

#endif
