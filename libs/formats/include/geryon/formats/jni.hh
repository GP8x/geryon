#pragma once

// JNI names and descriptors, and the native methods DEX and class files declare:
// what the JNI helper (geryon/analysis/jni.hh) reads of a library's Java side.

#include <cstddef>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"

namespace geryon::formats::jni {

/// A `Java_` symbol's Java side: the class (dotted), the method, and the argument part of the
/// descriptor where the name is overloaded ("__I" + "Ljava/lang/String;" gives "ILjava/lang/String;").
struct NativeName {
  std::string class_name;
  std::string method;
  std::optional<std::string> arguments;
};
/// JNI name mangling undone: "_1" '_', "_2" ';', "_3" '[', "_0xxxx" a UTF-16 unit, '_' a '/' in
/// the class or the descriptor. None for what isn't a `Java_` name, or doesn't decode.
[[nodiscard]] std::optional<NativeName> demangle(std::string_view symbol);

/// A field or method descriptor's types: their JNI type names ("jint", "jstring", "jobjectArray"
/// …) and Java names ("int", "java.lang.String", "byte[]").
struct Type {
  std::string jni;   ///< the JNI typedef's name; "void" for V
  std::string java;  ///< as Java writes it
};
struct Method {
  std::vector<Type> parameters;
  std::optional<Type> result;  ///< none where only the arguments are known
};
/// A method descriptor ("(ILjava/lang/String;)V"), or an argument list alone ("ILjava/lang/String;",
/// with `arguments_only`). None where it doesn't parse.
[[nodiscard]] std::optional<Method> parse_descriptor(std::string_view descriptor, bool arguments_only = false);

/// A `native` method a class declares. Names are as the class's records hold them (modified
/// UTF-8, as a decoded `_0xxxx` gives them too).
struct Declared {
  std::string class_name;  ///< dotted: "com.example.Foo$Inner"
  std::string method;
  std::string descriptor;  ///< "(ILjava/lang/String;)V"
  bool is_static = false;
};
/// The native methods of a DEX file's classes (little-endian, any version; a CompactDex file isn't
/// one). An error for what isn't one or is cut short.
[[nodiscard]] Result<std::vector<Declared>> dex_natives(std::span<const std::byte> bytes);
/// A class file's.
[[nodiscard]] Result<std::vector<Declared>> class_natives(std::span<const std::byte> bytes);

}  // namespace geryon::formats::jni
