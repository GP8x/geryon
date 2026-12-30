#pragma once

// The JNI helper: what a native library's JNI side is. Ghidra has nothing of its own
// for it. The JNI's types are written from the JNI specification (its interface function table, by
// index), not taken from a JDK's jni.h.

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/formats/jni.hh"
#include "geryon/program/address.hh"

namespace geryon::listing {
class ListingModel;
}

namespace geryon::analysis::jni {

// The names, descriptors and class files' natives, from libs/formats.
using formats::jni::Declared;
using formats::jni::Method;
using formats::jni::NativeName;
using formats::jni::Type;
using formats::jni::class_natives;
using formats::jni::demangle;
using formats::jni::dex_natives;
using formats::jni::parse_descriptor;

/// The JNI's interface functions in their table order (JNINativeInterface_, from index 4 on; the
/// first four are reserved), each as a C declaration in the JNI types: "jint GetVersion(JNIEnv *env)".
[[nodiscard]] const std::vector<std::string>& native_interface();
/// JNIInvokeInterface_'s, from index 3 on; GetEnv and AttachCurrentThread(AsDaemon) give back a
/// JNIEnv ** where the specification has void **.
[[nodiscard]] const std::vector<std::string>& invoke_interface();

/// How a native method's Java side was found.
enum class Found : std::uint8_t {
  Export,           ///< a `Java_` name alone: the class and the method
  Overload,         ///< a `Java_` name with its arguments
  Container,        ///< a `Java_` name, the descriptor from a class in the program's container
  RegisterNatives,  ///< a JNINativeMethod table: the method and the descriptor, not the class
};
[[nodiscard]] const char* found_name(Found f);

/// A native method of the program.
struct Native {
  std::string class_name;                 ///< empty where only a RegisterNatives table names it
  std::string method;
  std::optional<std::string> descriptor;  ///< none where it isn't known whole
  std::optional<std::string> arguments;   ///< an overload's, where the name gives them
  std::optional<bool> is_static;          ///< where its class says
  program::Address function;
  std::string symbol;                     ///< the `Java_` name; empty for a table's
  Found found = Found::Export;
  std::optional<program::Address> table;  ///< RegisterNatives: the JNINativeMethod it's in
  std::uint64_t pointer = 0;              ///< a table's fnPtr as written (odd for Thumb code)

  /// "com.example.Foo.bar(int, java.lang.String)": "…" for arguments not known.
  [[nodiscard]] std::string java_name() const;
};

struct FindOptions {
  /// The descriptors of `Java_` functions from the DEX and class files of the container the program
  /// was imported from (an APK, a jar), where it came from one.
  bool container = true;
  /// RegisterNatives tables looked for.
  bool tables = true;
  std::function<bool()> canceled;
};
/// The program's native methods: its `Java_` functions, then the entries of the RegisterNatives
/// tables in its data (looked for only where it has `Java_` functions or a JNI_OnLoad). A table's
/// target needn't be a function yet.
[[nodiscard]] std::vector<Native> find_natives(listing::ListingModel& model, const FindOptions& options = {});

}  // namespace geryon::analysis::jni
