// The JNI helper: see geryon/analysis/jni.hh. "JNI Natives", an analyzer of Geryon's
// own, for programs with `Java_` functions or a JNI_OnLoad: the JNI's types in /jni, the `Java_`
// functions typed for what's known of their Java methods, JNI_OnLoad and JNI_OnUnload typed, and
// RegisterNatives tables (JNINativeMethod arrays whose strings are a method's name and
// descriptor) laid down, their functions made where they aren't, named and typed.

#include "geryon/analysis/jni.hh"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "analyzers.hh"
#include "geryon/analysis/beside.hh"
#include "geryon/analysis/commands.hh"
#include "geryon/decomp/decomp_settings.hh"
#include "geryon/decomp/markup.hh"
#include "geryon/decomp/pool.hh"
#include "geryon/edit/editor.hh"
#include "geryon/edit/type_maker.hh"
#include "geryon/edit/types.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"

namespace geryon::analysis {

namespace jni {

const std::vector<std::string>& native_interface() {
  // The JNI specification's interface function table, from index 4.
  static const std::vector<std::string> table = [] {
    std::vector<std::string> t;
    const auto add = [&](std::string s) { t.push_back(std::move(s)); };
    add("jint GetVersion(JNIEnv *env)");
    add("jclass DefineClass(JNIEnv *env, const char *name, jobject loader, const jbyte *buf, jsize len)");
    add("jclass FindClass(JNIEnv *env, const char *name)");
    add("jmethodID FromReflectedMethod(JNIEnv *env, jobject method)");
    add("jfieldID FromReflectedField(JNIEnv *env, jobject field)");
    add("jobject ToReflectedMethod(JNIEnv *env, jclass cls, jmethodID methodID, jboolean isStatic)");
    add("jclass GetSuperclass(JNIEnv *env, jclass clazz)");
    add("jboolean IsAssignableFrom(JNIEnv *env, jclass clazz1, jclass clazz2)");
    add("jobject ToReflectedField(JNIEnv *env, jclass cls, jfieldID fieldID, jboolean isStatic)");
    add("jint Throw(JNIEnv *env, jthrowable obj)");
    add("jint ThrowNew(JNIEnv *env, jclass clazz, const char *message)");
    add("jthrowable ExceptionOccurred(JNIEnv *env)");
    add("void ExceptionDescribe(JNIEnv *env)");
    add("void ExceptionClear(JNIEnv *env)");
    add("void FatalError(JNIEnv *env, const char *msg)");
    add("jint PushLocalFrame(JNIEnv *env, jint capacity)");
    add("jobject PopLocalFrame(JNIEnv *env, jobject result)");
    add("jobject NewGlobalRef(JNIEnv *env, jobject obj)");
    add("void DeleteGlobalRef(JNIEnv *env, jobject globalRef)");
    add("void DeleteLocalRef(JNIEnv *env, jobject localRef)");
    add("jboolean IsSameObject(JNIEnv *env, jobject ref1, jobject ref2)");
    add("jobject NewLocalRef(JNIEnv *env, jobject ref)");
    add("jint EnsureLocalCapacity(JNIEnv *env, jint capacity)");
    add("jobject AllocObject(JNIEnv *env, jclass clazz)");
    add("jobject NewObject(JNIEnv *env, jclass clazz, jmethodID methodID, ...)");
    add("jobject NewObjectV(JNIEnv *env, jclass clazz, jmethodID methodID, va_list args)");
    add("jobject NewObjectA(JNIEnv *env, jclass clazz, jmethodID methodID, const jvalue *args)");
    add("jclass GetObjectClass(JNIEnv *env, jobject obj)");
    add("jboolean IsInstanceOf(JNIEnv *env, jobject obj, jclass clazz)");
    add("jmethodID GetMethodID(JNIEnv *env, jclass clazz, const char *name, const char *sig)");
    const std::vector<std::pair<std::string, std::string>> kinds = {{"Object", "jobject"}, {"Boolean", "jboolean"}, {"Byte", "jbyte"},   {"Char", "jchar"},
                                                                    {"Short", "jshort"},   {"Int", "jint"},         {"Long", "jlong"},   {"Float", "jfloat"},
                                                                    {"Double", "jdouble"}, {"Void", "void"}};
    const std::vector<std::pair<std::string, std::string>> fields(kinds.begin(), kinds.end() - 1);      // no Void
    const std::vector<std::pair<std::string, std::string>> primitives(kinds.begin() + 1, kinds.end() - 1);  // no Object, no Void
    const auto calls = [&](const std::string& family, const std::string& receiver) {
      for (const auto& [k, r] : kinds) {
        add(r + " Call" + family + k + "Method(JNIEnv *env, " + receiver + "jmethodID methodID, ...)");
        add(r + " Call" + family + k + "MethodV(JNIEnv *env, " + receiver + "jmethodID methodID, va_list args)");
        add(r + " Call" + family + k + "MethodA(JNIEnv *env, " + receiver + "jmethodID methodID, const jvalue *args)");
      }
    };
    calls("", "jobject obj, ");
    calls("Nonvirtual", "jobject obj, jclass clazz, ");
    add("jfieldID GetFieldID(JNIEnv *env, jclass clazz, const char *name, const char *sig)");
    for (const auto& [k, r] : fields) add(r + " Get" + k + "Field(JNIEnv *env, jobject obj, jfieldID fieldID)");
    for (const auto& [k, r] : fields) add("void Set" + k + "Field(JNIEnv *env, jobject obj, jfieldID fieldID, " + r + " value)");
    add("jmethodID GetStaticMethodID(JNIEnv *env, jclass clazz, const char *name, const char *sig)");
    calls("Static", "jclass clazz, ");
    add("jfieldID GetStaticFieldID(JNIEnv *env, jclass clazz, const char *name, const char *sig)");
    for (const auto& [k, r] : fields) add(r + " GetStatic" + k + "Field(JNIEnv *env, jclass clazz, jfieldID fieldID)");
    for (const auto& [k, r] : fields) add("void SetStatic" + k + "Field(JNIEnv *env, jclass clazz, jfieldID fieldID, " + r + " value)");
    add("jstring NewString(JNIEnv *env, const jchar *unicodeChars, jsize len)");
    add("jsize GetStringLength(JNIEnv *env, jstring string)");
    add("const jchar *GetStringChars(JNIEnv *env, jstring string, jboolean *isCopy)");
    add("void ReleaseStringChars(JNIEnv *env, jstring string, const jchar *chars)");
    add("jstring NewStringUTF(JNIEnv *env, const char *bytes)");
    add("jsize GetStringUTFLength(JNIEnv *env, jstring string)");
    add("const char *GetStringUTFChars(JNIEnv *env, jstring string, jboolean *isCopy)");
    add("void ReleaseStringUTFChars(JNIEnv *env, jstring string, const char *utf)");
    add("jsize GetArrayLength(JNIEnv *env, jarray array)");
    add("jobjectArray NewObjectArray(JNIEnv *env, jsize length, jclass elementClass, jobject initialElement)");
    add("jobject GetObjectArrayElement(JNIEnv *env, jobjectArray array, jsize index)");
    add("void SetObjectArrayElement(JNIEnv *env, jobjectArray array, jsize index, jobject value)");
    for (const auto& [k, r] : primitives) add(r + "Array New" + k + "Array(JNIEnv *env, jsize length)");
    for (const auto& [k, r] : primitives) add(r + " *Get" + k + "ArrayElements(JNIEnv *env, " + r + "Array array, jboolean *isCopy)");
    for (const auto& [k, r] : primitives) add("void Release" + k + "ArrayElements(JNIEnv *env, " + r + "Array array, " + r + " *elems, jint mode)");
    for (const auto& [k, r] : primitives) add("void Get" + k + "ArrayRegion(JNIEnv *env, " + r + "Array array, jsize start, jsize len, " + r + " *buf)");
    for (const auto& [k, r] : primitives) add("void Set" + k + "ArrayRegion(JNIEnv *env, " + r + "Array array, jsize start, jsize len, const " + r + " *buf)");
    add("jint RegisterNatives(JNIEnv *env, jclass clazz, const JNINativeMethod *methods, jint nMethods)");
    add("jint UnregisterNatives(JNIEnv *env, jclass clazz)");
    add("jint MonitorEnter(JNIEnv *env, jobject obj)");
    add("jint MonitorExit(JNIEnv *env, jobject obj)");
    add("jint GetJavaVM(JNIEnv *env, JavaVM **vm)");
    add("void GetStringRegion(JNIEnv *env, jstring str, jsize start, jsize len, jchar *buf)");
    add("void GetStringUTFRegion(JNIEnv *env, jstring str, jsize start, jsize len, char *buf)");
    add("void *GetPrimitiveArrayCritical(JNIEnv *env, jarray array, jboolean *isCopy)");
    add("void ReleasePrimitiveArrayCritical(JNIEnv *env, jarray array, void *carray, jint mode)");
    add("const jchar *GetStringCritical(JNIEnv *env, jstring string, jboolean *isCopy)");
    add("void ReleaseStringCritical(JNIEnv *env, jstring string, const jchar *carray)");
    add("jweak NewWeakGlobalRef(JNIEnv *env, jobject obj)");
    add("void DeleteWeakGlobalRef(JNIEnv *env, jweak obj)");
    add("jboolean ExceptionCheck(JNIEnv *env)");
    add("jobject NewDirectByteBuffer(JNIEnv *env, void *address, jlong capacity)");
    add("void *GetDirectBufferAddress(JNIEnv *env, jobject buf)");
    add("jlong GetDirectBufferCapacity(JNIEnv *env, jobject buf)");
    add("jobjectRefType GetObjectRefType(JNIEnv *env, jobject obj)");
    add("jobject GetModule(JNIEnv *env, jclass clazz)");
    add("jboolean IsVirtualThread(JNIEnv *env, jobject obj)");
    return t;
  }();
  return table;
}

const std::vector<std::string>& invoke_interface() {
  // The environment these give back typed (the specification has void **penv), so that what a
  // JNI_OnLoad calls through it decompiles as calls: GetEnv with a JVMTI version is the exception.
  static const std::vector<std::string> table = {
      "jint DestroyJavaVM(JavaVM *vm)",
      "jint AttachCurrentThread(JavaVM *vm, JNIEnv **penv, void *args)",
      "jint DetachCurrentThread(JavaVM *vm)",
      "jint GetEnv(JavaVM *vm, JNIEnv **penv, jint version)",
      "jint AttachCurrentThreadAsDaemon(JavaVM *vm, JNIEnv **penv, void *args)",
  };
  return table;
}

// ---- A program's native methods ----

const char* found_name(Found f) {
  switch (f) {
    case Found::Export: return "export";
    case Found::Overload: return "overload";
    case Found::Container: return "container";
    case Found::RegisterNatives: return "RegisterNatives";
  }
  return "";
}

std::string Native::java_name() const {
  std::string out = class_name.empty() ? method : class_name + "." + method;
  std::optional<Method> m;
  if (descriptor) {
    m = parse_descriptor(*descriptor);
  } else if (arguments) {
    m = parse_descriptor(*arguments, true);
  }
  if (!m) return out + "(…)";
  out += "(";
  for (std::size_t i = 0; i < m->parameters.size(); ++i) out += (i == 0 ? "" : ", ") + m->parameters[i].java;
  return out + ")";
}

namespace {

/// A symbol's name as JNI would have it: Windows x86's "_Java_…@8" and Mach-O's "_Java_…" undone.
std::string jni_symbol(std::string name) {
  if (name.starts_with("_Java_") || name.starts_with("_JNI_")) name.erase(0, 1);
  if (const std::size_t at = name.rfind('@'); at != std::string::npos && at + 1 < name.size() &&
                                              std::all_of(name.begin() + static_cast<std::ptrdiff_t>(at) + 1, name.end(), [](char c) { return std::isdigit(static_cast<unsigned char>(c)) != 0; })) {
    name.erase(at);
  }
  return name;
}

bool is_hook(const std::string& name) {
  return name == "JNI_OnLoad" || name == "JNI_OnUnload" || name.starts_with("JNI_OnLoad_") || name.starts_with("JNI_OnUnload_");
}

bool ends_with_ignoring_case(std::string_view s, std::string_view tail) {
  return s.size() >= tail.size() && std::ranges::equal(s.substr(s.size() - tail.size()), tail, [](char a, char b) {
           return std::tolower(static_cast<unsigned char>(a)) == std::tolower(static_cast<unsigned char>(b));
         });
}

/// The descriptors of the classes in the program's container, for the `Java_` functions found.
void from_container(const program::Program& p, std::vector<Native>& natives) {
  const auto fsrl = p.option("Program Information", "FSRL");
  if (!fsrl || !analysis::from_container(*fsrl)) return;
  std::set<std::string, std::less<>> classes;
  for (const Native& n : natives) classes.insert(n.class_name);
  std::map<std::pair<std::string, std::string>, std::vector<Declared>> declared;
  const auto keep = [&](Result<std::vector<Declared>> found) {
    if (!found) return;
    for (Declared& d : *found) {
      if (classes.contains(d.class_name)) declared[{d.class_name, d.method}].push_back(std::move(d));
    }
  };
  (void)container_files(
      *fsrl, [](std::string_view path) { return ends_with_ignoring_case(path, ".dex") || ends_with_ignoring_case(path, ".class"); },
      [&](std::string_view path, std::span<const std::byte> bytes) { keep(ends_with_ignoring_case(path, ".dex") ? dex_natives(bytes) : class_natives(bytes)); });
  for (Native& n : natives) {
    const auto it = declared.find({n.class_name, n.method});
    if (it == declared.end()) continue;
    const Declared* match = nullptr;
    if (n.arguments) {
      // An overload's: the one of those arguments.
      for (const Declared& d : it->second) {
        const std::size_t close = d.descriptor.find(')');
        if (close != std::string::npos && d.descriptor.substr(1, close - 1) == *n.arguments) match = &d;
      }
    } else if (it->second.size() == 1) {
      match = &it->second.front();
    }
    if (match == nullptr) continue;
    n.descriptor = match->descriptor;
    n.is_static = match->is_static;
    n.found = Found::Container;
  }
}

/// JNINativeMethod arrays in initialized data that isn't code: runs of {name, signature, fnPtr}
/// whose strings are a method's name and descriptor and whose pointer is into code.
void tables(listing::ListingModel& model, const FindOptions& options, std::vector<Native>& out) {
  const program::Program& p = model.program();
  const int ptr = p.pointer_size();
  if (ptr != 4 && ptr != 8) return;
  const auto step = static_cast<std::uint64_t>(ptr);
  const bool big = p.big_endian();
  const bool arm = p.language().processor == "ARM";
  const program::AddressSpace* space = p.addresses().default_space();
  const auto read_ptr = [&](std::uint64_t at) -> std::optional<std::uint64_t> {
    const std::vector<std::uint8_t> b = model.bytes(program::Address{space, at}, ptr);
    if (static_cast<int>(b.size()) != ptr) return std::nullopt;
    std::uint64_t v = 0;
    for (int i = 0; i < ptr; ++i) v |= static_cast<std::uint64_t>(b[static_cast<std::size_t>(big ? ptr - 1 - i : i)]) << (8 * i);
    return v;
  };
  const auto read_string = [&](std::uint64_t at, char first) -> std::optional<std::string> {
    const std::vector<std::uint8_t> b = model.bytes(program::Address{space, at}, 256);
    if (b.empty() || (first != '\0' && b[0] != static_cast<std::uint8_t>(first))) return std::nullopt;
    std::string s;
    for (const std::uint8_t c : b) {
      if (c == 0) return s;
      if (c < 0x20 || c >= 0x7f) return std::nullopt;
      s += static_cast<char>(c);
    }
    return std::nullopt;
  };
  const auto method_at = [&](std::uint64_t at) -> std::optional<Native> {
    const auto fn = read_ptr(at + 2 * step);
    if (!fn || *fn == 0) return std::nullopt;
    const std::uint64_t entry = arm ? *fn & ~std::uint64_t{1} : *fn;
    const program::MemoryBlock* code = p.block_at(program::Address{space, entry});
    if (code == nullptr || (code->flags & program::MemoryBlock::Execute) == 0 || !code->initialized()) return std::nullopt;
    const auto sig_ptr = read_ptr(at + step);
    const auto name_ptr = read_ptr(at);
    if (!sig_ptr || !name_ptr) return std::nullopt;
    auto sig = read_string(*sig_ptr, '(');
    if (!sig || !parse_descriptor(*sig)) return std::nullopt;
    auto name = read_string(*name_ptr, '\0');
    if (!name || name->empty() || std::isdigit(static_cast<unsigned char>((*name)[0])) != 0 ||
        !std::ranges::all_of(*name, [](char c) { return std::isalnum(static_cast<unsigned char>(c)) != 0 || c == '_' || c == '$'; })) {
      return std::nullopt;
    }
    Native n;
    n.method = std::move(*name);
    n.descriptor = std::move(*sig);
    n.function = program::Address{space, entry};
    n.found = Found::RegisterNatives;
    n.pointer = *fn;
    return n;
  };
  for (const program::MemoryBlock& b : p.blocks()) {
    if (b.start.space != space || !b.initialized() || (b.flags & program::MemoryBlock::Execute) != 0 || b.length < 3 * step) continue;
    if (options.canceled && options.canceled()) return;
    // From the block's first aligned slot.
    std::uint64_t at = (b.start.offset + step - 1) / step * step;
    const std::uint64_t end = b.start.offset + b.length;
    while (at + 3 * step <= end) {
      auto first = method_at(at);
      if (!first) {
        at += step;
        continue;
      }
      const program::Address table{space, at};
      first->table = table;
      out.push_back(std::move(*first));
      at += 3 * step;
      while (at + 3 * step <= end) {
        auto next = method_at(at);
        if (!next) break;
        next->table = table;
        out.push_back(std::move(*next));
        at += 3 * step;
      }
    }
  }
}

}  // namespace

std::vector<Native> find_natives(listing::ListingModel& model, const FindOptions& options) {
  std::vector<Native> out;
  bool hooks = false;
  for (const auto& [entry, f] : model.functions().entries()) {
    if (f->symbol == nullptr) continue;
    const std::string name = jni_symbol(model.symbols().name(*f->symbol));
    if (is_hook(name)) hooks = true;
    auto n = demangle(name);
    if (!n) continue;
    Native native;
    native.class_name = std::move(n->class_name);
    native.method = std::move(n->method);
    native.arguments = std::move(n->arguments);
    native.function = entry;
    native.symbol = model.symbols().name(*f->symbol);
    native.found = native.arguments ? Found::Overload : Found::Export;
    out.push_back(std::move(native));
  }
  if (out.empty() && !hooks) return out;
  if (options.container && !out.empty()) from_container(model.program(), out);
  if (options.tables) tables(model, options, out);
  return out;
}

}  // namespace jni

namespace {

using program::Address;
using program::AddressSet;
using edit::DataTypePtr;

constexpr const char* kName = "JNI Natives";
constexpr const char* kContainerOption = "Read Descriptors From Container";
constexpr const char* kDecompileOption = "Find Parameters With Decompiler";
const edit::TypeMaker::Path kCategory = {"jni"};
const edit::TypeMaker::Path kFunctions = {"jni", "functions"};

/// The JNI's types, made in the program's manager, then stored (what the program has of them
/// already kept).
class Types {
 public:
  explicit Types(edit::TypeMaker& maker) : m_(maker) {}

  Result<void> make() {
    // The primitives at the sizes every JNI gives them (jint 32 bits, jlong 64).
    for (const auto& [name, base] : std::vector<std::pair<const char*, const char*>>{{"jboolean", "UnsignedCharDataType"},
                                                                                     {"jbyte", "SignedCharDataType"},
                                                                                     {"jchar", "UnsignedShortDataType"},
                                                                                     {"jshort", "ShortDataType"},
                                                                                     {"jint", "IntegerDataType"},
                                                                                     {"jlong", "LongLongDataType"},
                                                                                     {"jfloat", "FloatDataType"},
                                                                                     {"jdouble", "DoubleDataType"}}) {
      if (auto r = typedef_of(name, m_.builtin(base)); !r) return r;
    }
    if (auto r = typedef_of("jsize", named_.at("jint")); !r) return r;
    // References: pointers to opaque structures, and typedefs of jobject.
    for (const char* opaque : {"_jobject", "_jfieldID", "_jmethodID"}) {
      DataTypePtr s = m_.structure(kCategory, opaque, 0);
      m_.set_default_packing(*s);
      named_[opaque] = s;
      order_.emplace_back(opaque);
    }
    for (const auto& [name, target] : std::vector<std::pair<const char*, const char*>>{{"jobject", "_jobject"}, {"jfieldID", "_jfieldID"}, {"jmethodID", "_jmethodID"}}) {
      auto p = m_.pointer(named_.at(target));
      if (!p) return std::unexpected(p.error());
      if (auto r = typedef_of(name, *p); !r) return r;
    }
    for (const char* name : {"jclass", "jthrowable", "jstring", "jarray", "jweak"}) {
      if (auto r = typedef_of(name, named_.at("jobject")); !r) return r;
    }
    for (const char* name : {"jbooleanArray", "jbyteArray", "jcharArray", "jshortArray", "jintArray", "jlongArray", "jfloatArray", "jdoubleArray", "jobjectArray"}) {
      if (auto r = typedef_of(name, named_.at("jarray")); !r) return r;
    }
    // va_list as a parameter of it is passed: a pointer.
    auto void_ptr = m_.pointer(m_.builtin("VoidDataType"));
    if (!void_ptr) return std::unexpected(void_ptr.error());
    if (auto r = typedef_of("va_list", *void_ptr); !r) return r;
    DataTypePtr jvalue = m_.union_type(kCategory, "jvalue");
    for (const auto& [field, type] : std::vector<std::pair<const char*, const char*>>{
             {"z", "jboolean"}, {"b", "jbyte"}, {"c", "jchar"}, {"s", "jshort"}, {"i", "jint"}, {"j", "jlong"}, {"f", "jfloat"}, {"d", "jdouble"}, {"l", "jobject"}}) {
      if (auto r = m_.add(*jvalue, named_.at(type), -1, field, std::nullopt); !r) return r;
    }
    m_.set_default_packing(*jvalue);
    add_named("jvalue", jvalue);
    DataTypePtr ref_type = m_.enumeration(kCategory, "jobjectRefType", 4);
    for (const auto& [name, value] : std::vector<std::pair<const char*, int>>{{"JNIInvalidRefType", 0}, {"JNILocalRefType", 1}, {"JNIGlobalRefType", 2}, {"JNIWeakGlobalRefType", 3}}) {
      if (auto r = m_.add_value(*ref_type, name, value); !r) return r;
    }
    add_named("jobjectRefType", ref_type);
    auto char_ptr = m_.pointer(m_.builtin("CharDataType"));
    if (!char_ptr) return std::unexpected(char_ptr.error());
    DataTypePtr native = m_.structure(kCategory, "JNINativeMethod", 0);
    m_.set_default_packing(*native);
    for (const auto& [field, type] : std::vector<std::pair<const char*, DataTypePtr>>{{"name", *char_ptr}, {"signature", *char_ptr}, {"fnPtr", *void_ptr}}) {
      if (auto r = m_.add(*native, type, -1, field, std::nullopt); !r) return r;
    }
    add_named("JNINativeMethod", native);
    // The interfaces, with JNIEnv and JavaVM pointers to them.
    DataTypePtr env_struct = m_.structure(kCategory, "JNINativeInterface_", 0);
    m_.set_default_packing(*env_struct);
    DataTypePtr vm_struct = m_.structure(kCategory, "JNIInvokeInterface_", 0);
    m_.set_default_packing(*vm_struct);
    add_named("JNINativeInterface_", env_struct);
    add_named("JNIInvokeInterface_", vm_struct);
    for (const auto& [name, target] : std::vector<std::pair<const char*, DataTypePtr>>{{"JNIEnv", env_struct}, {"JavaVM", vm_struct}}) {
      auto p = m_.pointer(target);
      if (!p) return std::unexpected(p.error());
      if (auto r = typedef_of(name, *p); !r) return r;
    }
    if (auto r = fill(*env_struct, 4, jni::native_interface()); !r) return r;
    if (auto r = fill(*vm_struct, 3, jni::invoke_interface()); !r) return r;
    // JavaVMOption, JavaVMInitArgs and JavaVMAttachArgs, for the invocation API's callers.
    DataTypePtr option = m_.structure(kCategory, "JavaVMOption", 0);
    m_.set_default_packing(*option);
    for (const auto& [field, type] : std::vector<std::pair<const char*, DataTypePtr>>{{"optionString", *char_ptr}, {"extraInfo", *void_ptr}}) {
      if (auto r = m_.add(*option, type, -1, field, std::nullopt); !r) return r;
    }
    add_named("JavaVMOption", option);
    auto option_ptr = m_.pointer(option);
    if (!option_ptr) return std::unexpected(option_ptr.error());
    DataTypePtr init = m_.structure(kCategory, "JavaVMInitArgs", 0);
    m_.set_default_packing(*init);
    for (const auto& [field, type] : std::vector<std::pair<const char*, DataTypePtr>>{
             {"version", named_.at("jint")}, {"nOptions", named_.at("jint")}, {"options", *option_ptr}, {"ignoreUnrecognized", named_.at("jboolean")}}) {
      if (auto r = m_.add(*init, type, -1, field, std::nullopt); !r) return r;
    }
    add_named("JavaVMInitArgs", init);
    DataTypePtr attach = m_.structure(kCategory, "JavaVMAttachArgs", 0);
    m_.set_default_packing(*attach);
    for (const auto& [field, type] : std::vector<std::pair<const char*, DataTypePtr>>{{"version", named_.at("jint")}, {"name", *char_ptr}, {"group", named_.at("jobject")}}) {
      if (auto r = m_.add(*attach, type, -1, field, std::nullopt); !r) return r;
    }
    add_named("JavaVMAttachArgs", attach);
    return {};
  }

  /// Each stored, in the order made: a type of the same name already in /jni is kept.
  Result<void> store() {
    for (const std::string& name : order_) {
      auto stored = m_.resolve(named_.at(name), edit::ConflictHandler::Keep);
      if (!stored) return std::unexpected(stored.error());
      named_[name] = *stored;
    }
    return {};
  }

  [[nodiscard]] DataTypePtr named(const std::string& name) const {
    const auto it = named_.find(name);
    return it == named_.end() ? nullptr : it->second;
  }
  [[nodiscard]] std::optional<std::int64_t> id(const std::string& name) const {
    const DataTypePtr t = named(name);
    return t != nullptr ? t->program_id : std::nullopt;
  }

  /// A declaration in these types: "jint GetVersion(JNIEnv *env)".
  Result<DataTypePtr> function(std::string_view declaration, const edit::TypeMaker::Path& category) {
    tokens_ = lex(declaration);
    at_ = 0;
    auto ret = type();
    if (!ret) return ret;
    if (peek().empty()) return bad(declaration);
    const std::string name(peek());
    ++at_;
    DataTypePtr f = m_.function(category, name);
    if (peek() != "(") return bad(declaration);
    ++at_;
    std::vector<edit::DataType::Parameter> params;
    while (peek() != ")") {
      if (peek().empty()) return bad(declaration);
      if (!params.empty() || f->varargs) {
        if (peek() != ",") return bad(declaration);
        ++at_;
      }
      if (peek() == "...") {
        ++at_;
        f->varargs = true;
        continue;
      }
      auto t = type();
      if (!t) return t;
      std::optional<std::string> pname;
      if (peek() != "," && peek() != ")") {
        pname = std::string(peek());
        ++at_;
      }
      auto p = m_.parameter(pname, *t, std::nullopt);
      if (!p) return std::unexpected(p.error());
      params.push_back(std::move(*p));
    }
    if (auto r = m_.set_return(*f, *ret); !r) return std::unexpected(r.error());
    m_.set_arguments(*f, std::move(params));
    return f;
  }

 private:
  void add_named(const std::string& name, DataTypePtr t) {
    named_[name] = std::move(t);
    order_.push_back(name);
  }
  Result<void> typedef_of(const std::string& name, const DataTypePtr& base) {
    auto t = m_.typedef_type(kCategory, name, base);
    if (!t) return std::unexpected(t.error());
    add_named(name, *t);
    return {};
  }

  /// An interface: its reserved pointers, then a pointer to each function's definition.
  Result<void> fill(edit::DataType& s, int reserved, const std::vector<std::string>& functions) {
    auto void_ptr = m_.pointer(m_.builtin("VoidDataType"));
    if (!void_ptr) return std::unexpected(void_ptr.error());
    for (int i = 0; i < reserved; ++i) {
      if (auto r = m_.add(s, *void_ptr, -1, "reserved" + std::to_string(i), std::nullopt); !r) return r;
    }
    for (const std::string& d : functions) {
      auto f = function(d, kFunctions);
      if (!f) return std::unexpected(f.error());
      auto p = m_.pointer(*f);
      if (!p) return std::unexpected(p.error());
      if (auto r = m_.add(s, *p, -1, (*f)->name, std::nullopt); !r) return r;
    }
    return {};
  }

  static std::vector<std::string> lex(std::string_view text) {
    std::vector<std::string> out;
    for (std::size_t i = 0; i < text.size();) {
      const char c = text[i];
      if (std::isspace(static_cast<unsigned char>(c)) != 0) {
        ++i;
      } else if (std::isalnum(static_cast<unsigned char>(c)) != 0 || c == '_') {
        std::size_t j = i;
        while (j < text.size() && (std::isalnum(static_cast<unsigned char>(text[j])) != 0 || text[j] == '_')) ++j;
        out.emplace_back(text.substr(i, j - i));
        i = j;
      } else if (text.substr(i, 3) == "...") {
        out.emplace_back("...");
        i += 3;
      } else {
        out.emplace_back(1, c);
        ++i;
      }
    }
    return out;
  }
  [[nodiscard]] std::string_view peek() const { return at_ < tokens_.size() ? std::string_view(tokens_[at_]) : std::string_view(); }
  static Result<DataTypePtr> bad(std::string_view d) { return fail(Errc::Internal, "a JNI declaration: " + std::string(d)); }

  /// A type, "const" dropped, then its pointers.
  Result<DataTypePtr> type() {
    while (peek() == "const") ++at_;
    const std::string word(peek());
    ++at_;
    DataTypePtr t;
    if (word == "void") {
      t = m_.builtin("VoidDataType");
    } else if (word == "char") {
      t = m_.builtin("CharDataType");
    } else {
      t = named(word);
    }
    if (t == nullptr) return fail(Errc::Internal, "a JNI declaration's type: " + word);
    while (peek() == "const") ++at_;
    while (peek() == "*") {
      ++at_;
      auto p = m_.pointer(t);
      if (!p) return p;
      t = *p;
      while (peek() == "const") ++at_;
    }
    return t;
  }

  edit::TypeMaker& m_;
  std::map<std::string, DataTypePtr> named_;
  std::vector<std::string> order_;  ///< what's stored, in the order made
  std::vector<std::string> tokens_;
  std::size_t at_ = 0;
};

/// A C identifier for a Java name.
std::string c_name(const std::string& java) {
  std::string out;
  for (const char c : java) out += std::isalnum(static_cast<unsigned char>(c)) != 0 || c == '_' ? c : '_';
  if (out.empty() || std::isdigit(static_cast<unsigned char>(out[0])) != 0) out.insert(0, "_");
  return out;
}

class JniAnalyzer final : public Analyzer {
 public:
  JniAnalyzer()
      : Analyzer(kName,
                 "Types a native library's JNI side: the JNI types in /jni, Java_ functions as their Java methods, JNI_OnLoad and JNI_OnUnload, and the "
                 "functions RegisterNatives tables name.",
                 AnalyzerType::Function) {
    // After Decompiler Parameter ID, which would reset what this applies, and whose parameters
    // this keeps where a method's aren't known.
    set_priority(priority::kDataTypePropagation + 3);
    set_one_time();
    set_default_enabled(true);
    add_option({kContainerOption, true,
                "Read the descriptors of Java_ functions from the DEX and class files of the container (an APK or a jar) the program was imported from", {}});
    add_option({kDecompileOption, true,
                "Where a Java_ function's arguments aren't known and nothing has found its parameters, find them with the decompiler (as Decompiler Parameter ID "
                "does) before typing env and the object or class; off, those two are followed by \"...\"",
                {}});
  }

  [[nodiscard]] bool can_analyze(const program::Program& p) const override {
    const std::string format = p.option("Program Information", "Executable Format").value_or("");
    return format.find("ELF") != std::string::npos || format.find("Portable Executable") != std::string::npos || format.find("Mach-O") != std::string::npos;
  }

  Result<bool> added(Manager& manager, const AddressSet& set) override {
    listing::ListingModel& model = manager.model();
    // The first time a session: every function, and the tables. After it, the functions added
    // since that it hasn't seen.
    const bool first = !started_;
    started_ = true;
    std::vector<std::pair<Address, std::string>> hooks;
    bool fresh = first;
    for (const auto& [entry, f] : model.functions().entries()) {
      if (f->symbol == nullptr || handled_.contains(entry) || (!first && !set.contains(entry))) continue;
      std::string name = model.symbols().name(*f->symbol);
      if (name.starts_with("_JNI_") || name.starts_with("_Java_")) name.erase(0, 1);
      if (const std::size_t at = name.rfind('@'); at != std::string::npos) name.erase(at);
      if (name == "JNI_OnLoad" || name.starts_with("JNI_OnLoad_")) hooks.emplace_back(entry, "jint JNI_OnLoad(JavaVM *vm, void *reserved)");
      if (name == "JNI_OnUnload" || name.starts_with("JNI_OnUnload_")) hooks.emplace_back(entry, "void JNI_OnUnload(JavaVM *vm, void *reserved)");
      if (name.starts_with("Java_")) fresh = true;
    }
    if (!fresh && hooks.empty() && pending_.empty()) return true;
    std::vector<jni::Native> natives;
    if (fresh || !hooks.empty()) {
      jni::FindOptions options;
      options.container = option_bool(kContainerOption);
      options.tables = first;
      options.canceled = [&manager] { return manager.monitor().canceled(); };
      natives = jni::find_natives(model, options);
      std::erase_if(natives, [&](const jni::Native& n) { return !n.table && (handled_.contains(n.function) || (!first && !set.contains(n.function))); });
    }
    for (const jni::Native& n : natives) handled_.insert(n.function);
    for (const auto& hook : hooks) handled_.insert(hook.first);
    // The functions a table names that weren't functions: made now, typed the next time (once
    // what runs before this on a new function, Decompiler Parameter ID, has had them).
    std::set<Address> made;
    for (const jni::Native& n : natives) {
      if (n.found != jni::Found::RegisterNatives || model.function_at(n.function) != nullptr) continue;
      auto start = set_target_context(manager, Address{n.function.space, n.pointer});
      if (!start) return std::unexpected(start.error());
      AddressSet at;
      at.add(*start, *start);
      if (auto r = disassemble(manager, at); !r) return std::unexpected(r.error());
      auto created = create_function(manager, *start);
      if (!created) return std::unexpected(created.error());
      if (*created) made.insert(n.function);
    }
    std::vector<jni::Native> typed_later;
    for (const jni::Native& n : natives) {
      if (made.contains(n.function)) typed_later.push_back(n);
    }
    std::erase_if(natives, [&](const jni::Native& n) { return made.contains(n.function); });
    natives.insert(natives.end(), std::make_move_iterator(pending_.begin()), std::make_move_iterator(pending_.end()));
    pending_ = std::move(typed_later);
    if (natives.empty() && hooks.empty() && made.empty()) return true;
    if (manager.monitor().canceled()) return false;
    // The parameters of Java_ functions whose methods' aren't known, as the decompiler finds them.
    std::vector<Address> unknown;
    for (const jni::Native& n : natives) {
      if (n.descriptor || n.arguments) continue;
      const program::Function* f = model.function_at(n.function);
      if (f != nullptr && changeable(model, *f) && model.functions().signature_source(*f) == model.symbols().default_source &&
          model.functions().parameters(*f).size() < 2) {
        unknown.push_back(n.function);
      }
    }
    if (!option_bool(kDecompileOption)) unknown.clear();
    auto committed = commit_parameters(manager, unknown);
    if (!committed) return std::unexpected(committed.error());

    edit::Editor& ed = manager.editor();
    edit::TypeMaker maker(ed);
    Types types(maker);
    if (auto r = manager.step(kName, [&]() -> Result<void> {
          if (auto made = types.make(); !made) return made;
          return types.store();
        });
        !r) {
      return std::unexpected(r.error());
    }
    // The tables laid down, the first time.
    std::vector<jni::Native> tables;
    if (first) {
      for (const auto* group : {&natives, &pending_}) {
        for (const jni::Native& n : *group) {
          if (n.table) tables.push_back(n);
        }
      }
    }
    std::set<Address> laid;
    for (const jni::Native& n : tables) {
      if (!n.table || laid.contains(*n.table)) continue;
      laid.insert(*n.table);
      const auto count = std::ranges::count_if(tables, [&](const jni::Native& m) { return m.table == n.table; });
      const auto id = types.id("JNINativeMethod");
      if (!id) continue;
      // One there already (the debug info's): left as it is.
      if (const program::DefinedData* d = model.defined_data_containing(*n.table); d != nullptr && d->address == *n.table) {
        auto there = maker.stored(d->type);
        if (there && *there != nullptr && edit::TypeMaker::name_of(**there).starts_with("JNINativeMethod")) continue;
      }
      auto r = manager.step(kName, [&]() -> Result<void> {
        if (auto data = ed.apply_data(*n.table, edit::TypeSpec::array(edit::TypeSpec::stored(*id), static_cast<int>(count)), model, edit::ClearData::Default); !data) {
          manager.log(name(), "No JNINativeMethod table at " + program::ghidra_address_string(*n.table) + ": " + data.error().message);
        }
        return {};
      });
      if (!r) return std::unexpected(r.error());
    }
    // The functions typed and commented, in a step.
    bool canceled = false;
    auto typed = manager.step(kName, [&]() -> Result<void> {
      for (const auto& [entry, declaration] : hooks) {
        const program::Function* f = model.function_at(entry);
        if (f == nullptr || !changeable(model, *f)) continue;
        if (auto r = apply(manager, types, f->symbol->id, declaration, false); !r) return r;
      }
      for (const jni::Native& n : natives) {
        if (manager.monitor().canceled()) {
          canceled = true;
          return {};
        }
        if (auto r = type_native(manager, types, n, committed->contains(n.function)); !r) return r;
      }
      return {};
    });
    if (!typed) return std::unexpected(typed.error());
    return !canceled;
  }

 private:
  void analysis_ended(Manager&) override {
    started_ = false;
    handled_.clear();
    pending_.clear();
  }

  /// What analysis may change of a function's signature: not a person's, nor the debug info's.
  [[nodiscard]] static bool changeable(const listing::ListingModel& model, const program::Function& f) {
    const program::SymbolTable& s = model.symbols();
    const int source = model.functions().signature_source(f);
    return !f.thunked && !f.external && (source == s.default_source || source == s.analysis_source);
  }

  /// Decompiler Parameter ID's work for these functions alone: the ones whose parameters it
  /// committed.
  Result<std::set<Address>> commit_parameters(Manager& manager, const std::vector<Address>& entries) {
    std::set<Address> done;
    if (entries.empty() || manager.decompiler().binary.empty()) return done;
    listing::ListingModel& model = manager.model();
    auto pool = decomp::DecompilerPool::open(model, analysis_pool_options(manager));
    if (!pool) return std::unexpected(pool.error());
    auto setup = std::make_shared<decomp::DecompileSetup>();
    setup->options = decomp::analysis_decompile_options(false);
    setup->syntax_tree = false;
    setup->c_code = false;
    setup->timeout = std::chrono::seconds(60);
    std::mutex mutex;
    std::map<Address, decomp::Decompiled> results;
    for (const Address& entry : entries) {
      const program::Function* f = model.function_at(entry);
      if (f == nullptr) continue;
      (*pool)->submit(*f, decomp::DecompilerPool::Priority::Batch,
                      [&, entry](const program::Function&, Result<decomp::Decompiled> result) {
                        if (!result) return;
                        const std::lock_guard<std::mutex> lock(mutex);
                        results.emplace(entry, std::move(*result));
                      },
                      setup);
    }
    (*pool)->wait();
    const decomp::Ids ids(manager.program().profile());
    auto r = manager.step(kName, [&]() -> Result<void> {
      for (const auto& [entry, result] : results) {
        if (result.status != decomp::Decompiled::Status::Ok) continue;
        auto decoded = decomp::decode_function(ids, manager.program().addresses(), result.output);
        if (!decoded) continue;
        const program::Function* f = model.function_at(entry);
        if (f == nullptr) continue;
        if (auto c = manager.editor().commit_analyzed_parameters(f->symbol->id, *decoded, false); !c) {
          manager.log(name(), c.error().message);
          continue;
        }
        done.insert(entry);
      }
      return {};
    });
    if (!r) return std::unexpected(r.error());
    return done;
  }

  /// A declaration applied as ApplyFunctionSignatureCmd applies one: the convention kept, a
  /// default name renamed where asked. Inside the caller's step.
  Result<void> apply(Manager& manager, Types& types, std::int64_t id, const std::string& declaration, bool rename, bool undefined_return = false) {
    edit::Editor& ed = manager.editor();
    auto def = types.function(declaration, {});
    if (!def) return std::unexpected(def.error());
    if (undefined_return) (*def)->target = nullptr;
    auto applied = ed.apply_signature(id, **def, ed.analysis_source(), {.rename_if_default = rename, .preserve_convention = true});
    if (!applied) return std::unexpected(applied.error());
    if (applied->kind != edit::Editor::PrototypeOutcome::Kind::Applied) manager.log(name(), "JNI signature not applied: " + declaration + ": " + applied->message);
    return {};
  }

  /// A native method's function typed and commented: the whole signature where its arguments are
  /// known; else env and the object or class over what the decompiler found, or followed by
  /// "..." where it found nothing. Inside the caller's step: what the model has of the function is
  /// as it was before.
  Result<void> type_native(Manager& manager, Types& types, const jni::Native& n, bool committed) {
    listing::ListingModel& model = manager.model();
    edit::Editor& ed = manager.editor();
    const program::Function* f = model.function_at(n.function);
    if (f == nullptr) return {};
    const std::int64_t id = f->symbol->id;
    const bool is_static = n.is_static.value_or(false);
    const std::string receiver = !n.is_static ? "jobject thiz_or_clazz" : is_static ? "jclass clazz" : "jobject thiz";
    const std::string fname = n.found == jni::Found::RegisterNatives ? c_name(n.method) : "f";
    if (changeable(model, *f)) {
      std::optional<jni::Method> m;
      if (n.descriptor) {
        m = jni::parse_descriptor(*n.descriptor);
      } else if (n.arguments) {
        m = jni::parse_descriptor(*n.arguments, true);
      }
      if (m) {
        std::string decl = (m->result ? m->result->jni : std::string("void")) + " " + fname + "(JNIEnv *env, " + receiver;
        for (std::size_t i = 0; i < m->parameters.size(); ++i) decl += ", " + m->parameters[i].jni + " arg" + std::to_string(i + 1);
        decl += ")";
        if (auto r = apply(manager, types, id, decl, n.found == jni::Found::RegisterNatives, !m->result); !r) return r;
      } else {
        const std::vector<program::Variable> params = model.functions().parameters(*f);
        const bool known = committed || model.functions().signature_source(*f) != model.symbols().default_source;
        if (params.size() >= 2 && params[0].symbol != 0 && params[1].symbol != 0) {
          // Retyped and renamed, the rest left as found.
          const auto env = types.id("JNIEnv");
          const auto object = types.id(is_static && n.is_static ? "jclass" : "jobject");
          if (!env || !object) return {};
          for (const auto& [param, type, pname] : {std::tuple{params[0].symbol, edit::TypeSpec::pointer(edit::TypeSpec::stored(*env)), std::string("env")},
                                                   std::tuple{params[1].symbol, edit::TypeSpec::stored(*object), receiver.substr(receiver.find(' ') + 1)}}) {
            if (auto t = ed.retype_variable(param, type, false, ed.analysis_source()); !t) {
              manager.log(name(), "JNI parameter not retyped at " + program::ghidra_address_string(n.function) + ": " + t.error().message);
              continue;
            }
            (void)ed.rename_symbol(param, pname, ed.analysis_source());
          }
        } else {
          // Nothing more used than these, or nothing known of what follows them.
          const std::string decl = "void f(JNIEnv *env, " + receiver + (known ? ")" : ", ...)");
          if (auto r = apply(manager, types, id, decl, false, true); !r) return r;
        }
      }
    }
    // A plate comment, after what one there says (a demangler's, a person's).
    std::string text = "JNI native method " + n.java_name();
    if (n.descriptor) text += "\nDescriptor " + *n.descriptor + (n.found == jni::Found::Container ? ", from its class" : "");
    if (n.table) text += "\nRegistered by the RegisterNatives table at " + program::ghidra_address_string(*n.table);
    auto existing = ed.comment(n.function, edit::CommentKind::Plate);
    if (!existing) return std::unexpected(existing.error());
    if (!*existing || (*existing)->empty()) return ed.set_comment(n.function, edit::CommentKind::Plate, text);
    if ((*existing)->find("JNI native method ") != std::string::npos) return {};  // this ran before
    return ed.set_comment(n.function, edit::CommentKind::Plate, **existing + "\n" + text);
  }

  bool started_ = false;
  std::set<Address> handled_;          ///< the functions seen this session
  std::vector<jni::Native> pending_;  ///< what a table names, made a function last time
};

}  // namespace

void add_jni_analyzers(std::vector<std::unique_ptr<Analyzer>>& out) { out.push_back(std::make_unique<JniAnalyzer>()); }

}  // namespace geryon::analysis
