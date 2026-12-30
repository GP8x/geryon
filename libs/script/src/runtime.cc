#include "geryon/script/runtime.hh"

#define PY_SSIZE_T_CLEAN
#include <Python.h>

#include <atomic>
#include <cstring>
#include <system_error>
#include <utility>

#include "embedded_sources.hh"
#include "host.hh"
#include "view.hh"

#if PY_VERSION_HEX < 0x030C0000
#error "Geryon embeds CPython 3.12 or newer"
#endif

// The native half of the package (module.cc), built in rather than found on disk.
extern "C" PyObject* PyInit__geryon();

namespace geryon::script {

namespace {

std::atomic<bool> g_started{false};
/// Set before any Python runs and cleared once none can: read without a lock.

/// Python's lock for a scope, from whichever thread.
class Gil {
 public:
  Gil() : state_(PyGILState_Ensure()) {}
  ~Gil() { PyGILState_Release(state_); }
  Gil(const Gil&) = delete;
  Gil& operator=(const Gil&) = delete;

 private:
  PyGILState_STATE state_;
};

/// A reference this scope owns.
class Ref {
 public:
  explicit Ref(PyObject* object = nullptr) : object_(object) {}
  ~Ref() { Py_XDECREF(object_); }
  Ref(const Ref&) = delete;
  Ref& operator=(const Ref&) = delete;
  [[nodiscard]] PyObject* get() const { return object_; }
  [[nodiscard]] PyObject* release() { return std::exchange(object_, nullptr); }
  explicit operator bool() const { return object_ != nullptr; }

 private:
  PyObject* object_;
};

/// Text as Python takes a command line's or a path's: the file system's encoding, with what
/// doesn't decode kept as surrogates.
[[nodiscard]] PyObject* text_object(std::string_view text) { return PyUnicode_DecodeFSDefaultAndSize(text.data(), static_cast<Py_ssize_t>(text.size())); }

/// The exception that's set, as Python would print it, and clears it.
[[nodiscard]] std::string take_error() {
  if (PyErr_Occurred() == nullptr) return "unknown error";
  Ref error(PyErr_GetRaisedException());
  std::string text;
  Ref traceback(PyImport_ImportModule("traceback"));
  if (traceback) {
    Ref lines(PyObject_CallMethod(traceback.get(), "format_exception", "O", error.get()));
    Ref empty(PyUnicode_FromString(""));
    if (lines && empty) {
      Ref joined(PyUnicode_Join(empty.get(), lines.get()));
      if (joined) {
        Py_ssize_t size = 0;
        if (const char* utf8 = PyUnicode_AsUTF8AndSize(joined.get(), &size)) text.assign(utf8, static_cast<std::size_t>(size));
      }
    }
  }
  PyErr_Clear();
  if (text.empty()) {
    Ref shown(PyObject_Str(error.get()));
    if (const char* utf8 = shown ? PyUnicode_AsUTF8(shown.get()) : nullptr) text = utf8;
    PyErr_Clear();
  }
  return text.empty() ? "unknown error" : text;
}

/// Finds the package's Python modules inside the application: a finder and loader over the table
/// the build embedded, with the sources kept for tracebacks.
constexpr const char* kBootstrap = R"py(
import importlib.abc
import importlib.util
import sys


class _GeryonSources(importlib.abc.MetaPathFinder, importlib.abc.InspectLoader):
    def __init__(self, sources):
        self._sources = sources

    def find_spec(self, fullname, path=None, target=None):
        entry = self._sources.get(fullname)
        if entry is None:
            return None
        return importlib.util.spec_from_loader(fullname, self, origin=entry[0], is_package=entry[1])

    def is_package(self, fullname):
        return self._sources[fullname][1]

    def get_source(self, fullname):
        return self._sources[fullname][2]

    def get_code(self, fullname):
        entry = self._sources[fullname]
        return compile(entry[2], entry[0], "exec", dont_inherit=True)


sys.meta_path.insert(0, _GeryonSources(_sources))
)py";

[[nodiscard]] Result<void> install_package() {
  Ref sources(PyDict_New());
  if (!sources) return fail(Errc::Internal, take_error());
  for (std::size_t i = 0; i < detail::kEmbeddedSourceCount; ++i) {
    const detail::EmbeddedSource& source = detail::kEmbeddedSources[i];
    const std::string origin = std::string("<geryon>/") + source.filename;
    Ref entry(Py_BuildValue("(sOs)", origin.c_str(), source.package ? Py_True : Py_False, source.text));
    if (!entry || PyDict_SetItemString(sources.get(), source.module, entry.get()) != 0) return fail(Errc::Internal, take_error());
  }
  Ref globals(PyDict_New());
  if (!globals || PyDict_SetItemString(globals.get(), "__builtins__", PyEval_GetBuiltins()) != 0 ||
      PyDict_SetItemString(globals.get(), "_sources", sources.get()) != 0) {
    return fail(Errc::Internal, take_error());
  }
  Ref name(PyUnicode_FromString("_geryon_bootstrap"));
  if (!name || PyDict_SetItemString(globals.get(), "__name__", name.get()) != 0) return fail(Errc::Internal, take_error());
  Ref done(PyRun_String(kBootstrap, Py_file_input, globals.get(), globals.get()));
  if (!done) return fail(Errc::Internal, take_error());
  return {};
}

}  // namespace

Result<std::unique_ptr<Runtime>> Runtime::start(Options options) {
  if (g_started.exchange(true)) return fail(Errc::Unsupported, "Python starts once in a process, and it has been started");
  if (PyImport_AppendInittab("_geryon", &PyInit__geryon) != 0) return fail(Errc::Internal, "the _geryon module couldn't be registered");

  // Isolated: nothing of the environment (PYTHONPATH, PYTHONHOME, the user's site directory)
  // changes what the application's Python is. The system's packages stay importable. Text is
  // UTF-8 whatever the locale says, as it is everywhere else in Geryon.
  PyPreConfig preconfig;
  PyPreConfig_InitIsolatedConfig(&preconfig);
  preconfig.utf8_mode = 1;
  if (PyStatus started = Py_PreInitialize(&preconfig); PyStatus_Exception(started)) {
    return fail(Errc::Internal, std::string("Python didn't start: ") + (started.err_msg != nullptr ? started.err_msg : "unknown error"));
  }
  PyConfig config;
  PyConfig_InitIsolatedConfig(&config);
  config.install_signal_handlers = options.signal_handlers ? 1 : 0;
  config.parse_argv = 0;
  config.site_import = 1;
  config.write_bytecode = 0;  // no __pycache__ beside the user's scripts
  PyStatus status = PyConfig_SetBytesString(&config, &config.program_name, options.program_name.c_str());
  std::error_code ignored;
  if (!PyStatus_Exception(status) && std::filesystem::exists(GERYON_PYTHON_EXECUTABLE, ignored)) {
    status = PyConfig_SetBytesString(&config, &config.executable, GERYON_PYTHON_EXECUTABLE);
  }
  if (!PyStatus_Exception(status)) status = Py_InitializeFromConfig(&config);
  PyConfig_Clear(&config);
  if (PyStatus_Exception(status)) {
    return fail(Errc::Internal, std::string("Python didn't start: ") + (status.err_msg != nullptr ? status.err_msg : "unknown error"));
  }

  // From here the interpreter is up and this thread holds its lock; the Runtime's destructor
  // takes it down again, whatever fails below.
  std::unique_ptr<Runtime> runtime(new Runtime);
  detail::set_output(std::move(options.output));
  detail::set_ui(std::move(options.ui));
  detail::Host::get().set_store(options.settings);
  detail::Host::get().set_ambient(std::move(options.ambient));
  detail::Host::get().set_ai_service(std::move(options.ai_service));
  // threading takes the thread that first imports it for the main thread. Here that is the thread
  // that started Python, and will stop it; were it a script's own thread, gone by then,
  // finalizing would leave what was imported before it unfreed.
  if (Ref threading(PyImport_ImportModule("threading")); !threading) {
    return fail(Errc::Internal, "Python's threading module couldn't be imported: " + take_error());
  }
  if (auto installed = install_package(); !installed) {
    return fail(Errc::Internal, "the geryon package couldn't be set up: " + installed.error().message);
  }
  Ref host(PyImport_ImportModule("geryon._host"));
  if (!host) return fail(Errc::Internal, "the geryon package couldn't be imported: " + take_error());
  Ref streams(PyObject_CallMethod(host.get(), "install_output", nullptr));
  if (!streams) return fail(Errc::Internal, "scripts' output couldn't be set up: " + take_error());
  Ref package(PyImport_ImportModule("geryon"));
  Ref canceled(package ? PyObject_GetAttrString(package.get(), "Canceled") : nullptr);
  if (!canceled) return fail(Errc::Internal, "gy.Canceled couldn't be found: " + take_error());
  runtime->canceled_ = canceled.release();
  runtime->host_ = host.release();
  detail::Host::get().set_running(true);
  runtime->thread_state_ = PyEval_SaveThread();
  return runtime;
}

Runtime::~Runtime() {
  if (thread_state_ != nullptr) PyEval_RestoreThread(static_cast<PyThreadState*>(thread_state_));
  detail::Host::get().set_running(false);  // nothing asks Python for anything from here on
  detail::Host::get().close_projects();  // what scripts left open, and their locks
  Py_XDECREF(static_cast<PyObject*>(host_));
  Py_XDECREF(static_cast<PyObject*>(canceled_));
  Py_FinalizeEx();
  detail::set_output({});
  detail::set_ui({});
  detail::Host::get().set_store(nullptr);
  detail::Host::get().set_declarable(nullptr);
  detail::Host::get().set_ambient({});
  detail::Host::get().set_ai_service({});
}

bool Runtime::in_run(std::string label, const RunContext* context, RunControl& control, const std::function<void()>& body) {
  Gil gil;
  // What the application changed since the last run or input is taken up before this one.
  detail::Host::get().sync_views();
  if (context != nullptr && !context->label.empty()) label = context->label;
  // The console's control is for what runs now: a cancel of what ran before is forgotten. A
  // run's own, canceled before it started, ends it at once.
  if (&control == &console_) control.canceled_.store(false);
  if (control.canceled_.load()) return false;
  // A run of its own, on this thread, for what it writes, prints and shows.
  struct Done {
    RunControl& control;
    detail::Host::Run previous;
    ~Done() {
      control.thread_.store(0);  // with Python's lock held, as cancel() reads it
      detail::Host::current() = std::move(previous);
    }
  } done{control, detail::Host::get().start_run(std::move(label), &control, context)};
  control.thread_.store(PyThread_get_thread_ident());
  body();
  return true;
}

Outcome Runtime::call_host(const char* function, std::string_view first, std::string_view second, const std::vector<std::string>& args,
                           const RunContext* context, RunControl& control) {
  // A script by its file's name, the console as itself.
  std::string label = "Python console";
  {
    const std::string_view what(function);
    if (what == "run_file" || what == "debug_file") label = "Python: " + std::filesystem::path(std::string(first)).filename().string();
    if (what == "run_source") label = "Python: " + std::string(second);
  }
  Outcome outcome;
  const bool ran = in_run(std::move(label), context, control, [&] { outcome = call_function(function, first, second, args); });
  if (!ran) {
    outcome.exit_code = 130;
    outcome.canceled = true;
  }
  return outcome;
}

Outcome Runtime::call_function(const char* function, std::string_view first, std::string_view second, const std::vector<std::string>& args) {
  Outcome outcome;
  auto failed = [&outcome] {
    outcome.exit_code = 1;
    outcome.error = take_error();
    return outcome;
  };
  Ref name(PyUnicode_FromString(function));
  Ref a(text_object(first));
  Ref b(text_object(second));
  Ref list(PyList_New(static_cast<Py_ssize_t>(args.size())));
  if (!name || !a || !b || !list) return failed();
  for (std::size_t i = 0; i < args.size(); ++i) {
    PyObject* item = text_object(args[i]);
    if (item == nullptr) return failed();
    PyList_SET_ITEM(list.get(), static_cast<Py_ssize_t>(i), item);  // takes the reference
  }
  Ref result(PyObject_CallMethodObjArgs(static_cast<PyObject*>(host_), name.get(), a.get(), b.get(), list.get(), nullptr));
  if (!result) return failed();
  int code = 0, canceled = 0;
  const char* text = nullptr;
  Py_ssize_t size = 0;
  if (PyArg_ParseTuple(result.get(), "is#p", &code, &text, &size, &canceled) == 0) return failed();
  outcome.exit_code = code;
  outcome.error.assign(text, static_cast<std::size_t>(size));
  outcome.canceled = canceled != 0;
  return outcome;
}

Outcome Runtime::run_analyzer(std::string_view id, const AnalysisView& view, const std::vector<std::tuple<std::string, std::uint64_t, std::uint64_t>>& ranges,
                              const RunContext& context, RunControl& control) {
  // The set as JSON: [["ram", first, last], …]; a space's name is an identifier.
  std::string set = "[";
  for (const auto& [space, first, last] : ranges) {
    if (set.size() > 1) set += ',';
    set += "[\"" + space + "\"," + std::to_string(first) + "," + std::to_string(last) + "]";
  }
  set += ']';
  Outcome outcome;
  const bool ran = in_run("Python analyzer", &context, control, [&] {
    // The analysis's program, gy.program for the run, closed as it ends: what Python keeps of it
    // says so from then on, and nothing of the analysis is touched after.
    struct Borrowed {
      std::shared_ptr<detail::ProgramView> view;
      ~Borrowed() {
        detail::Host::current().analysis.reset();
        view->close();
      }
    } borrowed{detail::ProgramView::borrow(view.program, *view.model, *view.editor, view.path, view.settings, view.step)};
    detail::Host::current().analysis = borrowed.view;
    outcome = call_function("run_analyzer", id, set, {});
  });
  if (!ran) {
    outcome.exit_code = 130;
    outcome.canceled = true;
  }
  return outcome;
}

Result<std::string> Runtime::call_text(const char* function, std::string_view argument, std::string label, const RunContext* context, RunControl* control) {
  Result<std::string> out = fail(Errc::Canceled, "canceled before it started");
  (void)in_run(std::move(label), context, control != nullptr ? *control : console_, [&] {
    Ref given(text_object(argument));
    Ref result(given ? PyObject_CallMethod(static_cast<PyObject*>(host_), function, "O", given.get()) : nullptr);
    Py_ssize_t size = 0;
    const char* text = result ? PyUnicode_AsUTF8AndSize(result.get(), &size) : nullptr;
    if (text == nullptr) {
      const bool interrupted = PyErr_ExceptionMatches(PyExc_KeyboardInterrupt) != 0 || PyErr_ExceptionMatches(static_cast<PyObject*>(canceled_)) != 0;
      std::string why = take_error();
      out = interrupted ? fail(Errc::Canceled, "interrupted") : fail(Errc::Internal, std::move(why));
      return;
    }
    out = std::string(text, static_cast<std::size_t>(size));
  });
  return out;
}

Result<std::string> Runtime::load_extensions(const std::vector<std::filesystem::path>& paths) {
  // NUL between them: no path has one.
  std::string list;
  for (const std::filesystem::path& path : paths) {
    if (!list.empty()) list += '\0';
    list += path.native();
  }
  return call_text("extensions_load", list, "Python extensions");
}

Result<void> Runtime::fire_hooks(std::string_view events) {
  auto fired = call_text("extensions_fire", events, "Python extensions");
  if (!fired) return std::unexpected(fired.error());
  return {};
}

Result<void> Runtime::graph_events(std::string_view events) {
  auto told = call_text("graph_events", events, "Python graphs");
  if (!told) return std::unexpected(told.error());
  return {};
}

Result<std::string> Runtime::compute_cells(std::string_view request, std::shared_ptr<SharedProgram> program) {
  RunContext context;
  context.label = "Python extensions";
  context.program = std::move(program);
  return call_text("extensions_cells", request, context.label, &context);
}

Result<std::string> Runtime::tools() {
  RunControl own;  // from an agent's thread, apart from the console's
  return call_text("tools_list", {}, "AI tools", nullptr, &own);
}

// A session's calls are runs of their own, apart from the console's: an interrupt of either
// doesn't reach the other.
Result<void> Runtime::begin_tools(std::string_view request, const RunContext& context) {
  RunControl own;
  auto begun = call_text("tools_begin", request, context.label.empty() ? std::string("AI tools") : context.label, &context, &own);
  if (!begun) return std::unexpected(begun.error());
  return {};
}

Result<std::string> Runtime::call_tool(std::string_view request, const RunContext& context, RunControl& control) {
  return call_text("tools_call", request, context.label.empty() ? std::string("AI tools") : context.label, &context, &control);
}

Result<std::string> Runtime::end_tools(std::string_view session, const RunContext& context) {
  RunControl own;
  return call_text("tools_end", session, context.label.empty() ? std::string("AI tools") : context.label, &context, &own);
}

Outcome Runtime::run_action(std::string_view id, const RunContext& context, RunControl& control) {
  return call_host("run_action", id, context.values.value_or(std::string()), {}, &context, control);
}

Outcome Runtime::run_file(const std::filesystem::path& path, const std::vector<std::string>& args) {
  return call_host("run_file", path.native(), {}, args, nullptr, console_);
}

Outcome Runtime::run_file(const std::filesystem::path& path, const std::vector<std::string>& args, const RunContext& context, RunControl& control) {
  // The parameters' values go where run_source's name does: run_file has no name of its own.
  if (!context.debug) return call_host("run_file", path.native(), context.values.value_or(std::string()), args, &context, control);
  // Under the debugger: both, as one JSON object (each is JSON of its own).
  const std::string request = "{\"debug\": " + *context.debug + ", \"values\": " + (context.values ? *context.values : std::string("null")) + "}";
  return call_host("debug_file", path.native(), request, args, &context, control);
}

Outcome Runtime::run_source(std::string_view source, std::string_view name) { return call_host("run_source", source, name, {}, nullptr, console_); }

std::filesystem::path python_executable() { return GERYON_PYTHON_EXECUTABLE; }

Result<void> Runtime::use_environment(const std::filesystem::path& venv) {
  Gil gil;
  Ref given(text_object(venv.native()));
  Ref result(given ? PyObject_CallMethod(static_cast<PyObject*>(host_), "use_environment", "O", given.get()) : nullptr);
  if (!result) return fail(Errc::Internal, "the environment couldn't be used: " + take_error());
  Py_ssize_t size = 0;
  const char* why = PyUnicode_AsUTF8AndSize(result.get(), &size);
  if (why == nullptr) return fail(Errc::Internal, "the environment couldn't be used: " + take_error());
  if (size != 0) return fail(Errc::InvalidArgument, std::string(why, static_cast<std::size_t>(size)));
  return {};
}

Result<std::string> Runtime::describe(const std::filesystem::path& path) {
  Gil gil;
  Ref given(text_object(path.native()));
  Ref result(given ? PyObject_CallMethod(static_cast<PyObject*>(host_), "describe", "O", given.get()) : nullptr);
  if (!result) return fail(Errc::Internal, "the script couldn't be read: " + take_error());
  Py_ssize_t size = 0;
  const char* text = PyUnicode_AsUTF8AndSize(result.get(), &size);
  if (text == nullptr) return fail(Errc::Internal, "the script couldn't be read: " + take_error());
  return std::string(text, static_cast<std::size_t>(size));
}

ConsoleResult Runtime::console(std::string_view source, const std::function<void()>& accepted) {
  detail::Host::get().set_console_accepted(accepted);
  const Outcome outcome = call_host("console_push", source, {}, {}, nullptr, console_);
  detail::Host::get().set_console_accepted({});
  ConsoleResult result;
  result.incomplete = outcome.exit_code == 1 && outcome.error.empty();
  result.canceled = outcome.canceled;
  result.error = outcome.error;
  return result;
}

Completion Runtime::complete(std::string_view text) {
  Gil gil;
  Completion completion;
  Ref given(PyUnicode_FromStringAndSize(text.data(), static_cast<Py_ssize_t>(text.size())));
  Ref result(given ? PyObject_CallMethod(static_cast<PyObject*>(host_), "console_complete", "O", given.get()) : nullptr);
  Py_ssize_t replaces = 0;
  PyObject* names = nullptr;
  if (!result || PyArg_ParseTuple(result.get(), "nO", &replaces, &names) == 0 || PyList_Check(names) == 0) {
    PyErr_Clear();  // nothing to offer
    return completion;
  }
  completion.replaces = static_cast<std::size_t>(replaces);
  for (Py_ssize_t i = 0; i < PyList_Size(names); ++i) {
    Py_ssize_t size = 0;
    if (const char* name = PyUnicode_AsUTF8AndSize(PyList_GetItem(names, i), &size)) completion.candidates.emplace_back(name, static_cast<std::size_t>(size));
  }
  PyErr_Clear();
  return completion;
}

Completion Runtime::complete_in(std::string_view source, int line, int column, std::string_view path) {
  Gil gil;
  Completion completion;
  Ref text(PyUnicode_FromStringAndSize(source.data(), static_cast<Py_ssize_t>(source.size())));
  Ref file(PyUnicode_FromStringAndSize(path.data(), static_cast<Py_ssize_t>(path.size())));
  Ref result(text && file ? PyObject_CallMethod(static_cast<PyObject*>(host_), "editor_complete", "OiiO", text.get(), line, column, file.get()) : nullptr);
  Py_ssize_t replaces = 0;
  PyObject* names = nullptr;
  if (!result || PyArg_ParseTuple(result.get(), "nO", &replaces, &names) == 0 || PyList_Check(names) == 0) {
    PyErr_Clear();
    return completion;
  }
  completion.replaces = static_cast<std::size_t>(replaces);
  for (Py_ssize_t i = 0; i < PyList_Size(names); ++i) {
    Py_ssize_t size = 0;
    if (const char* name = PyUnicode_AsUTF8AndSize(PyList_GetItem(names, i), &size)) completion.candidates.emplace_back(name, static_cast<std::size_t>(size));
  }
  PyErr_Clear();
  return completion;
}

std::optional<Runtime::SyntaxProblem> Runtime::check_syntax(std::string_view source, std::string_view path) {
  Gil gil;
  Ref text(PyUnicode_FromStringAndSize(source.data(), static_cast<Py_ssize_t>(source.size())));
  Ref file(PyUnicode_FromStringAndSize(path.data(), static_cast<Py_ssize_t>(path.size())));
  Ref result(text && file ? PyObject_CallMethod(static_cast<PyObject*>(host_), "editor_check", "OO", text.get(), file.get()) : nullptr);
  if (!result || result.get() == Py_None) {
    PyErr_Clear();
    return std::nullopt;
  }
  int line = 1, column = 0;
  const char* message = nullptr;
  if (PyArg_ParseTuple(result.get(), "iiz", &line, &column, &message) == 0) {
    PyErr_Clear();
    return std::nullopt;
  }
  SyntaxProblem p{line, column, message != nullptr ? message : "invalid syntax"};
  PyErr_Clear();
  return p;
}

void Runtime::reset_console() {
  Gil gil;
  Ref done(PyObject_CallMethod(static_cast<PyObject*>(host_), "console_reset", nullptr));
  PyErr_Clear();
}

void Runtime::set_settings(const settings::Store* settings) { detail::Host::get().set_store(settings); }

void Runtime::set_declarable(settings::Store* settings) { detail::Host::get().set_declarable(settings); }

void Runtime::cancel() {
  console_.canceled_.store(true);  // for what waits in native code
  Gil gil;
  if (const unsigned long thread = console_.thread_.load(); thread != 0) PyThreadState_SetAsyncExc(thread, PyExc_KeyboardInterrupt);
}

void Runtime::cancel(RunControl& control) {
  control.canceled_.store(true);  // for what waits in native code, and a run yet to start
  Gil gil;
  if (const unsigned long thread = control.thread_.load(); thread != 0) PyThreadState_SetAsyncExc(thread, static_cast<PyObject*>(canceled_));
}

std::string Runtime::python_version() const {
  const char* version = Py_GetVersion();  // "3.14.4 (main, …) [GCC …]"
  const char* end = std::strchr(version, ' ');
  return end != nullptr ? std::string(version, end) : std::string(version);
}

}  // namespace geryon::script
