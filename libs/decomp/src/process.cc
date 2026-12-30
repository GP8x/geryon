#include "geryon/decomp/process.hh"

#include "geryon/base/confine.hh"
#include "geryon/base/no_pipe_signal.hh"
#include "geryon/base/process.hh"

#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>

namespace geryon::decomp {

namespace {

// Bursts mark the stream: runs of zero bytes, a one, then the type; the odd type ends what the
// even one before it started.
constexpr std::string_view kCommandStart("\0\0\1\2", 4), kCommandEnd("\0\0\1\3", 4);
constexpr std::string_view kQueryResponseStart("\0\0\1\10", 4), kQueryResponseEnd("\0\0\1\11", 4);
constexpr std::string_view kStringStart("\0\0\1\16", 4), kStringEnd("\0\0\1\17", 4);
constexpr std::string_view kExceptionStart("\0\0\1\12", 4), kExceptionEnd("\0\0\1\13", 4);
constexpr std::string_view kByteStart("\0\0\1\14", 4), kByteEnd("\0\0\1\15", 4);

enum Burst : int {
  kResponseStart = 6,
  kResponseEnd = 7,
  kQueryStart = 4,
  kExceptionBurst = 10,
  kOutputStart = 14,
  kOutputEnd = 15,
  kMessageStart = 16,
  kMessageEnd = 17,
  kInfoStart = 18,
  kInfoEnd = 19,
};

/// Bytes as the decompiler reads them: each nibble plus 'A'.
void append_nibbles(std::string& out, std::uint8_t b) {
  out += static_cast<char>((b >> 4) + 65);
  out += static_cast<char>((b & 0xf) + 65);
}

}  // namespace

Result<std::unique_ptr<Process>> Process::start(const std::filesystem::path& binary, const Ids& ids, const program::AddressFactory& spaces,
                                                const Confinement* confinement) {
  int to_child[2], from_child[2];
  if (::pipe2(to_child, O_CLOEXEC) != 0) return fail(Errc::Io, std::string("pipe: ") + std::strerror(errno));
  if (::pipe2(from_child, O_CLOEXEC) != 0) {
    ::close(to_child[0]);
    ::close(to_child[1]);
    return fail(Errc::Io, std::string("pipe: ") + std::strerror(errno));
  }
  auto spawned = spawn({binary.string()}, to_child[0], from_child[1], confinement);
  ::close(to_child[0]);
  ::close(from_child[1]);
  if (!spawned) {
    ::close(to_child[1]);
    ::close(from_child[0]);
    return std::unexpected(spawned.error());
  }
  const pid_t pid = *spawned;
  std::unique_ptr<Process> out(new Process());
  out->ids_ = &ids;
  out->spaces_ = &spaces;
  out->pid_ = pid;
  out->in_ = to_child[1];
  out->out_ = from_child[0];
  out->result_ = std::make_unique<Encoder>(ids);
  return out;
}

Process::~Process() { kill_now(); }

void Process::kill_now() {
  if (in_ >= 0) ::close(in_);
  if (out_ >= 0) ::close(out_);
  in_ = out_ = -1;
  if (const int pid = pid_.exchange(-1); pid > 0) {
    ::kill(pid, SIGKILL);
    ::waitpid(pid, nullptr, 0);
  }
}

void Process::interrupt() {
  if (const int pid = pid_.load(); pid > 0) ::kill(pid, SIGKILL);
}

Error Process::died(std::string_view during) {
  const bool timed_out = timed_out_;
  kill_now();
  if (timed_out) return Error{Errc::Io, "timeout"};
  return Error{Errc::Io, "the decompiler process died " + std::string(during)};
}

void Process::write(std::string_view bytes) { pending_ += bytes; }

void Process::write_string(std::string_view text) {
  write(kStringStart);
  write(text);
  write(kStringEnd);
}

Result<void> Process::flush() {
  const NoPipeSignal no_signal;
  std::size_t done = 0;
  while (done < pending_.size()) {
    const ssize_t n = ::write(in_, pending_.data() + done, pending_.size() - done);
    if (n < 0) {
      if (errno == EINTR) continue;
      pending_.clear();
      return std::unexpected(died("while being written to"));
    }
    done += static_cast<std::size_t>(n);
  }
  pending_.clear();
  return {};
}

Result<std::uint8_t> Process::read_byte() {
  if (read_at_ == read_end_) {
    if (deadline_ != std::chrono::steady_clock::time_point{}) {
      for (;;) {
        const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline_ - std::chrono::steady_clock::now());
        if (left.count() <= 0) {
          timed_out_ = true;
          return std::unexpected(died("waiting"));
        }
        pollfd p{out_, POLLIN, 0};
        const int r = ::poll(&p, 1, static_cast<int>(left.count()));
        if (r > 0) break;
        if (r < 0 && errno != EINTR) return std::unexpected(died("while being read from"));
      }
    }
    ssize_t n;
    do {
      n = ::read(out_, read_buffer_.data(), read_buffer_.size());
    } while (n < 0 && errno == EINTR);
    if (n <= 0) return std::unexpected(died("while being read from"));
    read_at_ = 0;
    read_end_ = static_cast<std::size_t>(n);
  }
  return static_cast<std::uint8_t>(read_buffer_[read_at_++]);
}

Result<int> Process::read_to_burst() {
  for (;;) {
    Result<std::uint8_t> c = 0;
    do {
      c = read_byte();
      if (!c) return std::unexpected(c.error());
    } while (*c != 0);
    do {
      c = read_byte();
      if (!c) return std::unexpected(c.error());
    } while (*c == 0);
    if (*c == 1) {
      c = read_byte();
      if (!c) return std::unexpected(c.error());
      return static_cast<int>(*c);
    }
  }
}

Result<int> Process::read_to_buffer(std::string& into, std::size_t limit) {
  for (;;) {
    // Data has no zero bytes: it ends at the next one.
    Result<std::uint8_t> c = 0;
    for (;;) {
      if (read_at_ < read_end_) {
        const char* start = read_buffer_.data() + read_at_;
        const void* zero = std::memchr(start, 0, read_end_ - read_at_);
        const std::size_t n = zero != nullptr ? static_cast<std::size_t>(static_cast<const char*>(zero) - start) : read_end_ - read_at_;
        if (into.size() + n > limit) return fail(Errc::Parse, "the decompiler's output is larger than the limit");
        into.append(start, n);
        read_at_ += n;
        if (zero != nullptr) break;
      }
      c = read_byte();
      if (!c) return std::unexpected(c.error());
      if (*c == 0) {
        --read_at_;
        break;
      }
      into += static_cast<char>(*c);
    }
    do {
      c = read_byte();
      if (!c) return std::unexpected(c.error());
    } while (*c == 0);
    if (*c == 1) {
      c = read_byte();
      if (!c) return std::unexpected(c.error());
      if (*c > 0) return static_cast<int>(*c);
    }
  }
}

Result<std::string> Process::read_param() {
  auto type = read_to_burst();
  if (!type) return std::unexpected(type.error());
  if (*type != kOutputStart) {
    kill_now();
    return fail(Errc::Parse, "decompiler alignment error reading a parameter");
  }
  std::string out;
  type = read_to_buffer(out, std::size_t{1} << 24);
  if (!type) return std::unexpected(type.error());
  if (*type != kOutputEnd) {
    kill_now();
    return fail(Errc::Parse, "decompiler alignment error reading a parameter");
  }
  return out;
}

Result<void> Process::read_exception() {
  auto type = read_param();
  if (!type) return std::unexpected(type.error());
  auto message = read_param();
  if (!message) return std::unexpected(message.error());
  if (auto end = read_to_burst(); !end) return std::unexpected(end.error());
  return fail(Errc::Internal, *type + ": " + *message);
}

void Process::write_answer(const Encoder& result, bool always) {
  write(kQueryResponseStart);
  if (always || !result.empty()) write_string(result.bytes());
  write(kQueryResponseEnd);
}

void Process::write_text_answer(std::string_view text) {
  write(kQueryResponseStart);
  write_string(text);
  write(kQueryResponseEnd);
}

Result<void> Process::dispatch(Decoder& params, int command) {
  const auto is = [&](std::string_view name) { return command == ids_->element(name); };
  Queries& q = *queries_;
  Encoder& result = *result_;
  result.clear();
  // After each read a query has what it needs, or it's an error to pass on.
  if (is("command_getbytes")) {
    q.trace("getBytes");
    if (auto e = params.open("addr"); !e) return e;
    auto a = params.read_address_attributes();
    if (!a) return std::unexpected(a.error());
    auto size = params.read_signed("size");
    if (!size) return std::unexpected(size.error());
    params.close();
    auto bytes = q.bytes(*a, static_cast<int>(*size));
    write(kQueryResponseStart);
    if (bytes && !bytes->empty()) {
      std::string doubled;
      doubled.reserve(bytes->size() * 2);
      for (const std::uint8_t b : *bytes) append_nibbles(doubled, b);
      write(kByteStart);
      write(doubled);
      write(kByteEnd);
    }
    write(kQueryResponseEnd);
    return {};
  }
  if (is("command_getcomments")) {
    q.trace("getComments");
    auto types = params.read_unsigned("type");
    if (!types) return std::unexpected(types.error());
    auto a = params.read_address();
    if (!a) return std::unexpected(a.error());
    if (auto r = q.comments(*a, static_cast<int>(*types), result); !r) return r;
    write_answer(result, true);
    return {};
  }
  if (is("command_getpcode")) {
    q.trace("getPcode");
    auto a = params.read_address();
    if (!a) return std::unexpected(a.error());
    if (auto r = q.pcode(*a, result); !r) return r;
    write_answer(result);
    return {};
  }
  const auto inject = [&](Queries::Inject kind) -> Result<void> {
    q.trace("getPcodeInject");
    auto name = params.read_string("name");
    if (!name) return std::unexpected(name.error());
    if (auto r = q.pcode_inject(*name, kind, params, result); !r) return r;
    write_answer(result);
    return {};
  };
  if (is("command_getcallfixup")) return inject(Queries::Inject::CallFixup);
  if (is("command_getcallotherfixup")) return inject(Queries::Inject::CallOtherFixup);
  if (is("command_getcallmech")) return inject(Queries::Inject::CallMechanism);
  if (is("command_getpcodeexecutable")) return inject(Queries::Inject::Executable);
  if (is("command_getcpoolref")) {
    q.trace("getCPoolRef");
    auto size = params.read_signed("size");
    if (!size) return std::unexpected(size.error());
    std::vector<std::uint64_t> refs;
    for (std::int64_t i = 0; i < *size; ++i) {
      if (auto e = params.open("value"); !e) return e;
      auto ref = params.read_unsigned("XMLcontent");
      if (!ref) return std::unexpected(ref.error());
      params.close();
      refs.push_back(*ref);
    }
    if (auto r = q.cpool_ref(refs, result); !r) return r;
    write_answer(result);
    return {};
  }
  if (is("command_getmappedsymbols") || is("command_getexternalref")) {
    const bool mapped = is("command_getmappedsymbols");
    q.trace(mapped ? "getMappedSymbols" : "getExternalRef");
    auto a = params.read_address();
    if (!a) return std::unexpected(a.error());
    if (auto r = mapped ? q.mapped_symbols(*a, result) : q.external_ref(*a, result); !r) return r;
    write_answer(result);
    return {};
  }
  if (is("command_getnamespacepath")) {
    q.trace("getNamespacePath");
    auto id = params.read_unsigned("id");
    if (!id) return std::unexpected(id.error());
    if (auto r = q.namespace_path(*id, result); !r) return r;
    write_answer(result);
    return {};
  }
  if (is("command_isnameused")) {
    q.trace("isNameUsed");
    auto name = params.read_string("name");
    if (!name) return std::unexpected(name.error());
    auto first = params.read_unsigned("first");
    if (!first) return std::unexpected(first.error());
    auto last = params.read_unsigned("last");
    if (!last) return std::unexpected(last.error());
    auto used = q.name_used(*name, *first, *last);
    if (!used) return std::unexpected(used.error());
    write_text_answer(*used ? "t" : "f");
    return {};
  }
  if (is("command_getregister")) {
    q.trace("getRegister");
    auto name = params.read_string("name");
    if (!name) return std::unexpected(name.error());
    if (auto r = q.register_by_name(*name, result); !r) return r;
    write_answer(result);
    return {};
  }
  if (is("command_getregistername")) {
    q.trace("getRegisterName");
    if (auto e = params.open("addr"); !e) return e;
    auto a = params.read_address_attributes();
    if (!a) return std::unexpected(a.error());
    auto size = params.read_signed("size");
    if (!size) return std::unexpected(size.error());
    params.close();
    write_text_answer(q.register_name(*a, static_cast<int>(*size)));
    return {};
  }
  if (is("command_gettrackedregisters")) {
    q.trace("getTrackedRegisters");
    auto a = params.read_address();
    if (!a) return std::unexpected(a.error());
    if (auto r = q.tracked_registers(*a, result); !r) return r;
    write_answer(result, true);
    return {};
  }
  if (is("command_getuseropname")) {
    q.trace("getUserOpName");
    auto index = params.read_signed("index");
    if (!index) return std::unexpected(index.error());
    write_text_answer(q.user_op_name(static_cast<int>(*index)));
    return {};
  }
  if (is("command_getdatatype")) {
    q.trace("getDataType");
    auto name = params.read_string("name");
    if (!name) return std::unexpected(name.error());
    auto id = params.read_signed("id");
    if (!id) return std::unexpected(id.error());
    if (auto r = q.data_type(*name, *id, result); !r) return r;
    write_answer(result);
    return {};
  }
  if (is("command_getcodelabel")) {
    q.trace("getCodeLabel");
    auto a = params.read_address();
    if (!a) return std::unexpected(a.error());
    write_text_answer(q.code_label(*a));
    return {};
  }
  if (is("command_getstring")) {
    q.trace("getStringData");
    auto max = params.read_signed("maxsize");
    if (!max) return std::unexpected(max.error());
    auto type = params.read_string("type");
    if (!type) return std::unexpected(type.error());
    auto id = params.read_unsigned("id");
    if (!id) return std::unexpected(id.error());
    auto a = params.read_address();
    if (!a) return std::unexpected(a.error());
    auto data = q.string_data(*a, static_cast<int>(*max), *type, *id);
    write(kQueryResponseStart);
    if (data) {
      // Its size in two 6-bit digits (with a terminator counted), then whether it's cut.
      std::size_t size = data->bytes.size() + 1;
      std::string out;
      out += static_cast<char>((size & 0x3f) + 0x20);
      size >>= 6;
      out += static_cast<char>((size & 0x3f) + 0x20);
      out += static_cast<char>(data->truncated ? 1 : 0);
      for (const std::uint8_t b : data->bytes) append_nibbles(out, b);
      out += "AA";
      write(kByteStart);
      write(out);
      write(kByteEnd);
    }
    write(kQueryResponseEnd);
    return {};
  }
  return fail(Errc::Unsupported, "an unsupported decompiler query");
}

Result<void> Process::answer() {
  auto param = read_param();
  if (!param) return std::unexpected(param.error());
  Decoder params(*ids_, spaces_, *param);
  const int command = params.open();
  Result<void> r = fail(Errc::Internal, "a query with no one to answer it");
  if (queries_ != nullptr) r = dispatch(params, command);
  if (!r) {
    // Its failure goes back to the decompiler, which decides what it means.
    if (!alive()) return r;
    write(kExceptionStart);
    write_string("geryon.QueryError");
    write_string(r.error().message);
    write(kExceptionEnd);
  }
  if (auto f = flush(); !f) return f;
  auto end = read_to_burst();  // the query's terminator
  if (!end) return std::unexpected(end.error());
  return {};
}

Result<std::string> Process::read_response() {
  if (auto f = flush(); !f) return std::unexpected(f.error());
  // Up to the start of the response, past anything else that ends a burst.
  int type = 0;
  do {
    auto t = read_to_burst();
    if (!t) return std::unexpected(t.error());
    type = *t;
  } while ((type & 1) == 1);
  if (type == kExceptionBurst) {
    auto e = read_exception();
    return std::unexpected(e.error());
  }
  if (type != kResponseStart) {
    kill_now();
    return fail(Errc::Parse, "decompiler alignment error");
  }
  std::string output, message;
  std::string* current = nullptr;
  auto next = read_to_burst();
  if (!next) return std::unexpected(next.error());
  type = *next;
  while (type != kResponseEnd) {
    switch (type) {
      case kQueryStart:
        if (auto r = answer(); !r) return std::unexpected(r.error());
        break;
      case kExceptionBurst:
        if (auto r = read_exception(); !r) return std::unexpected(r.error());
        break;
      case kOutputStart:
        if (current != nullptr) return fail(Errc::Parse, "nested decompiler output");
        current = &output;
        break;
      case kOutputEnd:
        if (current == nullptr) return fail(Errc::Parse, "mismatched decompiler output");
        current = nullptr;
        break;
      case kMessageStart:
        if (current != nullptr) current->clear();  // don't try to parse what came before it
        current = &message;
        break;
      case kMessageEnd:
        if (current == nullptr) return fail(Errc::Parse, "mismatched decompiler message");
        last_error_ = message;
        current = nullptr;
        break;
      case kInfoStart: {
        std::string info;
        auto end = read_to_buffer(info, std::size_t{1} << 20);
        if (!end) return std::unexpected(end.error());
        if (*end != kInfoEnd) return fail(Errc::Parse, "decompiler alignment error");
        break;
      }
      default:
        kill_now();
        return fail(Errc::Parse, "decompiler alignment error");
    }
    next = current == nullptr ? read_to_burst() : read_to_buffer(*current, max_output_);
    if (!next) return std::unexpected(next.error());
    type = *next;
  }
  return output;
}

Result<void> Process::register_program(std::string_view pspec, std::string_view cspec, std::string_view tspec, std::string_view core_types) {
  write(kCommandStart);
  write_string("registerProgram");
  write_string(pspec);
  write_string(cspec);
  write_string(tspec);
  write_string(core_types);
  write(kCommandEnd);
  last_error_.clear();
  deadline_ = {};
  auto response = read_response();
  if (!response) return std::unexpected(response.error());
  arch_id_ = *response;
  if (!last_error_.empty()) return fail(Errc::Internal, "couldn't register the program: " + last_error_);
  return {};
}

Result<std::string> Process::command(std::string_view name, const std::vector<std::string_view>& params, std::chrono::milliseconds timeout) {
  if (!alive()) return fail(Errc::Io, "the decompiler process isn't running");
  write(kCommandStart);
  write_string(name);
  write_string(arch_id_);
  for (const std::string_view p : params) write_string(p);
  write(kCommandEnd);
  last_error_.clear();
  timed_out_ = false;
  deadline_ = timeout.count() > 0 ? std::chrono::steady_clock::now() + timeout : std::chrono::steady_clock::time_point{};
  return read_response();
}

}  // namespace geryon::decomp
