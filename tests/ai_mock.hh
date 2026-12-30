#pragma once

// The AI's mock server (tests/ai_mock_server.py), run for a test: started on a free port of the
// loopback, told what to answer, asked what it was asked, and stopped with the test.

#include <signal.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cstdio>
#include <stdexcept>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "geryon/ai/transport.hh"

#include "test_paths.hh"

extern char** environ;

namespace geryon::test {

class AiMock {
 public:
  AiMock() {
    int pipe_fds[2];
    if (pipe(pipe_fds) != 0) throw std::runtime_error("no pipe");
    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_adddup2(&actions, pipe_fds[1], STDOUT_FILENO);
    posix_spawn_file_actions_addclose(&actions, pipe_fds[0]);
    const std::string script = tests_dir() + "/ai_mock_server.py";
    // It goes when this process does, whether or not this is destroyed.
    const std::string parent = std::to_string(getpid());
    std::vector<char*> argv = {const_cast<char*>("python3"), const_cast<char*>("-I"), const_cast<char*>(script.c_str()), const_cast<char*>("--parent"),
                               const_cast<char*>(parent.c_str()), nullptr};
    if (posix_spawnp(&pid_, "python3", &actions, nullptr, argv.data(), environ) != 0) throw std::runtime_error("python3 didn't start");
    posix_spawn_file_actions_destroy(&actions);
    close(pipe_fds[1]);
    out_ = fdopen(pipe_fds[0], "r");
    char line[64] = {};
    if (out_ == nullptr || std::fgets(line, sizeof line, out_) == nullptr) throw std::runtime_error("the mock server said nothing");
    port_ = std::stoi(std::string(line).substr(5));
  }
  ~AiMock() {
    kill(pid_, SIGTERM);
    int status = 0;
    waitpid(pid_, &status, 0);
    if (out_ != nullptr) std::fclose(out_);
  }
  AiMock(const AiMock&) = delete;
  AiMock& operator=(const AiMock&) = delete;

  [[nodiscard]] int port() const { return port_; }
  [[nodiscard]] std::string base_url() const { return "http://127.0.0.1:" + std::to_string(port_) + "/v1"; }

  /// POSTs to a control path ("/mock/config" …).
  void control(const std::string& path, const nlohmann::json& body) const {
    ai::HttpRequest r;
    r.url = "http://127.0.0.1:" + std::to_string(port_) + path;
    r.headers = {"Content-Type: application/json"};
    r.body = body.dump();
    auto done = ai::Transport::shared().perform(std::move(r));
    if (!done || done->status != 200) throw std::runtime_error("the mock server refused " + path);
  }
  void configure(const nlohmann::json& config) const { control("/mock/config", config); }
  void answer(const nlohmann::json& answers) const { control("/mock/script", {{"answers", answers}}); }
  void fail(const std::vector<int>& statuses, const std::string& retry_after = "0") const {
    control("/mock/fail", {{"statuses", statuses}, {"retry_after", retry_after}});
  }
  /// The chat requests it has had, each {"path", "headers", "body"}.
  [[nodiscard]] nlohmann::json requests() const {
    ai::HttpRequest r;
    r.method = "GET";
    r.url = "http://127.0.0.1:" + std::to_string(port_) + "/mock/requests";
    auto done = ai::Transport::shared().perform(std::move(r));
    if (!done || done->status != 200) throw std::runtime_error("the mock server didn't say");
    return nlohmann::json::parse(done->body).at("requests");
  }

 private:
  pid_t pid_ = 0;
  std::FILE* out_ = nullptr;
  int port_ = 0;
};

}  // namespace geryon::test
