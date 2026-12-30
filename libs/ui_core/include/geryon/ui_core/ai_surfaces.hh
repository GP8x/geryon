#pragma once

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <vector>

namespace geryon::ui {

/// What part of the window an AI surface is.
enum class AiSurfaceKind : std::uint8_t {
  Command,     ///< a command: the palette, the menus, its keys
  Panel,       ///< a panel of the window
  Control,     ///< a button, a link or a card inside something else
  Decoration,  ///< something drawn in a view: proposals in the code, summaries on a graph's blocks
  Settings,    ///< the Settings window's pages, rows and commands
  Service,     ///< something that runs without showing, such as the MCP server
};

/// Every part of the window that belongs to the AI. Each registers here as it's made and leaves
/// as it goes; the master switch turns them all off or on at once, so that off means absent, and
/// a test walks the list. One thread only, the window's.
class AiSurfaces {
 public:
  struct Surface {
    std::string id;  ///< what it is, for a test's message: "command:ai.chat"
    AiSurfaceKind kind = AiSurfaceKind::Control;
    /// Turns it on or off as the switch is. A surface with conditions of its own (a setting, what
    /// is in front) applies them too, but never shows while the switch is off.
    std::function<void(bool on)> apply;
    /// Whether it shows now (a service: whether it runs).
    std::function<bool()> showing;
  };

  using Entries = std::map<std::uint64_t, Surface>;
  /// Takes its surface out of the registry as it goes; it may outlive the registry.
  class Registration {
   public:
    Registration() = default;
    Registration(Registration&& other) noexcept : entries_(std::move(other.entries_)), id_(other.id_) { other.entries_.reset(); }
    Registration& operator=(Registration&& other) noexcept {
      if (this != &other) {
        reset();
        entries_ = std::move(other.entries_);
        other.entries_.reset();
        id_ = other.id_;
      }
      return *this;
    }
    Registration(const Registration&) = delete;
    Registration& operator=(const Registration&) = delete;
    ~Registration() { reset(); }
    void reset();

   private:
    friend class AiSurfaces;
    Registration(const std::shared_ptr<Entries>& entries, std::uint64_t id) : entries_(entries), id_(id) {}
    std::weak_ptr<Entries> entries_;
    std::uint64_t id_ = 0;
  };

  AiSurfaces() = default;
  AiSurfaces(const AiSurfaces&) = delete;
  AiSurfaces& operator=(const AiSurfaces&) = delete;

  /// Registers a surface, and turns it on or off as the switch is now.
  [[nodiscard]] Registration add(Surface surface);
  /// The switch changed: every surface turns on or off. Nothing happens if it didn't change.
  void set_on(bool on);
  [[nodiscard]] bool on() const { return on_; }

  struct State {
    std::string id;
    AiSurfaceKind kind;
    bool showing;
  };
  /// Every surface as it is now, in the order they came.
  [[nodiscard]] std::vector<State> states() const;
  /// The ids of those that show now: with the switch off, none should.
  [[nodiscard]] std::vector<std::string> showing() const;
  [[nodiscard]] std::size_t size() const { return entries_->size(); }

 private:
  std::shared_ptr<Entries> entries_ = std::make_shared<Entries>();
  std::uint64_t next_ = 1;
  bool on_ = true;
};

}  // namespace geryon::ui
