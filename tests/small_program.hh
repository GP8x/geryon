#pragma once

// A program made from nothing in a temporary folder, for tests that edit one: x86-64, a block of
// memory with a few bytes of code at each hundred, and whatever the test puts in it.

#include <doctest/doctest.h>

#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <string>
#include <utility>

#include "geryon/db/database.hh"
#include "geryon/edit/create.hh"
#include "geryon/edit/editor.hh"
#include "geryon/lang/language.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/program.hh"
#include "ghidra_fixture.hh"
#include "test_support.hh"

namespace geryon::test {

struct SmallProgram {
  TempDir dir;
  lang::LanguageRegistry languages;
  std::unique_ptr<program::Program> program;
  std::unique_ptr<listing::ListingModel> model;
  std::unique_ptr<edit::Editor> editor;

  /// Whether there is one: its language is read from a Ghidra install, and without one the test
  /// has nothing to do.
  [[nodiscard]] bool make() {
    const auto& install = real_ghidra();
    if (!install || install->profile == nullptr) return false;
    auto registry = lang::LanguageRegistry::scan(install->root / "Ghidra" / "Processors");
    REQUIRE(registry);
    languages = std::move(*registry);
    const lang::LanguageDescription* x64 = languages.find("x86:LE:64:default");
    REQUIRE(x64 != nullptr);
    auto store = edit::create_program_database({"small", x64->id, x64->version, "gcc"}, *install->profile, 1'700'000'000'000);
    REQUIRE(store);
    auto database = db::Database::open(*store);
    REQUIRE(database);
    std::filesystem::create_directories(item());
    open(std::move(*database));
    step([this] { return editor->create_block("code", at(0), 0x1000, std::uint8_t{0x90}); });
    return true;
  }

  /// The program as it was last saved, opened again.
  void open_saved() {
    auto database = db::Database::open(item(), {});
    REQUIRE_MESSAGE(database, (database ? "" : database.error().to_string()));
    editor.reset();
    model.reset();
    program.reset();
    open(std::move(*database));
  }

  /// One step of undo, which has to work, taken in by the model as the window's is.
  void step(const std::function<Result<void>()>& body) {
    auto done = editor->step("test", body);
    REQUIRE_MESSAGE(done, (done ? "" : done.error().to_string()));
    model->apply(editor->changes());
  }
  void undo() {
    REQUIRE(editor->undo());
    model->apply(editor->changes());
  }
  void redo() {
    REQUIRE(editor->redo());
    model->apply(editor->changes());
  }

  [[nodiscard]] program::Address at(std::uint64_t offset) const { return {program->addresses().default_space(), 0x1000 + offset}; }

 private:
  [[nodiscard]] std::filesystem::path item() const { return dir.path() / "small.db"; }

  void open(std::unique_ptr<db::Database> database) {
    const auto& install = real_ghidra();
    auto opened = program::Program::open(std::move(database), "small", languages, *install->profile);
    REQUIRE_MESSAGE(opened, (opened ? "" : opened.error().to_string()));
    program = std::move(*opened);
    auto listed = listing::ListingModel::open(*program, listing::ListingModel::default_config(*program));
    REQUIRE_MESSAGE(listed, (listed ? "" : listed.error().to_string()));
    model = std::move(*listed);
    auto edited = edit::Editor::open(*program, item(), {});
    REQUIRE_MESSAGE(edited, (edited ? "" : edited.error().to_string()));
    editor = std::move(*edited);
    editor->use_model(model.get());
  }
};

}  // namespace geryon::test
