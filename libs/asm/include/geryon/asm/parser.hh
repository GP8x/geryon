#pragma once

// The assembler's parser: an LALR(1) table built as Ghidra builds it (the same state numbers, the
// same actions in each cell, in the same order), and a machine that follows every action and every
// token, so a line's parse trees and syntax errors come out as Java's do.

#include <map>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

#include "geryon/asm/grammar.hh"

namespace geryon::assembler {

struct ParseNode;
using Node = std::shared_ptr<const ParseNode>;

/// A parse tree's node: a branch (a production and its children) or a token.
struct ParseNode {
  const Production* prod = nullptr;  ///< a branch's; null for a token
  std::vector<Node> children;
  Token token;
  [[nodiscard]] bool branch() const { return prod != nullptr; }
  [[nodiscard]] std::int32_t hash() const;
  /// AssemblyParseTreeNode.print: a line a node, children indented two more.
  void print(const Grammar& grammar, std::string& out, const std::string& indent = {}) const;

 private:
  mutable std::optional<std::int32_t> hash_;
};

/// An accepted tree, or a syntax error: what was left of the line and what could have come.
struct ParseResult {
  bool accepted = false;
  Node tree;
  std::u16string got;
  std::vector<std::string> suggestions;  ///< sorted
  /// describeError: "Syntax Error: Expected [a, b, …]. Got …", at most ten suggestions.
  [[nodiscard]] std::string describe() const;
};

class Parser {
 public:
  /// Adds "$S => [instruction] $" to the grammar and builds the tables.
  [[nodiscard]] static Result<std::unique_ptr<Parser>> build(Grammar& grammar);

  /// parseLine: every accepted tree and every syntax error, in the machines' order. More than
  /// `limit` machine steps (a line Java would grind through) refuses the line.
  [[nodiscard]] Result<std::vector<ParseResult>> parse(std::u16string_view line, const NumericSymbols& symbols, std::size_t limit = 4'000'000) const;

  [[nodiscard]] const Grammar& grammar() const { return *grammar_; }
  [[nodiscard]] std::size_t states() const { return states_.size(); }
  /// The tables as text, for the oracle: each state's kernel, transitions and actions.
  [[nodiscard]] std::string dump() const;

 private:
  struct Item {
    int prod = 0;
    int pos = 0;
    friend bool operator==(const Item&, const Item&) = default;
  };
  struct State {
    std::vector<Item> kernel;
    mutable std::optional<std::vector<Item>> closure;
  };
  struct Action {
    std::string name;  ///< G<n>, R<prod>, S<n>, acc: what orders a cell
    char kind = 'S';
    int target = 0;    ///< a state, or a production's index
  };
  struct Machine;

  const std::vector<Item>& closure(int state) const;
  const Production& production(int idx) const { return *grammar_->productions()[static_cast<std::size_t>(idx)]; }
  void add_action(int state, const GSymbol* sym, Action a);
  [[nodiscard]] const std::vector<Action>* cell(int state, const std::string& key) const;

  Grammar* grammar_ = nullptr;
  const GSymbol* start_ = nullptr;
  std::vector<State> states_;
  /// The transitions, by (state, symbol key): the symbol and the next state.
  std::map<std::pair<int, std::string>, std::pair<const GSymbol*, int>> transitions_;
  std::map<std::pair<int, std::string>, std::vector<Action>> actions_;
  /// possibleTerms: each state's terminals, by key.
  std::vector<std::vector<const GSymbol*>> expected_;
  /// Each non-terminal's productions' indices, ascending (what a closure adds).
  std::unordered_map<std::string, std::vector<int>> by_lhs_;
};

}  // namespace geryon::assembler
