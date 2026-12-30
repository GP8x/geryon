#pragma once

#include <string>

#include "geryon/changeset/changeset.hh"
#include "geryon/loaders/loader.hh"

namespace geryon::loaders::detail {

/// A ChangeSet item: an op and its fields, imported.
inline changeset::Item item(std::string op, changeset::Value::Object fields) {
  changeset::Item i;
  i.op = std::move(op);
  i.fields = std::move(fields);
  i.source = changeset::Source::Imported;
  return i;
}

/// What a loader that asks nothing makes before handing it over: the program and all its items.
struct Built {
  ProgramIdentity identity;
  changeset::ChangeSet changes;
  std::map<std::string, Attachment> attachments;
};

/// Makes the program and applies what was built.
inline Result<void> hand_over(Built built, ProgramFactory& programs) {
  auto sink = programs.create(built.identity);
  if (!sink) return std::unexpected(sink.error());
  return apply_all(**sink, built.changes, std::move(built.attachments));
}

// A memory block's permission flags, as MemoryBlockDB stores them.
constexpr int kExecute = 0x1, kWrite = 0x2, kRead = 0x4, kVolatile = 0x8, kArtificial = 0x10;

}  // namespace geryon::loaders::detail
