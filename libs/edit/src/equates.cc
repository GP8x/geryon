#include "geryon/edit/editor.hh"
#include "geryon/decomp/high.hh"
#include "records.hh"

namespace geryon::edit {

using namespace detail;
using db::Record;
using program::Address;

namespace {

constexpr std::string_view kEquates = "Equates", kEquateRefs = "Equate References";
constexpr std::size_t kEquateName = 0, kEquateValue = 1;
constexpr std::size_t kRefEquate = 0, kRefAddress = 1, kRefOp = 2, kRefHash = 3;

}  // namespace

Result<std::optional<std::int64_t>> Editor::find_equate(std::string_view name) {
  auto keys = writer_->keys_where(kEquates, static_cast<int>(kEquateName), string_value(name));
  if (!keys) return std::unexpected(keys.error());
  if (keys->empty()) return std::nullopt;
  return keys->front().integer;
}

Result<std::optional<std::int64_t>> Editor::equate_value(std::int64_t equate) {
  auto row = writer_->get(kEquates, long_value(equate));
  if (!row) return std::unexpected(row.error());
  if (!row->has_value()) return std::nullopt;
  return (**row).values[kEquateValue].integer;
}

// EquateManager.createEquate.
Result<std::int64_t> Editor::create_equate(std::string_view name, std::int64_t value) {
  auto known = find_equate(name);
  if (!known) return std::unexpected(known.error());
  if (known->has_value()) return fail(Errc::InvalidArgument, std::string(name) + " already exists for an equate.");
  if (name.find_first_not_of(" \t") == std::string_view::npos) return fail(Errc::InvalidArgument, "Name is empty string.");
  auto key = writer_->next_key(kEquates);
  if (!key) return std::unexpected(key.error());
  Record r;
  r.key = long_value(*key);
  r.values = {string_value(name), long_value(value)};
  if (auto w = writer_->put(kEquates, r); !w) return std::unexpected(w.error());
  return *key;
}

// EquateManager.addReference.
Result<void> Editor::add_equate_reference(std::int64_t equate, Address at, int op, std::uint64_t hash) {
  auto key = address_key(at);
  if (!key) return std::unexpected(key.error());
  auto refs = writer_->keys_where(kEquateRefs, static_cast<int>(kRefAddress), long_value(*key));
  if (!refs) return std::unexpected(refs.error());
  for (const db::Value& ref : *refs) {
    auto row = writer_->get(kEquateRefs, ref);
    if (!row) return std::unexpected(row.error());
    if (!row->has_value()) continue;
    const auto their_hash = static_cast<std::uint64_t>((**row).values[kRefHash].integer);
    const bool same = hash != 0 ? their_hash == hash : their_hash == 0 && static_cast<int>((**row).values[kRefOp].integer) == op;
    if (!same) continue;
    if (auto gone = writer_->erase(kEquateRefs, ref); !gone) return std::unexpected(gone.error());
  }
  auto id = writer_->next_key(kEquateRefs);
  if (!id) return std::unexpected(id.error());
  Record r;
  r.key = long_value(*id);
  db::Value op_value = int_value(op);
  op_value.kind = FieldKind::Short;
  r.values = {long_value(equate), long_value(*key), op_value, long_value(static_cast<std::int64_t>(hash))};
  if (auto w = writer_->put(kEquateRefs, r); !w) return std::unexpected(w.error());
  return {};
}

// SetEquateCmd.
Result<void> Editor::set_equate(Address at, int op, std::int64_t value, std::string_view name, std::uint64_t hash) {
  auto known = find_equate(name);
  if (!known) return std::unexpected(known.error());
  std::int64_t equate = known->value_or(0);
  if (known->has_value()) {
    auto row = writer_->get(kEquates, long_value(equate));
    if (!row) return std::unexpected(row.error());
    if (row->has_value() && (**row).values[kEquateValue].integer != value) {
      return fail(Errc::InvalidArgument, "Equate named " + std::string(name) + " already exists with value of " + std::to_string((**row).values[kEquateValue].integer) + ".");
    }
  } else {
    auto made = create_equate(name, value);
    if (!made) return std::unexpected(made.error());
    equate = *made;
  }
  return add_equate_reference(equate, at, op, hash);
}

// EquateDB.removeReference, and the equate with its last one (ClearEquateCmd).
Result<bool> Editor::remove_equate_reference(Address at, int op, std::optional<std::uint64_t> hash) {
  auto key = address_key(at);
  if (!key) return std::unexpected(key.error());
  auto refs = writer_->keys_where(kEquateRefs, static_cast<int>(kRefAddress), long_value(*key));
  if (!refs) return std::unexpected(refs.error());
  for (const db::Value& ref : *refs) {
    auto row = writer_->get(kEquateRefs, ref);
    if (!row) return std::unexpected(row.error());
    if (!row->has_value()) continue;
    const Record found = **row;
    const bool same = hash ? static_cast<std::uint64_t>(found.values[kRefHash].integer) == *hash : static_cast<int>(found.values[kRefOp].integer) == op;
    if (!same) continue;
    if (auto gone = writer_->erase(kEquateRefs, ref); !gone) return std::unexpected(gone.error());
    const std::int64_t equate = found.values[kRefEquate].integer;
    auto others = writer_->keys_where(kEquateRefs, static_cast<int>(kRefEquate), long_value(equate));
    if (!others) return std::unexpected(others.error());
    if (others->empty()) {
      if (auto gone = writer_->erase(kEquates, long_value(equate)); !gone) return std::unexpected(gone.error());
    }
    return true;
  }
  return false;
}

// ClearCmd.clearEquates: an equate with nothing left goes, wherever it was used.
Result<void> Editor::clear_equates(const program::AddressSet& view) {
  std::vector<std::int64_t> equates;
  if (auto r = writer_->scan(kEquates, [&](const Record& row) {
        equates.push_back(row.key.integer);
        return true;
      });
      !r) {
    return r;
  }
  for (const std::int64_t equate : equates) {
    auto refs = writer_->keys_where(kEquateRefs, static_cast<int>(kRefEquate), long_value(equate));
    if (!refs) return std::unexpected(refs.error());
    std::size_t left = refs->size();
    for (const db::Value& ref : *refs) {
      auto row = writer_->get(kEquateRefs, ref);
      if (!row) return std::unexpected(row.error());
      if (!row->has_value() || !view.contains(program_->decode((**row).values[kRefAddress].integer))) continue;
      if (auto gone = writer_->erase(kEquateRefs, ref); !gone) return std::unexpected(gone.error());
      --left;
    }
    if (left == 0) {
      if (auto gone = writer_->erase(kEquates, long_value(equate)); !gone) return std::unexpected(gone.error());
    }
  }
  return {};
}

// EquateManager.removeEquate.
Result<bool> Editor::remove_equate(std::string_view name) {
  auto known = find_equate(name);
  if (!known) return std::unexpected(known.error());
  if (!known->has_value()) return false;
  auto refs = writer_->keys_where(kEquateRefs, static_cast<int>(kRefEquate), long_value(**known));
  if (!refs) return std::unexpected(refs.error());
  for (const db::Value& ref : *refs) {
    if (auto gone = writer_->erase(kEquateRefs, ref); !gone) return std::unexpected(gone.error());
  }
  if (auto gone = writer_->erase(kEquates, long_value(**known)); !gone) return std::unexpected(gone.error());
  return true;
}

// EquateDB.renameEquate.
Result<void> Editor::rename_equate(std::string_view from, std::string_view to) {
  if (from == to) return {};
  auto known = find_equate(from);
  if (!known) return std::unexpected(known.error());
  if (!known->has_value()) return fail(Errc::NotFound, "no equate " + std::string(from));
  auto clash = find_equate(to);
  if (!clash) return std::unexpected(clash.error());
  if (clash->has_value()) return fail(Errc::InvalidArgument, "Equate named " + std::string(to) + " already exists");
  if (to.find_first_not_of(" \t") == std::string_view::npos) return fail(Errc::InvalidArgument, "Name is empty string.");
  auto row = writer_->get(kEquates, long_value(**known));
  if (!row) return std::unexpected(row.error());
  Record r = **row;
  r.values[kEquateName] = string_value(to);
  return writer_->put(kEquates, r);
}

// Apply Enum (CreateEnumEquateCommand): every operand scalar of the instructions in
// `ranges` that's one of the enum's values (as a Scalar of the enum's length) gets the enum's
// equate for it, "dtID:<universal id>:<value>"; an equate there of that value with no other use
// goes first. With `sub_operands`, each scalar in an operand's representation, else the operand's
// own scalar only.
Result<int> Editor::apply_enum(std::int64_t enum_id, const std::vector<std::pair<Address, Address>>& ranges, bool sub_operands, listing::ListingModel& model) {
  const program::DataTypeRecord* type = types().find(enum_id);
  if (type == nullptr || type->kind != program::TypeKind::Enum) return fail(Errc::InvalidArgument, "not an enum of the program");
  const int bits = type->length * 8;
  const std::int64_t uid = type->universal_id;
  const std::vector<std::pair<std::string, std::int64_t>> values = type->values;
  int applied = 0;
  program::InstructionReader& reader = model.instruction_reader();
  for (const auto& [first, last] : ranges) {
    for (auto it = reader.all().lower_bound(first); it != reader.all().end() && it->first.space == first.space && it->first.offset <= last.offset; ++it) {
      auto instruction = reader.view(it->second);
      if (!instruction) return std::unexpected(instruction.error());
      const program::Instruction& in = **instruction;
      for (int op = 0; op < static_cast<int>(in.operands.size()); ++op) {
        std::vector<program::Scalar> scalars;
        if (!sub_operands) {
          if (static_cast<std::size_t>(op) < in.op_scalar.size() && in.op_scalar[static_cast<std::size_t>(op)]) scalars.push_back(*in.op_scalar[static_cast<std::size_t>(op)]);
        } else {
          for (const program::OpObject& o : in.operands[static_cast<std::size_t>(op)]) {
            if (o.kind == program::OpObject::Kind::Scalar) scalars.push_back(o.scalar);
          }
        }
        for (const program::Scalar& s : scalars) {
          // Scalar.equals: the same value as each reads it.
          const bool match = std::ranges::any_of(values, [&](const auto& v) {
            return bits >= 1 && bits <= 64 && program::Scalar(bits, static_cast<std::uint64_t>(v.second), s.is_signed).get() == s.get();
          });
          if (!match) continue;
          const std::int64_t value = s.get();
          // removeUnusedEquates: the equate on this operand of that value, if this is its only use.
          auto key = address_key(in.address);
          if (!key) return std::unexpected(key.error());
          auto refs = writer_->keys_where(kEquateRefs, static_cast<int>(kRefAddress), long_value(*key));
          if (!refs) return std::unexpected(refs.error());
          for (const db::Value& ref : *refs) {
            auto row = writer_->get(kEquateRefs, ref);
            if (!row) return std::unexpected(row.error());
            if (!row->has_value() || static_cast<int>((**row).values[kRefOp].integer) != op) continue;
            const std::int64_t equate = (**row).values[kRefEquate].integer;
            auto record = writer_->get(kEquates, long_value(equate));
            if (!record) return std::unexpected(record.error());
            if (!record->has_value() || (**record).values[kEquateValue].integer != value) continue;
            auto uses = writer_->keys_where(kEquateRefs, static_cast<int>(kRefEquate), long_value(equate));
            if (!uses) return std::unexpected(uses.error());
            if (uses->size() <= 1) {
              auto removed = remove_equate((**record).values[kEquateName].bytes);
              if (!removed) return std::unexpected(removed.error());
            }
            break;
          }
          // getOrCreateEquate, then Equate.addReference.
          const std::string name = "dtID:" + std::to_string(uid) + ":" + std::to_string(value);
          auto known = find_equate(name);
          if (!known) return std::unexpected(known.error());
          std::int64_t equate = known->value_or(0);
          if (!known->has_value()) {
            auto made = create_equate(name, value);
            if (!made) return std::unexpected(made.error());
            equate = *made;
          }
          // EquateDB.addReference: DynamicHash.calcConstantHash's one hash of the value in the
          // instruction's p-code, else 0. A reference with the same hash goes first, whatever its
          // operand: two operands of one value that p-code keeps once (PowerPC's rlwimi SH and MB
          // of 0) end with the last one's.
          std::uint64_t hash = 0;
          if (auto pcode = model.pcode_ops(in.address, true)) hash = decomp::single_constant_hash(*pcode, in.address, value);
          if (auto r = add_equate_reference(equate, in.address, op, hash); !r) return std::unexpected(r.error());
          ++applied;
        }
      }
    }
  }
  return applied;
}

}  // namespace geryon::edit
