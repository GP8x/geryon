#include "geryon/ui_core/ai_surfaces.hh"

#include <utility>

namespace geryon::ui {

void AiSurfaces::Registration::reset() {
  if (const std::shared_ptr<Entries> entries = entries_.lock()) entries->erase(id_);
  entries_.reset();
}

AiSurfaces::Registration AiSurfaces::add(Surface surface) {
  const std::uint64_t id = next_++;
  const auto it = entries_->emplace(id, std::move(surface)).first;
  if (it->second.apply) {
    // A copy: applying may register or remove surfaces, and so move the map's nodes about.
    const std::function<void(bool)> apply = it->second.apply;
    apply(on_);
  }
  return Registration(entries_, id);
}

void AiSurfaces::set_on(bool on) {
  if (on == on_) return;
  on_ = on;
  // Applying one surface may add or take out others (a panel rebuilt), so walk the ids as they
  // were and look each up again; one added meanwhile was applied as it came.
  std::vector<std::uint64_t> ids;
  ids.reserve(entries_->size());
  for (const auto& [id, surface] : *entries_) ids.push_back(id);
  for (const std::uint64_t id : ids) {
    const auto it = entries_->find(id);
    if (it == entries_->end() || !it->second.apply) continue;
    const std::function<void(bool)> apply = it->second.apply;
    apply(on);
  }
}

std::vector<AiSurfaces::State> AiSurfaces::states() const {
  std::vector<State> out;
  out.reserve(entries_->size());
  for (const auto& [id, surface] : *entries_) out.push_back({surface.id, surface.kind, surface.showing ? surface.showing() : false});
  return out;
}

std::vector<std::string> AiSurfaces::showing() const {
  std::vector<std::string> out;
  for (const auto& [id, surface] : *entries_) {
    if (surface.showing && surface.showing()) out.push_back(surface.id);
  }
  return out;
}

}  // namespace geryon::ui
