#include "geryon/ui/ai_trust_card.hh"

#include <QBoxLayout>
#include <QFormLayout>
#include <QLabel>
#include <QPushButton>

#include "geryon/ai/ai_settings.hh"
#include "geryon/ai/endpoints.hh"
#include "geryon/ai/profile.hh"
#include "geryon/ai/service.hh"
#include "geryon/project/project.hh"
#include "geryon/ui/ai_host.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/form_dialog.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/project_session.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/workspace.hh"
#include "geryon/ui_core/design.hh"
#include "icon_label.hh"

namespace geryon::ui {

namespace {

QString q(const std::string& s) { return QString::fromStdString(s); }

}  // namespace

AiTrustCard::AiTrustCard(AiHost& host, QWidget* parent) : QFrame(parent), ai_(host) {
  setObjectName(QStringLiteral("AiTrustCard"));
  auto* in = new QVBoxLayout(this);
  in->setContentsMargins(space(Space::M), space(Space::M), space(Space::M), space(Space::M));
  in->setSpacing(space(Space::S));
  // Where it would go, asked plainly.
  auto* head = new QHBoxLayout;
  head->setSpacing(space(Space::S));
  auto* globe = new QLabel(this);
  set_label_icon(globe, "globe", metrics::icon, "ui.warning");
  head->addWidget(globe, 0, Qt::AlignTop);
  title_ = new QLabel(this);
  title_->setObjectName(QStringLiteral("AiTrustTitle"));
  title_->setWordWrap(true);
  set_text_role(title_, TextRole::Strong);
  head->addWidget(title_, 1);
  in->addLayout(head);
  body_ = new QLabel(this);
  body_->setObjectName(QStringLiteral("AiTrustBody"));
  body_->setWordWrap(true);
  in->addWidget(body_);
  // The endpoint, and how long the answer holds: each under its name where there's no room beside it.
  auto* facts = new QFormLayout;
  facts->setHorizontalSpacing(space(Space::M));
  facts->setVerticalSpacing(space(Space::XS));
  facts->setLabelAlignment(Qt::AlignLeft | Qt::AlignTop);
  facts->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);
  facts->setRowWrapPolicy(QFormLayout::WrapLongRows);
  const auto fact = [&](const QString& name, QLabel*& value) {
    auto* named = new QLabel(name, this);
    named->setForegroundRole(QPalette::PlaceholderText);
    value = new QLabel(this);
    value->setWordWrap(true);
    value->setTextInteractionFlags(Qt::TextSelectableByMouse);
    facts->addRow(named, value);
  };
  fact(tr("Endpoint"), endpoint_);
  endpoint_->setObjectName(QStringLiteral("AiTrustEndpoint"));
  endpoint_->setFont(code_font(ai_.workspace_store()));
  fact(tr("Applies to"), applies_);
  in->addLayout(facts);
  // The answers as every card's: what it asks for first, what sends nothing at the right end; under
  // each other in a narrow column.
  auto* buttons = new QWidget(this);
  QLayout* answers = flow_layout(buttons);
  answers->setAlignment(Qt::AlignJustify);
  allow_ = new QPushButton(this);
  allow_->setObjectName(QStringLiteral("AiTrustAllow"));
  allow_->setProperty("primary", true);
  use_ = new QPushButton(this);
  use_->setObjectName(QStringLiteral("AiTrustUseInstead"));
  cancel_ = new QPushButton(tr("Cancel"), this);
  cancel_->setObjectName(QStringLiteral("AiTrustCancel"));
  cancel_->setProperty("quiet", true);
  for (QPushButton* b : {allow_, use_, cancel_}) answers->addWidget(b);
  in->addWidget(buttons);
  trust_ = new QPushButton(this);
  trust_->setObjectName(QStringLiteral("AiTrustEverywhere"));
  trust_->setProperty("link", true);
  trust_->setCursor(Qt::PointingHandCursor);
  trust_->setToolTip(tr("Adds it to the hosts you trust: no project asks about it again"));
  in->addWidget(trust_, 0, Qt::AlignLeft);

  connect(allow_, &QPushButton::clicked, this, [this] { answer(Answer::Allowed); });
  connect(use_, &QPushButton::clicked, this, [this] { answer(Answer::UseInstead); });
  connect(cancel_, &QPushButton::clicked, this, [this] { answer(Answer::Canceled); });
  connect(trust_, &QPushButton::clicked, this, [this] { answer(Answer::Trusted); });
  hide();
}

bool AiTrustCard::ask(const QString& profile, const QString& program, For sending) {
  const std::shared_ptr<ai::Service> service = ai_.service();
  if (const ai::Profile* p = service->profile(profile.toStdString())) return ask(*p, program, sending);
  host_.clear();
  instead_.clear();
  return false;  // sending says why
}

bool AiTrustCard::ask(const ai::Profile& profile, const QString& program, For sending) {
  host_.clear();
  instead_.clear();
  const settings::StringList hosts = ai_.workspace_store().get(ai::keys::trusted_hosts);
  if (ai::trusted(profile.base_url, hosts)) return false;
  const std::string host = ai::host_of(profile.base_url);
  if (ai_.service()->consent().given(host)) return false;
  host_ = host;
  // A profile that never asks, offered instead: the first local one, else the first trusted.
  for (const ai::Reach want : {ai::Reach::Local, ai::Reach::Trusted}) {
    for (const ai::Profile& other : ai_.profiles().profiles) {
      if (instead_.isEmpty() && ai::reach(other.base_url, hosts) == want) instead_ = q(other.name);
    }
  }
  const bool project = ai_.workspace().session().project() != nullptr;
  const QString what = !program.isEmpty() ? program : project ? tr("this project") : tr("this session");
  const QString where = q(host);
  title_->setText(tr("Send parts of %1 to %2?").arg(what, where));
  switch (sending) {
    case For::Chat:
      body_->setText(project ? tr("This profile is not on your machine or a host you trust. Asking will send decompiled code, names and strings from this project to it.")
                             : tr("This profile is not on your machine or a host you trust. Asking will send decompiled code, names and strings from this session to it."));
      cancel_->setToolTip(tr("Send nothing"));
      use_->setToolTip(tr("Switches this conversation to %1, which never asks, and sends it there").arg(instead_));
      break;
    case For::Batch:
      body_->setText(project ? tr("This profile is not on your machine or a host you trust. Running the batch will send decompiled code, names and strings from this project to it.")
                             : tr("This profile is not on your machine or a host you trust. Running the batch will send decompiled code, names and strings from this session to it."));
      cancel_->setToolTip(tr("Run nothing"));
      use_->setToolTip(tr("Runs the batch on %1, which never asks").arg(instead_));
      break;
    case For::Test:
      body_->setText(project ? tr("This profile is not on your machine or a host you trust. The test sends two short requests without any code, but once it's allowed, decompiled code, names and strings from this project may go to it too.")
                             : tr("This profile is not on your machine or a host you trust. The test sends two short requests without any code, but once it's allowed, decompiled code, names and strings from this session may go to it too."));
      cancel_->setToolTip(tr("Send nothing"));
      use_->setToolTip(tr("Tests %1, which never asks").arg(instead_));
      break;
  }
  endpoint_->setText(q(profile.base_url));
  applies_->setText(project ? tr("this project, until you change it") : tr("this session"));
  allow_->setText(project ? tr("Allow for this project") : tr("Allow for this session"));
  use_->setText(tr("Use %1 instead").arg(instead_));
  use_->setVisible(!instead_.isEmpty());
  fit_trust();
  show();
  return true;
}

void AiTrustCard::resizeEvent(QResizeEvent* event) {
  QFrame::resizeEvent(event);
  fit_trust();
}

void AiTrustCard::fit_trust() {
  if (host_.empty()) return;
  const QString whole = tr("Trust %1 in every project").arg(q(host_));
  const bool fits = !testAttribute(Qt::WA_Resized) || trust_->fontMetrics().horizontalAdvance(whole) <= width() - 2 * space(Space::M);
  trust_->setText(fits ? whole : tr("Trust it in every project"));  // the title names it
}

void AiTrustCard::answer(Answer a) {
  if (host_.empty()) return;
  switch (a) {
    case Answer::Allowed:
      if (auto given = ai_.service()->consent().give(host_); !given) {
        notify_error(this, tr("Couldn't keep the project's answer"), q(given.error().message));
        return;
      }
      break;
    case Answer::Trusted: ai_.trust(host_); break;
    case Answer::UseInstead:
      if (instead_.isEmpty()) return;
      break;
    case Answer::Canceled: break;
  }
  hide();
  Q_EMIT answered(a);
}

}  // namespace geryon::ui
