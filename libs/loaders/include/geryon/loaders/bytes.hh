#pragma once

// The byte layer the loaders read through, which is libs/formats'.

#include "geryon/formats/bytes.hh"

namespace geryon::loaders {

using formats::BinaryReader;
using formats::ByteProvider;
using formats::fsrl_escape;
using formats::fsrl_unescape;
using formats::IoError;
using formats::java_simple_name;
using formats::java_text;
using formats::JavaIoError;

}  // namespace geryon::loaders
