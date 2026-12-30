// Images in data items (Geryon's counterpart to ResourceActionsPlugin).

#include "geryon/ui/data_image.hh"

#include <QBuffer>
#include <QByteArray>

#include <cctype>
#include <fstream>
#include <string_view>

#include "geryon/compat/compat.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data.hh"
#include "geryon/program/data_types.hh"

namespace geryon::ui {

namespace {

std::uint32_t le32(const std::vector<std::uint8_t>& b, std::size_t at) {
  if (at + 4 > b.size()) return 0;
  return static_cast<std::uint32_t>(b[at]) | static_cast<std::uint32_t>(b[at + 1]) << 8 | static_cast<std::uint32_t>(b[at + 2]) << 16 |
         static_cast<std::uint32_t>(b[at + 3]) << 24;
}

std::uint16_t le16(const std::vector<std::uint8_t>& b, std::size_t at) {
  if (at + 2 > b.size()) return 0;
  return static_cast<std::uint16_t>(b[at] | b[at + 1] << 8);
}

void put32(QByteArray& out, std::uint32_t v) {
  for (int i = 0; i < 4; ++i) out.append(static_cast<char>((v >> (8 * i)) & 0xff));
}

void put16(QByteArray& out, std::uint16_t v) {
  out.append(static_cast<char>(v & 0xff));
  out.append(static_cast<char>(v >> 8));
}

/// A device-independent bitmap's color table, in bytes: biClrUsed entries, else 2^bits for up to
/// eight bits, plus BI_BITFIELDS' three masks after a BITMAPINFOHEADER.
std::uint32_t palette_bytes(const std::vector<std::uint8_t>& dib) {
  const std::uint32_t header = le32(dib, 0);
  const std::uint16_t bits = le16(dib, 14);
  const std::uint32_t compression = le32(dib, 16);
  std::uint32_t colors = le32(dib, 32);
  if (colors == 0 && bits <= 8) colors = 1u << bits;
  std::uint32_t out = colors * 4;
  if (compression == 3 && header == 40) out += 12;  // BI_BITFIELDS
  return out;
}

QImage decode(const QByteArray& bytes, const char* format) {
  QImage image;
  image.loadFromData(bytes, format);
  return image;
}

}  // namespace

std::optional<DataImage> data_image(const listing::ListingModel& model, program::Address a) {
  const program::DefinedData* data = model.defined_data_containing(a);
  if (data == nullptr || data->length <= 0 || data->length > (64 << 20)) return std::nullopt;
  const program::DataTypeRecord* type = model.types().find(data->type);
  if (type == nullptr || type->builtin == nullptr) return std::nullopt;
  const std::string_view name = type->builtin->repr;  // PngDataType and so on
  DataImage out;
  out.address = data->address;
  out.bytes = model.bytes(data->address, data->length);
  if (out.bytes.empty()) return std::nullopt;
  const QByteArray raw(reinterpret_cast<const char*>(out.bytes.data()), static_cast<qsizetype>(out.bytes.size()));
  if (name == "PngDataType") {
    out.kind = QStringLiteral("PNG");
    out.image = decode(raw, "PNG");
  } else if (name == "GifDataType") {
    out.kind = QStringLiteral("GIF");
    out.image = decode(raw, "GIF");
  } else if (name == "BitmapResourceDataType") {
    // BITMAPFILEHEADER: "BM", the file's size, two reserved words, where the pixels start.
    out.kind = QStringLiteral("Bitmap");
    QByteArray file("BM");
    put32(file, static_cast<std::uint32_t>(14 + raw.size()));
    put32(file, 0);
    put32(file, 14 + le32(out.bytes, 0) + palette_bytes(out.bytes));
    file.append(raw);
    out.image = decode(file, "BMP");
  } else if (name == "IconResourceDataType") {
    // ICONDIR and one ICONDIRENTRY before the resource's DIB (whose height counts the mask too).
    out.kind = QStringLiteral("Icon");
    const std::uint32_t width = le32(out.bytes, 4), height = le32(out.bytes, 8) / 2;
    QByteArray file;
    put16(file, 0);
    put16(file, 1);
    put16(file, 1);
    file.append(static_cast<char>(width >= 256 ? 0 : width));
    file.append(static_cast<char>(height >= 256 ? 0 : height));
    file.append(static_cast<char>(0));
    file.append(static_cast<char>(0));
    put16(file, le16(out.bytes, 12));
    put16(file, le16(out.bytes, 14));
    put32(file, static_cast<std::uint32_t>(raw.size()));
    put32(file, 22);
    file.append(raw);
    out.image = decode(file, "ICO");
  } else {
    return std::nullopt;
  }
  if (out.image.isNull()) return std::nullopt;
  return out;
}

Result<void> save_image(const DataImage& image, const std::filesystem::path& file) {
  std::string ext = file.extension().string();
  for (char& c : ext) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  // Its own bytes, where the format is its own (and for GIF, which Qt can't write).
  if ((ext == ".png" && image.kind == QLatin1String("PNG")) || ext == ".gif") {
    if (ext == ".gif" && image.kind != QLatin1String("GIF")) return fail(Errc::Unsupported, "only a GIF image saves as .gif; PNG, JPG or BMP can be written");
    std::ofstream out(file, std::ios::binary | std::ios::trunc);
    out.write(reinterpret_cast<const char*>(image.bytes.data()), static_cast<std::streamsize>(image.bytes.size()));
    if (!out) return fail(Errc::Io, "can't write " + file.string());
    return {};
  }
  const char* format = ext == ".png" ? "PNG" : (ext == ".jpg" || ext == ".jpeg") ? "JPG" : ext == ".bmp" ? "BMP" : nullptr;
  if (format == nullptr) return fail(Errc::InvalidArgument, "save an image as .png, .jpg, .bmp, or a GIF as .gif");
  if (!image.image.save(QString::fromStdString(file.string()), format)) return fail(Errc::Io, "can't write " + file.string());
  return {};
}

}  // namespace geryon::ui
