// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "XmlReader.h"

#include "Utils.h"
#include "Xml.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>

using namespace libcdoc;

// Limits for attacker-controlled input; Base64 content goes through Base64Source and is not limited here
constexpr size_t BUFFER_SIZE = 64 * 1024;
constexpr size_t MAX_NAME = 256;
constexpr size_t MAX_DEPTH = 64;
constexpr size_t MAX_ATTRIBUTES = 64;
constexpr size_t MAX_VALUE = 1024 * 1024;
constexpr size_t BASE64_READ_CHARS = 4096;

// XML 1.0 section 2.3 NameStartChar
static constexpr bool isNameStartChar(char32_t c)
{
    return c == ':' || c == '_' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
        (c >= 0xC0 && c <= 0xD6) || (c >= 0xD8 && c <= 0xF6) || (c >= 0xF8 && c <= 0x2FF) ||
        (c >= 0x370 && c <= 0x37D) || (c >= 0x37F && c <= 0x1FFF) || (c >= 0x200C && c <= 0x200D) ||
        (c >= 0x2070 && c <= 0x218F) || (c >= 0x2C00 && c <= 0x2FEF) || (c >= 0x3001 && c <= 0xD7FF) ||
        (c >= 0xF900 && c <= 0xFDCF) || (c >= 0xFDF0 && c <= 0xFFFD) || (c >= 0x10000 && c <= 0xEFFFF);
}

// XML 1.0 section 2.3 NameChar
static constexpr bool isNameChar(char32_t c)
{
    return isNameStartChar(c) || c == '-' || c == '.' || (c >= '0' && c <= '9') || c == 0xB7 ||
        (c >= 0x300 && c <= 0x36F) || (c >= 0x203F && c <= 0x2040);
}

// Character data that needs neither decoding nor checks beyond its byte value
static constexpr bool isPlainText(uint8_t c)
{
    return (c >= 0x20 && c < 0x80 && c != '<' && c != '&' && c != ']') || c == '\t' || c == '\n';
}

// Checks 8 bytes at once (SWAR), which all compilers optimize alike: true if any byte is below 0x20,
// non-ASCII, '<', '&' or ']'. A match can also flag the bytes above it, which only matters for which byte.
static bool hasSpecialByte(const uint8_t *p)
{
    constexpr uint64_t ONES = 0x0101010101010101, HIGH = 0x8080808080808080;
    uint64_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    auto hasZeroByte = [](uint64_t x) { return (x - ONES) & ~x & HIGH; };
    return ((v & HIGH) | ((v - ONES * 0x20) & ~v & HIGH) |
        hasZeroByte(v ^ (ONES * '<')) | hasZeroByte(v ^ (ONES * '&')) | hasZeroByte(v ^ (ONES * ']'))) != 0;
}

static void appendUtf8(std::string &out, char32_t c)
{
    if (c < 0x80) {
        out.push_back(char(c));
    } else if (c < 0x800) {
        out.push_back(char(0xC0 | (c >> 6)));
        out.push_back(char(0x80 | (c & 0x3F)));
    } else if (c < 0x10000) {
        out.push_back(char(0xE0 | (c >> 12)));
        out.push_back(char(0x80 | ((c >> 6) & 0x3F)));
        out.push_back(char(0x80 | (c & 0x3F)));
    } else {
        out.push_back(char(0xF0 | (c >> 18)));
        out.push_back(char(0x80 | ((c >> 12) & 0x3F)));
        out.push_back(char(0x80 | ((c >> 6) & 0x3F)));
        out.push_back(char(0x80 | (c & 0x3F)));
    }
}

XMLReader::XMLReader(libcdoc::DataSource &src)
    : src(src)
    , buf(BUFFER_SIZE)
{}

XMLReader::~XMLReader() noexcept = default;

bool XMLReader::fail(const char *msg)
{
    LOG_ERROR("XMLReader: {}", msg);
    error = true;
    event = Event::None;
    return false;
}

// Makes at least n bytes available at begin; tokens may span any number of source reads
bool XMLReader::fill(size_t n)
{
    if (end - begin >= n)
        return true;
    if (error || src_eof)
        return false;
    if (begin != 0)
        std::copy(buf.begin() + begin, buf.begin() + end, buf.begin());
    end -= begin;
    begin = 0;
    while (end < n && !src_eof) {
        auto rv = src.read(buf.data() + end, buf.size() - end);
        if (rv < 0)
            return fail("failed to read input");
        if (rv == 0)
            src_eof = true;
        end += size_t(rv);
    }
    return end >= n;
}

bool XMLReader::startsWith(std::string_view s)
{
    return fill(s.size()) && std::memcmp(buf.data() + begin, s.data(), s.size()) == 0;
}

bool XMLReader::skipSpace()
{
    bool skipped = false;
    for (; fill(1) && isXmlSpace(buf[begin]); ++begin)
        skipped = true;
    return skipped;
}

// Decodes the character at begin without consuming it; invalid if it is not well-formed UTF-8 or not an XML Char
Utf8Char XMLReader::peekChar()
{
    if (!fill(1))
        return {};
    uint8_t lead = buf[begin];
    size_t len = lead < 0x80 ? 1 : lead < 0xE0 ? 2 : lead < 0xF0 ? 3 : 4;
    if (!fill(len))
        return {};
    Utf8Char c = decodeUtf8Char(buf.data() + begin, len);
    if (c.length != len || !isXmlChar(c.codepoint))
        return {};
    return c;
}

bool XMLReader::skipChar()
{
    if (!fill(1))
        return fail("unexpected end of document");
    Utf8Char c = peekChar();
    if (!c.valid())
        return fail("invalid character");
    begin += c.length;
    return true;
}

// XML 1.0 section 2.5: "--" must not occur inside a comment
bool XMLReader::skipComment()
{
    begin += 4; // <!--
    while (!startsWith("--")) {
        if (!skipChar())
            return false;
    }
    if (!startsWith("-->"))
        return fail("malformed comment");
    begin += 3;
    return true;
}

// The XML declaration is the reserved processing instruction allowed only at the very start
bool XMLReader::skipProcessingInstruction()
{
    bool first = at_start;
    at_start = false;
    begin += 2; // <?
    std::string target;
    if (!readName(target))
        return false;
    std::string lower = target;
    std::transform(lower.begin(), lower.end(), lower.begin(), [](unsigned char c) { return std::tolower(c); });
    if (lower == "xml") {
        if (!first || target != "xml" || !skipSpace())
            return fail("misplaced or malformed XML declaration");
        return parseDeclaration();
    }
    if (!startsWith("?>") && !skipSpace())
        return fail("malformed processing instruction");
    while (!startsWith("?>")) {
        if (!skipChar())
            return false;
    }
    begin += 2;
    return true;
}

bool XMLReader::readName(std::string &out)
{
    out.clear();
    while (fill(1)) {
        Utf8Char c = peekChar();
        if (!c.valid())
            return fail("invalid character");
        if (!(out.empty() ? isNameStartChar(c.codepoint) : isNameChar(c.codepoint)))
            break;
        if (out.size() + c.length > MAX_NAME)
            return fail("name is too long");
        out.append((const char*)buf.data() + begin, c.length);
        begin += c.length;
    }
    if (error || out.empty())
        return fail("invalid name");
    return true;
}

// Only the predefined entities and character references: there is no DTD to declare others
bool XMLReader::readReference(std::string &out)
{
    ++begin; // &
    std::string ref;
    for (;;) {
        if (!fill(1))
            return fail("unterminated reference");
        uint8_t c = buf[begin++];
        if (c == ';')
            break;
        if (ref.size() >= 10)
            return fail("invalid reference");
        ref.push_back(char(c));
    }
    if (ref == "lt") out.push_back('<');
    else if (ref == "gt") out.push_back('>');
    else if (ref == "amp") out.push_back('&');
    else if (ref == "quot") out.push_back('"');
    else if (ref == "apos") out.push_back('\'');
    else if (ref.starts_with('#')) {
        bool hex = ref.starts_with("#x");
        uint32_t c = 0;
        if (!parseInteger(std::string_view(ref).substr(hex ? 2 : 1), c, hex ? 16 : 10) || !isXmlChar(c))
            return fail("invalid character reference");
        appendUtf8(out, c);
    }
    else
        return fail("entity references are not supported");
    return true;
}

bool XMLReader::readAttributes(bool &empty)
{
    attrs.clear();
    for (;;) {
        bool separated = skipSpace();
        if (!fill(1))
            return fail("unterminated start tag");
        if (buf[begin] == '>') {
            ++begin;
            return true;
        }
        if (startsWith("/>")) {
            begin += 2;
            empty = true;
            return true;
        }
        if (!separated)
            return fail("malformed start tag");
        std::string key;
        if (!readName(key))
            return false;
        skipSpace();
        if (!fill(1) || buf[begin] != '=')
            return fail("malformed attribute");
        ++begin;
        skipSpace();
        if (!fill(1) || (buf[begin] != '"' && buf[begin] != '\''))
            return fail("malformed attribute");
        uint8_t quote = buf[begin++];
        std::string value;
        for (;;) {
            if (!fill(1))
                return fail("unterminated attribute");
            uint8_t c = buf[begin];
            if (c == quote) {
                ++begin;
                break;
            }
            if (c == '<' || value.size() >= MAX_VALUE)
                return fail("malformed attribute");
            if (c == '&') {
                if (!readReference(value))
                    return false;
                continue;
            }
            if (isXmlSpace(c)) {
                // Attribute-value normalization, XML 1.0 section 3.3.3
                ++begin;
                if (c == '\r' && fill(1) && buf[begin] == '\n')
                    ++begin;
                value.push_back(' ');
                continue;
            }
            Utf8Char ch = peekChar();
            if (!ch.valid())
                return fail("invalid character in attribute");
            value.append((const char*)buf.data() + begin, ch.length);
            begin += ch.length;
        }
        if (attrs.size() >= MAX_ATTRIBUTES ||
            std::any_of(attrs.cbegin(), attrs.cend(), [&key](const auto &a) { return a.first == key; }))
            return fail("duplicate or too many attributes");
        attrs.emplace_back(std::move(key), std::move(value));
    }
}

// XML 1.0 section 2.8: version, then optional encoding and standalone, in this order
bool XMLReader::parseDeclaration()
{
    std::string decl;
    while (!startsWith("?>")) {
        if (!fill(1) || decl.size() >= MAX_NAME || ((buf[begin] < 0x20 || buf[begin] > 0x7E) && !isXmlSpace(buf[begin])))
            return fail("malformed XML declaration");
        decl.push_back(char(buf[begin++]));
    }
    begin += 2;
    std::string_view rest = decl;
    auto space = [&rest] {
        size_t n = 0;
        for (; n < rest.size() && isXmlSpace(rest[n]); ++n) {}
        rest.remove_prefix(n);
        return n > 0;
    };
    auto pseudoAttribute = [&](std::string_view name, std::string_view &value) {
        if (!rest.starts_with(name))
            return false;
        rest.remove_prefix(name.size());
        space();
        if (!rest.starts_with('='))
            return false;
        rest.remove_prefix(1);
        space();
        if (!rest.starts_with('"') && !rest.starts_with('\''))
            return false;
        auto last = rest.find(rest[0], 1);
        if (last == std::string_view::npos)
            return false;
        value = rest.substr(1, last - 1);
        rest.remove_prefix(last + 1);
        return true;
    };
    std::string_view value;
    if (!pseudoAttribute("version", value) || value.size() < 3 || !value.starts_with("1.") ||
        !std::all_of(value.cbegin() + 2, value.cend(), [](char c) { return c >= '0' && c <= '9'; }))
        return fail("malformed XML declaration");
    bool separated = space();
    if (separated && rest.starts_with("encoding")) {
        if (!pseudoAttribute("encoding", value))
            return fail("malformed XML declaration");
        std::string encoding(value);
        std::transform(encoding.begin(), encoding.end(), encoding.begin(), [](unsigned char c) { return std::tolower(c); });
        if (encoding != "utf-8")
            return fail("only UTF-8 documents are supported");
        separated = space();
    }
    if (separated && rest.starts_with("standalone")) {
        if (!pseudoAttribute("standalone", value) || (value != "yes" && value != "no"))
            return fail("malformed XML declaration");
        space();
    }
    if (!rest.empty())
        return fail("malformed XML declaration");
    return true;
}

// Passes the character data up to the next tag to sink in pieces, mostly views into the input buffer.
// Returns the number of bytes passed, 0 at the next tag. The last piece may exceed max by up to 3 bytes.
template<typename Sink>
result_t XMLReader::readCharData(Sink &&sink, size_t max)
{
    if (error)
        return DATA_FORMAT_ERROR;
    if (pending_end || stack.empty())
        return 0;
    size_t produced = 0;
    auto pass = [&](std::string_view piece) {
        produced += piece.size();
        return sink(piece);
    };
    while (produced < max && fill(1)) {
        uint8_t c = buf[begin];
        if (c == '<') {
            if (startsWith("<!--")) {
                if (!skipComment())
                    break;
                continue;
            }
            if (startsWith("<?")) {
                if (!skipProcessingInstruction())
                    break;
                continue;
            }
            if (startsWith("<!"))
                fail("CDATA sections are not supported");
            break;
        }
        if (c == '&') {
            std::string ref;
            if (!readReference(ref))
                break;
            if (!pass(ref))
                return DATA_FORMAT_ERROR;
            continue;
        }
        if (c == '\r') {
            // End-of-line handling, XML 1.0 section 2.11
            ++begin;
            if (fill(1) && buf[begin] == '\n')
                ++begin;
            if (!pass("\n"))
                return DATA_FORMAT_ERROR;
            continue;
        }
        if (c == ']' && startsWith("]]>")) {
            fail("']]>' is not allowed in text");
            break;
        }
        size_t len = 1;
        if (c >= 0x80 || (c < 0x20 && c != '\t' && c != '\n')) {
            Utf8Char ch = peekChar();
            if (!ch.valid()) {
                fail("invalid character in text");
                break;
            }
            len = ch.length;
        } else {
            // Plain ASCII needs no decoding: take it up to the next byte that does
            size_t last = begin + std::min(end - begin, max - produced);
            while (last - begin - len >= 8 && !hasSpecialByte(buf.data() + begin + len))
                len += 8;
            for (; begin + len < last && isPlainText(buf[begin + len]); ++len) {}
        }
        std::string_view piece((const char*)buf.data() + begin, len);
        begin += len;
        if (!pass(piece))
            return DATA_FORMAT_ERROR;
    }
    if (error)
        return DATA_FORMAT_ERROR;
    if (produced == 0 && !fill(1)) {
        fail("unexpected end of document");
        return DATA_FORMAT_ERROR;
    }
    return result_t(produced);
}

std::string XMLReader::attribute(const char *attr) const
{
    if (event != Event::Start)
        return {};
    auto it = std::find_if(attrs.cbegin(), attrs.cend(), [attr](const auto &a) { return a.first == attr; });
    return it == attrs.cend() ? std::string() : it->second;
}

bool XMLReader::isEndElement() const
{
    return event == Event::End;
}

bool XMLReader::isElement(const char *elem) const
{
    if (event == Event::None)
        return false;
    std::string_view local = name;
    if (auto pos = local.find(':'); pos != std::string_view::npos)
        local.remove_prefix(pos + 1);
    return local == elem;
}

bool XMLReader::read()
{
    if (error)
        return false;
    if (pending_end) {
        pending_end = false;
        event = Event::End;
        return true;
    }
    if (at_start && startsWith("\xEF\xBB\xBF"))
        begin += 3;
    for (;;) {
        if (stack.empty()) {
            if (skipSpace())
                at_start = false;
        } else
            for (result_t rv; (rv = readCharData([](std::string_view) { return true; }, SIZE_MAX)) != 0;)
                if (rv < 0)
                    return false;
        if (!fill(1)) {
            if (error)
                return false;
            if (!stack.empty() || !seen_root)
                return fail("unexpected end of document");
            event = Event::None;
            return false;
        }
        if (buf[begin] != '<')
            return fail("text outside the root element");
        if (startsWith("<?")) {
            if (!skipProcessingInstruction())
                return false;
            continue;
        }
        at_start = false;
        if (startsWith("<!--")) {
            if (!skipComment())
                return false;
            continue;
        }
        // DOCTYPE could declare entities, and no supported writer produces CDATA
        if (startsWith("<!"))
            return fail("document type declarations and CDATA sections are not supported");
        if (startsWith("</")) {
            begin += 2;
            if (!readName(name))
                return false;
            skipSpace();
            if (!fill(1) || buf[begin] != '>')
                return fail("malformed end tag");
            ++begin;
            if (stack.empty() || stack.back() != name)
                return fail("mismatched end tag");
            stack.pop_back();
            attrs.clear();
            event = Event::End;
            return true;
        }
        ++begin; // <
        if (stack.empty() && seen_root)
            return fail("more than one root element");
        if (stack.size() >= MAX_DEPTH)
            return fail("elements are nested too deep");
        bool empty = false;
        if (!readName(name) || !readAttributes(empty))
            return false;
        seen_root = true;
        if (empty)
            pending_end = true;
        else
            stack.push_back(name);
        event = Event::Start;
        return true;
    }
}

std::vector<uint8_t> XMLReader::readBase64()
{
    std::vector<uint8_t> result;
    Base64Source b64(*this);
    std::array<uint8_t, 4096> chunk{};
    for (result_t rv; (rv = b64.read(chunk.data(), chunk.size())) != 0;) {
        if (rv < 0 || result.size() + size_t(rv) > MAX_VALUE) {
            fail("invalid Base64 content");
            return {};
        }
        result.insert(result.end(), chunk.cbegin(), chunk.cbegin() + rv);
    }
    return result;
}

std::string XMLReader::readText()
{
    std::string result;
    if (event != Event::Start)
        return result;
    auto append = [&result](std::string_view piece) {
        result.append(piece);
        return true;
    };
    for (result_t rv; (rv = readCharData(append, MAX_VALUE)) != 0;) {
        if (rv < 0)
            return {};
        if (result.size() > MAX_VALUE) {
            fail("text is too long");
            return {};
        }
    }
    return result;
}

XMLReader::Base64Source::Base64Source(XMLReader &reader)
    : reader(reader)
    , eof(reader.event != Event::Start)
{}

result_t XMLReader::Base64Source::read(uint8_t *dst, size_t size) noexcept try
{
    if (error != OK)
        return error;
    size_t n = 0;
    while (n < size) {
        if (pos < decoded.size()) {
            size_t count = std::min(size - n, decoded.size() - pos);
            std::memcpy(dst + n, decoded.data() + pos, count);
            n += count;
            pos += count;
            continue;
        }
        if (eof)
            break;
        // The last piece may pass the limit by three characters and the decoder may hold three more
        decoded.resize((BASE64_READ_CHARS + 6) / 4 * 3);
        pos = 0;
        size_t len = 0;
        auto rv = reader.readCharData([&](std::string_view piece) { return decoder.update(piece, decoded.data(), len); },
            BASE64_READ_CHARS);
        if (rv < 0)
            return error = DATA_FORMAT_ERROR;
        if (rv == 0) {
            eof = true;
            if (!decoder.finish())
                return error = DATA_FORMAT_ERROR;
        }
        decoded.resize(len);
    }
    return result_t(n);
} catch (...) {
    return error = OUTPUT_STREAM_ERROR;
}
