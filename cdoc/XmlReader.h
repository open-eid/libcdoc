// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: LGPL-2.1-or-later

#pragma once

#include "Io.h"
#include "Utils.h"
#include "Xml.h"

#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace libcdoc {

/**
 * @brief Streaming pull parser for the XML subset used by CDoc1 and DDoc.
 *
 * Supports elements, attributes, the predefined entities, character
 * references, comments and processing instructions in UTF-8 documents.
 * DOCTYPE, CDATA and other encodings are rejected: no CDoc1 or DDoc
 * writer produces them. Namespace prefixes are ignored when matching
 * element names. Text is never buffered whole, so Base64 content of any
 * size can be decoded through Base64Source.
 */
class XMLReader
{
public:
    XMLReader(libcdoc::DataSource &src);
    virtual ~XMLReader() noexcept;

    std::string attribute(const char *attr) const;
    bool isElement(const char *element) const;
    bool isEndElement() const;
    bool read();
    std::vector<uint8_t> readBase64();
    std::string readText();
    bool hasError() const { return error; }

    /**
     * @brief Decodes the Base64 text of the current element while it is read.
     *
     * Valid until the next call to the reader; the end element is returned by
     * the following read().
     */
    struct Base64Source final : public DataSource {
        explicit Base64Source(XMLReader &reader);
        result_t read(uint8_t *dst, size_t size) noexcept final;
        bool isError() noexcept final { return error != OK; }
        bool isEof() noexcept final { return eof && pos == decoded.size(); }

    private:
        XMLReader &reader;
        Base64Decoder decoder;
        std::vector<uint8_t> decoded;
        size_t pos = 0;
        bool eof = false;
        result_t error = OK;
    };

private:
    enum class Event : uint8_t { None, Start, End };

    bool fill(size_t n);
    bool startsWith(std::string_view s);
    template<typename Sink>
    result_t readCharData(Sink &&sink, size_t max);
    bool readName(std::string &name);
    bool readReference(std::string &out);
    bool readAttributes(bool &empty);
    Utf8Char peekChar();
    bool skipChar();
    bool skipComment();
    bool skipProcessingInstruction();
    bool skipSpace();
    bool parseDeclaration();
    bool fail(const char *msg);

    DataSource &src;
    std::vector<uint8_t> buf;
    size_t begin = 0, end = 0;
    bool src_eof = false;
    bool error = false;
    bool at_start = true;
    bool seen_root = false;
    bool pending_end = false;
    Event event = Event::None;
    std::string name;
    std::vector<std::pair<std::string,std::string>> attrs;
    std::vector<std::string> stack;
};

} // namespace libcdoc
