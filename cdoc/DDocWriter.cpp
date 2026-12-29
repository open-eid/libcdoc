// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "DDocWriter.h"

#include "Io.h"
#include "Utils.h"

#include <utility>

using namespace libcdoc;

/**
 * @class DDOCWriter
 * @brief DDOCWriter is used for storing multiple files.
 */

constexpr XMLWriter::NS DDOC{ {}, "http://www.sk.ee/DigiDoc/v1.3.0#" };

DDOCWriter::DDOCWriter(DataConsumer &dst)
    : XMLWriter(dst)
    , state(writeStartElement(DDOC, "SignedDoc", {{"format", "DIGIDOC-XML"}, {"version", "1.3"}}))
{
}

DDOCWriter::~DDOCWriter() noexcept
{
    writeEndElement(DDOC); // SignedDoc
}

/**
 * Add File to container
 * @param file Filename
 * @param mime File mime type
 * @param size File size
 * @param data File content
 */
int64_t DDOCWriter::addFile(const std::string &file, const std::string &mime, size_t size, libcdoc::DataSource& src)
{
    if (state != OK)
        return state;
    // DDOCReader rejects larger sizes and content that does not match the declared size
    if (std::cmp_greater(size, MAX_FILE_SIZE))
        return WRONG_ARGUMENTS;
    return writeBase64Element(DDOC, "DataFile", [&src, size](DataConsumer &dst) -> int64_t {
        auto rv = src.readAll(dst);
        return rv >= 0 && std::cmp_not_equal(rv, size) ? result_t(DATA_FORMAT_ERROR) : rv;
    }, {
        {"ContentType", "EMBEDDED_BASE64"},
        {"Filename", file},
        {"Id", "D" + std::to_string(fileCount++)},
        {"MimeType", mime},
        {"Size", std::to_string(size)}
    });
}

/**
 * Add File to container
 * @param file Filename
 * @param mime File mime type
 * @param data File content
 */
int64_t DDOCWriter::addFile(const std::string &file, const std::string &mime, const std::vector<unsigned char> &data)
{
    if (state != OK)
        return state;
    if (std::cmp_greater(data.size(), MAX_FILE_SIZE))
        return WRONG_ARGUMENTS;
    return writeBase64Element(DDOC, "DataFile", data, {
        {"ContentType", "EMBEDDED_BASE64"},
        {"Filename", file},
        {"Id", "D" + std::to_string(fileCount++)},
        {"MimeType", mime},
        {"Size", std::to_string(data.size())}
    });
}
