// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: LGPL-2.1-or-later

#pragma once

#include <array>
#include <cstdint>
#include <string_view>

namespace libcdoc {

// XML 1.0 Char: #x9 | #xA | #xD | [#x20-#xD7FF] | [#xE000-#xFFFD] | [#x10000-#x10FFFF]
constexpr bool isXmlChar(char32_t c)
{
    return c == 0x9 || c == 0xA || c == 0xD ||
        (c >= 0x20 && c <= 0xD7FF) ||
        (c >= 0xE000 && c <= 0xFFFD) ||
        (c >= 0x10000 && c <= 0x10FFFF);
}

// XML 1.0 S: #x20 | #x9 | #xD | #xA
constexpr bool isXmlSpace(char32_t c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

constexpr bool isValidXmlText(std::string_view str)
{
    for (size_t pos = 0; pos < str.size();) {
        auto byte = [&](size_t i) { return static_cast<uint8_t>(str[pos + i]); };
        char32_t c;
        size_t len;
        if (byte(0) < 0x80) { c = byte(0); len = 1; }
        else if ((byte(0) & 0xe0) == 0xc0) { c = byte(0) & 0x1f; len = 2; }
        else if ((byte(0) & 0xf0) == 0xe0) { c = byte(0) & 0x0f; len = 3; }
        else if ((byte(0) & 0xf8) == 0xf0) { c = byte(0) & 0x07; len = 4; }
        else return false;
        if (str.size() - pos < len) return false;
        for (size_t i = 1; i < len; ++i) {
            if ((byte(i) & 0xc0) != 0x80) return false;
            c = c << 6 | (byte(i) & 0x3f);
        }
        constexpr char32_t minValue[] {0, 0, 0x80, 0x800, 0x10000};
        if (c < minValue[len]) return false; // overlong encoding
        if (!isXmlChar(c))
            return false;
        pos += len;
    }
    return true;
}

constexpr std::string_view BASE64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

// Inverse of BASE64_ALPHABET, -1 for characters outside it
inline constexpr auto BASE64_VALUES = [] {
    std::array<int8_t, 256> values {};
    values.fill(-1);
    for (size_t i = 0; i < BASE64_ALPHABET.size(); ++i)
        values[uint8_t(BASE64_ALPHABET[i])] = int8_t(i);
    return values;
}();

/**
 * @brief Encodes one to three bytes as four Base64 characters, padded with '='.
 */
constexpr void encodeBase64Group(const uint8_t *src, size_t count, char *out)
{
    uint32_t v = uint32_t(src[0]) << 16;
    if(count > 1)
        v |= uint32_t(src[1]) << 8;
    if(count > 2)
        v |= src[2];
    out[0] = BASE64_ALPHABET[v >> 18 & 63];
    out[1] = BASE64_ALPHABET[v >> 12 & 63];
    out[2] = count > 1 ? BASE64_ALPHABET[v >> 6 & 63] : '=';
    out[3] = count > 2 ? BASE64_ALPHABET[v & 63] : '=';
}

/**
 * @brief Strict incremental Base64 decoder (RFC 4648) for XML text.
 *
 * Skips XML whitespace, so line-wrapped content decodes, and rejects every
 * other character, data after the padding and unpadded input. OpenSSL's
 * EVP_DecodeUpdate is not used because it treats '-' as a PEM end marker and
 * silently drops the rest of its input.
 */
struct Base64Decoder {
    /**
     * @brief Decodes the next piece of text, which may end anywhere.
     * @param in the Base64 text
     * @param out the output buffer; needs room for (in.size() / 4 + 1) * 3 bytes after out + len
     * @param len the number of bytes already in out, advanced past the decoded bytes
     * @return false if the input is not valid Base64
     */
    constexpr bool update(std::string_view in, uint8_t *out, size_t &len)
    {
        for (size_t i = 0; i < in.size(); ++i) {
            // Fast path: whole quanta of alphabet characters, which is all of the text between line breaks
            if (count == 0 && padding == 0) {
                for (; in.size() - i >= 4; i += 4) {
                    int a = BASE64_VALUES[uint8_t(in[i])], b = BASE64_VALUES[uint8_t(in[i + 1])];
                    int c = BASE64_VALUES[uint8_t(in[i + 2])], d = BASE64_VALUES[uint8_t(in[i + 3])];
                    if ((a | b | c | d) < 0)
                        break;
                    uint32_t v = uint32_t(a) << 18 | uint32_t(b) << 12 | uint32_t(c) << 6 | uint32_t(d);
                    out[len++] = uint8_t(v >> 16);
                    out[len++] = uint8_t(v >> 8);
                    out[len++] = uint8_t(v);
                }
                if (i == in.size())
                    break;
            }
            char c = in[i];
            if (isXmlSpace(c))
                continue;
            if (c == '=') {
                // Padding completes a quantum of two or three characters
                if (done || count < 2)
                    return false;
                if (count + ++padding < 4)
                    continue;
                out[len++] = uint8_t(count == 2 ? bits >> 4 : bits >> 10);
                if (count == 3)
                    out[len++] = uint8_t(bits >> 2);
                done = true;
                continue;
            }
            int v = BASE64_VALUES[uint8_t(c)];
            if (v < 0 || padding)
                return false;
            bits = bits << 6 | uint32_t(v);
            if (++count < 4)
                continue;
            out[len++] = uint8_t(bits >> 16);
            out[len++] = uint8_t(bits >> 8);
            out[len++] = uint8_t(bits);
            bits = 0;
            count = 0;
        }
        return true;
    }

    /// @return true if the text ended on a complete quantum
    constexpr bool finish() const { return done || (count == 0 && padding == 0); }

private:
    uint32_t bits = 0;
    uint8_t count = 0;
    uint8_t padding = 0;
    bool done = false;
};

} // namespace libcdoc
