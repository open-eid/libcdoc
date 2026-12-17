// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: LGPL-2.1-or-later

#include <algorithm>
#include <charconv>
#include <cstdlib>
#include <iostream>
#include <ranges>
#ifndef _WIN32
#include <termios.h>
#include <unistd.h>
#endif

#include "CDocCipher.h"
#include "Utils.h"
#include "Logger.h"

#include "json/jwt.h"

using namespace std;
using namespace libcdoc;

static std::map<std::string_view,libcdoc::LogLevel> str2level = {
    {"FATAL", libcdoc::LEVEL_FATAL},
    {"ERROR", libcdoc::LEVEL_ERROR},
    {"WARNING", libcdoc::LEVEL_WARNING},
    {"INFO", libcdoc::LEVEL_INFO},
    {"DEBUG", libcdoc::LEVEL_DEBUG},
    {"TRACE", libcdoc::LEVEL_TRACE}
};

enum {
    RESULT_OK = 0,
    RESULT_ERROR = -1,
    RESULT_USAGE = -2
};

// Unlike std::stoi, it never throws and rejects leading whitespace, a '+' sign and trailing characters
template<typename T>
[[nodiscard]] static constexpr bool
parseInteger(std::string_view text, T &value, int base = 10)
{
    if (text.empty())
        return false;
    const auto *end = text.data() + text.size();
    const auto [ptr, ec] = std::from_chars(text.data(), end, value, base);
    return ec == std::errc{} && ptr == end;
}

// Parses a decimal or 0x-prefixed hexadecimal PKCS#11 slot ID, which is a CK_ULONG limited to 32 bits
[[nodiscard]] static bool
parse_slot(std::string_view text, int64_t &slot)
{
    uint32_t value{};
    const bool hex = text.starts_with("0x");
    if (hex)
        text.remove_prefix(2);
    if (!parseInteger(text, value, hex ? 16 : 10))
        return false;
    slot = value;
    return true;
}

static void
print_version(ostream& ofs)
{
    ofs << "cdoc-tool version: " << VERSION_STR << endl;
    ofs << "libcdoc version: " << libcdoc::getVersion() << endl;
}

static void
print_usage(ostream& ofs)
{
    ofs << "Usage:" << endl;
    ofs << "cdoc-tool encrypt --rcpt RECIPIENT [--rcpt...] [-v1] [--genlabel] --out OUTPUTFILE FILE [FILE...]" << endl;
    ofs << "  Encrypt files for one or more recipients" << endl;
    ofs << "  RECIPIENT has to be one of the following:" << endl;
    ofs << "    [label]:cert:CERTIFICATE_FILE     - public key from certificate file (DER format)" << endl;
    ofs << "    [label]:pkey:SECRET_KEY_HEX       - hex encoded public key (DER format; rsa, secp384r1, secp256r1 or secp521r1 key)." << endl;
    ofs << "    [label]:pfkey:PUB_KEY_FILE        - public key from file (DER format; rsa, secp384r1, secp256r1 or secp521r1 key)." << endl;
    ofs << "    [label]:skey:SECRET_KEY_HEX       - AES key, hex encoded" << endl;
    ofs << "    [label]:pw:PASSWORD               - AES key derived from password with PWBKDF" << endl;
    ofs << "    [label]:p11sk:SLOT:[PIN]:[PKCS11 ID]:[PKCS11 LABEL] - use AES key from PKCS11 module" << endl;
    ofs << "    [label]:p11pk:SLOT:[PIN]:[PKCS11 ID]:[PKCS11 LABEL] - use public key from PKCS11 module" << endl;
    ofs << "    [label]:share:ID                  - keyshares with given ID (personal code)" << endl;
    ofs << "    PASSWORD, PIN and SECRET_KEY_HEX accept env:NAME to read environment variable NAME." << endl;
    ofs << "    '?' as PASSWORD or PIN prompts for it. Other values are masked at startup but can be seen before that." << endl;
    ofs << "  --v1                      - creates CDOC1 version container. Supported only for encryption with certificate." << endl;
    ofs << "  --genlabel                - Generate machine-readable label." << endl;
    ofs << "  --allow-pathnames         - Allow full pathnames in container filenames (default: strip to basename)." << endl;
    ofs << endl;
    ofs << "cdoc-tool decrypt ARGUMENTS FILE [OUTPU_DIR]" << endl;
    ofs << "  Decrypt CDoc container using lock specified by label or number" << endl;
    ofs << "  Supported arguments" << endl;
    ofs << "    --label LABEL           - lock label" << endl;
    ofs << "    --lock-idx INDEX        - lock number (1-based)" << endl;
    ofs << "    --pkey PRIVATE_KEY_HEX  - hex encoded private key (DER format)" << endl;
    ofs << "    --pfkey PRIVATE_KEY_HEX - private key from file (DER format)" << endl;
    ofs << "    --slot SLOT             - PKCS11 slot number" << endl;
    ofs << "    --password PASSWORD     - lock's password" << endl;
    ofs << "    --secret SECRET         - secret (AES) key (hex encoded key value)" << endl;
    ofs << "    --pin PIN               - PKCS11 pin" << endl;
    ofs << "    --key-id                - PKCS11 key ID" << endl;
    ofs << "    --key-label             - PKCS11 key label" << endl;
    ofs << "    --safe                  - extract non-conformant containers, with repaired file names" << endl;
    ofs << "    --lenient               - extract with entry names as stored (no name checks)" << endl;
    ofs << "    --overwrite             - allow replacing existing files (default: rename instead)" << endl;
    ofs << "    --password, --pin, --secret and --pkey accept env:NAME to read environment variable NAME." << endl;
    ofs << "    '?' as PASSWORD or PIN prompts for it. Other values are masked at startup but can be seen before that." << endl;
    ofs << endl;
    ofs << "cdoc-tool locks FILE" << endl;
    ofs << endl;
    ofs << "cdoc-tool re-encrypt DECRYPT_ARGUMENTS ENCRYPT_ARGUMENTS FILE --out OUTPUTFILE" << endl;
    ofs << "  Re-encrypts container for different recipient(s)" << endl;
    ofs << endl;
    ofs << "Common arguments:" << endl;
    ofs << "  --library                 - path to the PKCS11 library to be used" << endl;
    ofs << "  --server ID URL(S)        - specifies a key or share server. The recipient key will be stored in server instead of in the document." << endl;
    ofs << "                              for key server the url is either fetch or send url. For share server it is comma-separated list of share server urls." << endl;
    ofs << "  --accept FILENAME         - keyserver certificate file (in der encoding)" << endl;
    ofs << "  --log-level LEVEL         - set logging level (FATAL, ERROR, WARNING, INFO, DEBUG, TRACE)" << endl;
}

static std::vector<uint8_t>
fromB64(std::string_view data)
{
    // jwt::base::details::decode throws std::runtime_error on malformed
    // base64; an invalid --accept certificate file must not crash the tool.
    try {
        std::string str = jwt::base::details::decode(data, jwt::alphabet::base64::rdata(), "=");
        return std::vector<uint8_t>(str.cbegin(), str.cend());
    } catch (const std::exception &e) {
        LOG_WARN("Invalid base64: {}", e.what());
        return {};
    }
}

static void
load_certs(ToolConf& conf, const std::string& filename)
{
    std::vector<uint8_t> content = readAllBytes(filename);
    if ((content.size() > 3) && (content[0] == 'M') && (content[1] == 'I') && (content[2] == 'I')) {
        std::string_view text(reinterpret_cast<const char *>(content.data()), content.size());
        for (auto line : text | std::views::split('\n')) {
            if (line.size() > 3) {
                std::vector<uint8_t> v = fromB64(std::string_view(line.begin(), line.end()));
                if (v.empty()) {
                    LOG_WARN("Skipping invalid base64 line in {}", filename);
                    continue;
                }
                conf.accept_certs.push_back(std::move(v));
            }
        }
    } else {
        conf.accept_certs.push_back(content);
    }
}

// Reads one line from standard input, without echo and with a prompt only on a terminal
static bool
inputSecret(SecureBytes& secret, std::string_view text)
{
#ifdef _WIN32
    HANDLE hStdin = GetStdHandle(STD_INPUT_HANDLE);
    DWORD mode = 0;
    bool console = GetConsoleMode(hStdin, &mode);
    if (console)
        SetConsoleMode(hStdin, mode & ~ENABLE_ECHO_INPUT);
#else
    termios o {};
    bool console = tcgetattr(STDIN_FILENO, &o) == 0;
    if (console) {
        termios n = o;
        n.c_lflag &= ~ECHO;
        tcsetattr(STDIN_FILENO, TCSANOW, &n);
    }
#endif
    if (console)
        cerr << text << flush;
    string result;
    bool ok = bool(getline(std::cin, result));
    if (console) {
#ifdef _WIN32
        SetConsoleMode(hStdin, mode);
#else
        tcsetattr(STDIN_FILENO, TCSANOW, &o);
#endif
        cerr << endl;
    }
    if (ok)
        secret.assign(result.cbegin(), result.cend());
    // getline can leave partial input in the buffer on failure too
    OPENSSL_cleanse(result.data(), result.size());
    return ok;
}

// Overwrites a secret in the command line, which other processes can read.
// A negative field masks the whole argument, otherwise only that ':'-separated field.
static void
hide_argument(char *arg, int field)
{
    int current = 0;
    for (char *p = arg; *p; ++p) {
        if (field >= 0 && *p == ':')
            ++current;
        else if (field < 0 || current == field)
            *p = '*';
    }
#ifdef _WIN32
    // Process listings on Windows read the command line from the PEB, not the CRT argv copy.
    auto index = std::find(__argv, __argv + __argc, arg) - __argv;
    if (index == __argc)
        return;
    wchar_t *p = GetCommandLineW();
    // The program name is parsed without escapes, see "Parsing C command-line arguments".
    if (*p == L'"') {
        for (++p; *p && *p != L'"'; ++p);
        if (*p)
            ++p;
    } else {
        for (; *p && *p != L' ' && *p != L'\t'; ++p);
    }
    for (decltype(index) i = 1; *p && i <= index; ++i) {
        for (; *p == L' ' || *p == L'\t'; ++p);
        bool quoted = false;
        size_t backslashes = 0;
        current = 0;
        for (; *p && (quoted || (*p != L' ' && *p != L'\t')); ++p) {
            if (*p == L'"' && backslashes % 2 == 0) {
                quoted = !quoted;
                backslashes = 0;
                continue;
            }
            backslashes = *p == L'\\' ? backslashes + 1 : 0;
            if (i != index)
                continue;
            if (field >= 0 && *p == L':')
                ++current;
            else if (field < 0 || current == field)
                *p = L'*';
        }
    }
#endif
}

// With a prompt flag, '?' requests a prompt instead of being a value. env:NAME reads the
// environment variable and any other value is masked in the command line after it is copied.
static bool
take_secret(SecureBytes& secret, std::string_view value, char *arg, int field, bool hex, bool *prompt = nullptr)
{
    if (prompt) {
        *prompt = !hex && value == "?";
        if (*prompt) {
            secret.clear();
            return true;
        }
    }
    bool literal = !value.empty() && value != "?" && !value.starts_with("env:");
    if (value.starts_with("env:")) {
        string name(value.substr(4));
        const char *var = getenv(name.c_str());
        if (!var) {
            LOG_ERROR("Environment variable {} is not set", name);
            return false;
        }
        value = var;
    }
    if (hex)
        secret = fromHex(value);
    else
        secret.assign(value.cbegin(), value.cend());
    if (literal) {
        hide_argument(arg, field);
        cerr << "Warning: a secret on the command line is visible to other processes, use ? or env:NAME" << endl;
    }
    return true;
}

// Runs before encryption opens the output file, which a failed encryption removes
static int
read_rcpt_secrets(std::vector<libcdoc::RcptInfo>& rcpts, const std::vector<bool>& prompts)
{
    for (size_t idx = 0; idx < rcpts.size(); idx++) {
        libcdoc::RcptInfo& rcpt = rcpts[idx];
        if (prompts[idx] && !inputSecret(rcpt.secret, rcpt.isPKCS11() ? FORMAT("Enter PIN for recipient {}: ", idx + 1) : FORMAT("Enter password for recipient {}: ", idx + 1))) {
            LOG_ERROR("Failed to read the secret from standard input");
            return RESULT_ERROR;
        }
        if (rcpt.type == RcptInfo::PASSWORD && rcpt.secret.empty()) {
            LOG_ERROR("Password for recipient {} is empty", idx + 1);
            return RESULT_ERROR;
        }
    }
    return RESULT_OK;
}

// Return the number of arguments consumed or error code

static int
parse_common(ToolConf& conf, int arg_idx, int argc, char *argv[])
{
    string_view arg(argv[arg_idx]);
    if (arg == "--library") {
        if ((arg_idx + 1) >= argc) return RESULT_USAGE;
        conf.library = argv[arg_idx + 1];
        return 2;
    } else if (arg == "--server") {
        if ((arg_idx + 2) >= argc) return RESULT_USAGE;
        ToolConf::ServerData sdata;
        sdata.ID = argv[arg_idx + 1];
        sdata.url = argv[arg_idx + 2];
        conf.servers.push_back(sdata);
        return 3;
    } else if (arg == "--accept") {
        if ((arg_idx + 1) >= argc) return RESULT_USAGE;
        load_certs(conf, argv[arg_idx + 1]);
        return 2;
    } else if (arg == "--conf") {
        if ((arg_idx + 1) >= argc) return RESULT_USAGE;
        conf.parse(argv[arg_idx + 1]);
        return 2;
    } else if (arg == "--log-level") {
        if ((arg_idx + 1) >= argc) return RESULT_USAGE;
        if (!str2level.contains(argv[arg_idx + 1])) return 0;
        libcdoc::setLogLevel(str2level[argv[arg_idx + 1]]);
        return 2;
    } else if (arg == "--out") {
        if ((arg_idx + 1) >= argc) return RESULT_USAGE;
        conf.out = argv[arg_idx + 1];
        arg_idx += 1;
        return 2;
    } else if ((arg == "-v1") || (arg == "--v1")) {
        conf.cdocVersion = 1;
        return 1;
    } else if (arg == "--genlabel") {
        conf.gen_label = true;
        return 1;
    } else if (arg == "--allow-pathnames") {
        conf.params[libcdoc::Configuration::ALLOW_PATHNAMES] = "true";
        return 1;
    } else if (arg == "--safe") {
        conf.params[libcdoc::Configuration::FILENAME_MODE] = "safe";
        return 1;
    } else if (arg == "--lenient") {
        conf.params[libcdoc::Configuration::FILENAME_MODE] = "lenient";
        return 1;
    } else if (arg == "--overwrite") {
        conf.allow_overwrite = true;
        return 1;
    } else if (arg == "--no-overwrite") {
        // No-op alias: never overwriting existing files is the default.
        return 1;
    }
    return 0;
}

static int
parse_rcpt(ToolConf& conf, std::vector<libcdoc::RcptInfo>& rcpts, std::vector<bool>& prompts, int& arg_idx, int argc, char *argv[])
{
    string_view arg(argv[arg_idx]);
    if ((arg != "--rcpt") || ((arg_idx + 1) >= argc)) return 0;

    // Views into argv, so the secret field is not copied before it is masked
    char *rcpt_arg = argv[arg_idx + 1];
    vector<string_view> parts;
    for (auto part : string_view(rcpt_arg) | views::split(':'))
        parts.emplace_back(part.begin(), part.end());
    if (parts.size() < 3) return RESULT_USAGE;
    // Every method requires its first field; a failed encryption removes an existing output file
    if (parts[2].empty()) {
        LOG_ERROR("Recipient method {} requires a value", parts[1]);
        return RESULT_USAGE;
    }

    RcptInfo rcpt;
    bool prompt = false;
    rcpt.label = parts[0];
    string_view method(parts[1]);
    // The split separated env:NAME in the secret field into two fields
    size_t secret_field = (method == "pw" || method == "key" || method == "skey") ? 2 :
        (method == "p11sk" || method == "p11pk" || method == "ncrypt") ? 3 : 0;
    if (secret_field > 0 && parts.size() > secret_field + 1 && parts[secret_field] == "env") {
        auto &field = parts[secret_field];
        field = string_view(field.data(), field.size() + 1 + parts[secret_field + 1].size());
        parts.erase(parts.begin() + secret_field + 1);
    }
    if (method == "cert") {
        // label:cert:FILENAME
        if (parts.size() != 3) return RESULT_USAGE;

        rcpt.type = RcptInfo::CERT;
        rcpt.cert = readAllBytes(parts[2]);
        if (rcpt.cert.empty()) {
            LOG_ERROR("Cannot read certificate from {}", parts[2]);
            return RESULT_ERROR;
        }
        rcpt.key_file_name = filesystem::path(parts[2]).filename().string();
    } else if (method == "pkey") {
        // label:pkey:PUBLIC_KEY
        if (parts.size() != 3) return RESULT_USAGE;

        rcpt.type = RcptInfo::PKEY;
        rcpt.secret = fromHex(parts[2]);
        if (rcpt.secret.empty()) {
            LOG_ERROR("Public key must be hexadecimal");
            return RESULT_USAGE;
        }
    } else if (method == "pfkey") {
        // label:pfkey:PUBLIC_KEY_FILE
        if (parts.size() != 3) return RESULT_USAGE;

        rcpt.type = RcptInfo::PKEY;
        rcpt.secret = readAllBytes(parts[2]);
        if (rcpt.secret.empty()) {
            // Occurs when the file does not exist. readAllBytes already output the error message.
            return RESULT_ERROR;
        }

        filesystem::path key_file(parts[2]);
        rcpt.key_file_name = key_file.filename().string();
    } else if (method == "key" || method == "skey") {
        // label:skey:SECRET_KEY_HEX
        // For backward compatibility leave also "key" as the synonym for "skey" method.
        if (parts.size() != 3) return RESULT_USAGE;

        rcpt.type = RcptInfo::SKEY;
        if (!take_secret(rcpt.secret, parts[2], rcpt_arg, 2, true)) return RESULT_ERROR;
        if (rcpt.secret.size() != 32) {
            LOG_ERROR("Symmetric key has to be exactly 32 bytes long");
            return RESULT_ERROR;
        }
    } else if (method == "pw") {
        // label:pw:PASSWORD
        if (parts.size() != 3) return RESULT_USAGE;

        rcpt.type = RcptInfo::PASSWORD;
        if (!take_secret(rcpt.secret, parts[2], rcpt_arg, 2, false, &prompt)) return RESULT_ERROR;
    } else if (method == "p11sk" || method == "p11pk") {
        // label:p11sk:slot[:pin:key_id:key_label]
        rcpt.type = (method == "p11sk") ? RcptInfo::P11_SYMMETRIC : RcptInfo::P11_PKI;

        conf.libraryRequired = true;

        if (!parse_slot(parts[2], rcpt.p11.slot)) {
            LOG_ERROR("Slot must be a number from 0 to {}", UINT32_MAX);
            return RESULT_USAGE;
        }
        if (parts.size() > 3) {
            if (!take_secret(rcpt.secret, parts[3], rcpt_arg, 3, false, &prompt)) return RESULT_ERROR;
            if (parts.size() > 4) {
                if (!parts[4].empty()) {
                    rcpt.p11.key_id = fromHex(parts[4]);
                    if (rcpt.p11.key_id.empty()) {
                        LOG_ERROR("Key ID must be hexadecimal");
                        return RESULT_USAGE;
                    }
                }
                if (parts.size() > 5)
                    rcpt.p11.key_label = parts[5];
            }
        }

#ifndef NDEBUG
        // For debugging
        LOG_DBG("Method: {}", method);
        LOG_DBG("Slot: {}", rcpt.p11.slot);
        if (!rcpt.p11.key_id.empty())
            LOG_DBG("Key ID: {}", toHex(rcpt.p11.key_id));
        if (!rcpt.p11.key_label.empty())
            LOG_DBG("Key label: {}", rcpt.p11.key_label);
#endif
    } else if (method == "ncrypt") {
        // label:ncrypt:key_label[:pin]
        rcpt.type = RcptInfo::NCRYPT;

        if (parts.size() > 2) {
            rcpt.p11.key_label = parts[2];
            if (parts.size() > 3) {
                if (!take_secret(rcpt.secret, parts[3], rcpt_arg, 3, false)) return RESULT_ERROR;
            }
        }

#ifndef NDEBUG
        // For debugging
        LOG_DBG("Method: {}", method);
        LOG_DBG("Slot: {}", rcpt.p11.slot);
        if (!rcpt.p11.key_id.empty())
            LOG_DBG("Key ID: {}", toHex(rcpt.p11.key_id));
        if (!rcpt.p11.key_label.empty())
            LOG_DBG("Key label: {}", rcpt.p11.key_label);
#endif
    } else if (method == "share") {
        // label:share:RECIPIENT_ID
        if (parts.size() != 3) return RESULT_USAGE;

        rcpt.type = RcptInfo::SHARE;
        rcpt.id = parts[2];
    } else {
        LOG_ERROR("Unknown method: {}", method);
        return RESULT_USAGE;
    }
    rcpts.push_back(std::move(rcpt));
    prompts.push_back(prompt);
    return 2;
}

struct LockData {
    string_view lock_label;
    int lock_idx = -1;
    int64_t slot = -1;
    vector<uint8_t> key_id;
    string_view key_label;
    SecureBytes secret;
    bool prompt = false;
    bool pin = false;

    int validate(ToolConf& conf) {
        if (lock_idx == 0) {
            LOG_ERROR("Lock indices start from 1");
            return RESULT_USAGE;
        }
        if (lock_label.empty() && (lock_idx < 0) && (slot < 0)) {
            LOG_ERROR("No label nor index was provided");
            return RESULT_USAGE;
        }
        if ((slot >= 0) && conf.library.empty()) {
            LOG_ERROR("Cryptographic library is required");
            return RESULT_USAGE;
        }
        return RESULT_OK;
    }

    bool read_secret() {
        if (!prompt || inputSecret(secret, pin ? "Enter decryption PIN: " : "Enter decryption password: "))
            return true;
        LOG_ERROR("Failed to read the secret from standard input");
        return false;
    }

    RcptInfo recipient() const {
        return {.type=RcptInfo::LOCK, .label=string(lock_label), .secret=secret, .p11={slot, key_id, string(key_label)}, .lock_idx=lock_idx - 1};
    }
};

static int
parse_key_data(LockData& ldata, const int& arg_idx, int argc, char *argv[])
{
    string_view arg(argv[arg_idx]);
    if ((arg == "--label" || arg == "--label_idx" || arg == "--lock-idx") && (arg_idx + 1) < argc) {
        // Make sure the label or label index is provided only once.
        if (!ldata.lock_label.empty() || ldata.lock_idx > 0) {
            LOG_ERROR("The label or label's index was already provided");
            return RESULT_USAGE;
        }
        if (arg == "--label_idx" || arg == "--lock-idx") {
            if (!parseInteger(argv[arg_idx + 1], ldata.lock_idx)) {
                LOG_ERROR("Lock index is not a number");
                return RESULT_USAGE;
            }
            if (ldata.lock_idx < 1) {
                LOG_ERROR("Lock indices start from 1");
                return RESULT_USAGE;
            }
        } else {
            ldata.lock_label = argv[arg_idx + 1];
        }
        return 2;
    } else if (arg == "--password" || arg == "--pin" || arg == "--secret" || arg == "--pkey") {
        if ((arg_idx + 1) >= argc) return RESULT_USAGE;
        bool hex = arg == "--secret" || arg == "--pkey";
        if (!take_secret(ldata.secret, argv[arg_idx + 1], argv[arg_idx + 1], -1, hex, &ldata.prompt)) return RESULT_ERROR;
        ldata.pin = arg == "--pin";
        if (hex && ldata.secret.empty()) {
            LOG_ERROR("{} must be hexadecimal", arg);
            return RESULT_USAGE;
        }
        return 2;
    } else if (arg == "--pfkey") {
        if ((arg_idx + 1) >= argc) return RESULT_USAGE;
        ldata.secret = readAllBytes(argv[arg_idx + 1]);
        ldata.prompt = false;
        return 2;
    } else if (arg == "--slot") {
        if ((arg_idx + 1) >= argc) return RESULT_USAGE;
        if (!parse_slot(argv[arg_idx + 1], ldata.slot)) {
            LOG_ERROR("Slot must be a number from 0 to {}", UINT32_MAX);
            return RESULT_USAGE;
        }
        return 2;
    } else if (arg == "--key-id") {
        if ((arg_idx + 1) >= argc) return RESULT_USAGE;
        // Hex like the ID in p11pk/p11sk recipients
        ldata.key_id = fromHex(argv[arg_idx + 1]);
        if (ldata.key_id.empty()) {
            LOG_ERROR("Key ID must be hexadecimal");
            return RESULT_USAGE;
        }
        return 2;
    } else if (arg == "--key-label") {
        if ((arg_idx + 1) >= argc) return RESULT_USAGE;
        ldata.key_label = argv[arg_idx + 1];
        return 2;
    }
    return 0;
}

//
// cdoc-tool encrypt --rcpt RECIPIENT [--rcpt...] --out OUTPUTFILE FILE [FILE...]
// Where RECIPIENT has a format:
//   label:cert:CERTIFICATE_HEX
//	 label:key:SECRET_KEY_HEX
//   label:pw:PASSWORD
//	 label:p11sk:SLOT:[PIN]:[ID]:[LABEL]
//	 label:p11pk:SLOT:[PIN]:[ID]:[LABEL]
//

static int
validateEncryptionInfo(const ToolConf &conf, std::vector<libcdoc::RcptInfo> &rcpts)
{
    if (rcpts.empty()) {
        LOG_ERROR("No recipients given");
        return RESULT_USAGE;
    }
    if (!conf.gen_label) {
        // If labels must not be generated then is there any Recipient without provided label?
        auto rcpt_wo_label{ find_if(rcpts.cbegin(), rcpts.cend(), [](const libcdoc::RcptInfo &rcpt) -> bool {return rcpt.label.empty();}) };
        if (rcpt_wo_label != rcpts.cend()) {
            if (rcpts.size() > 1) {
                LOG_ERROR("Not all Recipients have label");
            } else {
                LOG_ERROR("Label not provided");
            }
            return RESULT_USAGE;
        }
    }
    if (conf.out.empty()) {
        LOG_ERROR("No output specified");
        return RESULT_USAGE;
    }
    if (conf.libraryRequired && conf.library.empty()) {
        LOG_ERROR("Cryptographic library is required");
        return RESULT_USAGE;
    }
    // CDOC1 is supported only for encryption with certificate.
    if (conf.cdocVersion == 1) {
        auto rcpt_type_non_cert{ find_if(rcpts.cbegin(), rcpts.cend(), [](const libcdoc::RcptInfo &rcpt) -> bool {return rcpt.type != RcptInfo::CERT;}) };
        if (rcpt_type_non_cert != rcpts.cend()) {
            LOG_ERROR("CDOC version 1 container can be used for encryption with certificate only.");
            return RESULT_ERROR;
        }
    }
    return RESULT_OK;
}

static int ParseAndEncrypt(int argc, char *argv[])
{
    LOG_INFO("Encrypting");

    ToolConf conf;
    std::vector<libcdoc::RcptInfo> rcpts;
    std::vector<bool> prompts;

    //
    // Parse all arguments into ToolConf structure
    //
    int arg_idx = 0;
    while (arg_idx < argc) {
        int result = parse_common(conf, arg_idx, argc, argv);
        if (result < 0) return result;
        arg_idx += result;
        if (result > 0) continue;
        result = parse_rcpt(conf, rcpts, prompts, arg_idx, argc, argv);
        if (result < 0) return result;
        arg_idx += result;
        if (result > 0) continue;

        if (*argv[arg_idx] == '-') {
            LOG_ERROR("Unknown argument: {}", argv[arg_idx]);
            return RESULT_USAGE;
        } else {
            conf.input_files.push_back(argv[arg_idx]);
        }
        arg_idx += 1;
    }

    if (conf.input_files.empty()) {
        LOG_ERROR("No files specified");
        return RESULT_USAGE;
    }

    if (int result = validateEncryptionInfo(conf, rcpts); result != RESULT_OK) {
        return result;
    }

    if (int result = read_rcpt_secrets(rcpts, prompts); result != RESULT_OK) {
        return result;
    }

    CDocCipher cipher;
    if (int ret = cipher.Encrypt(conf, rcpts); ret != 0) {
        cerr << "Encryption failed";
        return ret;
    } else {
        cout << "Container " << conf.out << " encrypted successfully" << endl;
    }
    return 0;
}

//
// cdoc-tool decrypt ARGUMENTS FILE [OUTPU_DIR]
//   --label LABEL   CDoc container lock label
//   --slot SLOT     PKCS11 slot number
//   --secret|password|pin SECRET    Secret phrase (either lock password or PKCS11 pin)
//   --key-id        PKCS11 key id (hex)
//   --key-label     PKCS11 key label
//   --library       full path to cryptographic library to be used (needed for decryption with PKCS11)

static int ParseAndDecrypt(int argc, char *argv[])
{
    ToolConf conf;

    LockData ldata;

    int arg_idx = 0;
    while (arg_idx < argc) {
        int result = parse_common(conf, arg_idx, argc, argv);
        if (result < 0) return result;
        arg_idx += result;
        if (result > 0) continue;
        result = parse_key_data(ldata, arg_idx, argc, argv);
        if (result < 0) return result;
        arg_idx += result;
        if (result > 0) continue;

        if (argv[arg_idx][0] != '-') {
            if (conf.input_files.empty()) {
                conf.input_files.push_back(argv[arg_idx]);
            } else {
                conf.out = argv[arg_idx];
            }
            arg_idx += 1;
        } else {
            LOG_ERROR("Unknown argument: {}", argv[arg_idx]);
            return RESULT_USAGE;
        }
    }

    // Validating the input parameters
    int result = ldata.validate(conf);
    if (result != RESULT_OK) return result;

    if (conf.input_files.empty()) {
        LOG_ERROR("No file to decrypt");
        return RESULT_USAGE;
    }

    // If output directory was not specified, use current directory
    if (conf.out.empty()) {
        conf.out = ".";
    }

    if (!ldata.read_secret()) {
        return RESULT_ERROR;
    }

    CDocCipher cipher;
    RcptInfo rcpt = ldata.recipient();
    if (int ret = cipher.Decrypt(conf, rcpt); ret != 0) {
        cerr << "Decryption failed" << endl;
        if (ret == libcdoc::DATA_FORMAT_ERROR)
            cerr << "The container has non-conformant entry names; retry with --safe to extract repaired names" << endl;
        return ret;
    } else {
        cout << "Container " << conf.input_files[0] << " decrypted successfully" << endl;
    }
    return 0;
}

static int ParseAndReEncrypt(int argc, char *argv[])
{
    ToolConf conf;
    std::vector<libcdoc::RcptInfo> rcpts;
    std::vector<bool> prompts;
    LockData ldata;

    int arg_idx = 0;
    while (arg_idx < argc) {
        int result = parse_common(conf, arg_idx, argc, argv);
        if (result < 0) return result;
        arg_idx += result;
        if (result > 0) continue;
        result = parse_key_data(ldata, arg_idx, argc, argv);
        if (result < 0) return result;
        arg_idx += result;
        if (result > 0) continue;
        result = parse_rcpt(conf, rcpts, prompts, arg_idx, argc, argv);
        if (result < 0) return result;
        arg_idx += result;
        if (result > 0) continue;

        if (*argv[arg_idx] != '-') {
            conf.input_files.push_back(argv[arg_idx]);
        } else {
            LOG_ERROR("Unknown argument: {}", argv[arg_idx]);
            return RESULT_USAGE;
        }
        arg_idx += 1;
    }

    if (int result = validateEncryptionInfo(conf, rcpts); result != RESULT_OK) {
        return result;
    }

    if (int result = ldata.validate(conf); result != RESULT_OK) {
        return result;
    }

    if (!ldata.read_secret()) {
        return RESULT_ERROR;
    }
    if (int result = read_rcpt_secrets(rcpts, prompts); result != RESULT_OK) {
        return result;
    }

    CDocCipher cipher;
    RcptInfo rcpt = ldata.recipient();
    if (int ret = cipher.ReEncrypt(conf, rcpt, rcpts); ret != 0) {
        cerr << "Re-encryption failed" << std::endl;
        if (ret == libcdoc::DATA_FORMAT_ERROR)
            cerr << "The container has non-conformant entry names; retry with --safe to re-encrypt with repaired names" << std::endl;
        return ret;
    } else {
        cout << "Successfully re-encrypted container " << conf.input_files[0] << " to " << conf.out << std::endl;
    }
    return RESULT_OK;
}

//
// cdoc-tool locks FILE
//

static int ParseAndGetLocks(int argc, char *argv[])
{
    ToolConf conf;
    string_view container;

    //
    // Parse all arguments into ToolConf structure
    //
    int arg_idx = 0;
    while (arg_idx < argc) {
        int result = parse_common(conf, arg_idx, argc, argv);
        if (result < 0) return result;
        arg_idx += result;
        if (result > 0) continue;
        if (argv[arg_idx][0] == '-') {
            return RESULT_USAGE;
        } else {
            if (!container.empty()) return RESULT_USAGE;
            container = argv[arg_idx];
        }
        arg_idx += 1;
    }
    if (container.empty()) return RESULT_USAGE;

    CDocCipher cipher;
    // container points into argv and is null-terminated
    cipher.Locks(container.data());
    return 0;
}

int main(int argc, char *argv[])
{
    print_version(cout);

    if (argc < 2) {
        print_usage(cerr);
        return 1;
    }

    libcdoc::setLogLevel(LEVEL_WARNING);

    string_view command(argv[1]);

    CDocCipher cipher;
    int retVal = 2;     // Output the help by default.
    if (command == "encrypt") {
        retVal = ParseAndEncrypt(argc - 2, argv + 2);
    } else if (command == "decrypt") {
        retVal = ParseAndDecrypt(argc - 2, argv + 2);
    } else if (command == "re-encrypt") {
        retVal = ParseAndReEncrypt(argc - 2, argv + 2);
    } else if (command == "locks") {
        retVal = ParseAndGetLocks(argc - 2, argv + 2);
    } else {
        cerr << "Invalid command: " << command << endl;
    }

    if (retVal == RESULT_USAGE) {
        // We print usage information only in case the parse-function returned 2. Value 1 indicates other error.
        print_usage(cout);
    }

    setLogger(nullptr);
    return retVal;
}
