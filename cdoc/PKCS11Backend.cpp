// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "PKCS11Backend.h"
#include "Certificate.h"
#include "Crypto.h"
#include "Utils.h"

#include "pkcs11.h"

#include <openssl/asn1.h>
#include <openssl/ec.h>
#include <openssl/objects.h>

#include <array>
#include <functional>

#ifdef _WIN32
#include <Windows.h>
#else
#include <dlfcn.h>
#endif

struct CDOC_NO_EXPORT libcdoc::PKCS11Backend::Private
{
    result_t login(int slot, const std::vector<uint8_t>& pin);
    void logout();
	std::vector<CK_BYTE> attribute(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE obj, CK_ATTRIBUTE_TYPE type) const;

    std::vector<CK_OBJECT_HANDLE> findObjects(CK_SESSION_HANDLE session, CK_OBJECT_CLASS cls, const std::vector<CK_BYTE> &id, const std::string& label, const std::function<bool(CK_SESSION_HANDLE, CK_OBJECT_HANDLE)> &validate) const;
    std::vector<libcdoc::PKCS11Backend::Handle> findAllObjects(CK_OBJECT_CLASS klass, const std::vector<uint8_t>& id, const std::string& label, const std::function<bool(CK_SESSION_HANDLE, CK_OBJECT_HANDLE)> &validate = nullptr);


#ifdef _WIN32
    CK_C_GetFunctionList load(const std::string &driver)
	{
#if WINAPI_FAMILY_PARTITION(WINAPI_PARTITION_DESKTOP)
        // LoadLibraryW would also search the working directory and PATH for a driver name
        const std::filesystem::path path(encodeName(driver));
        DWORD flags = LOAD_LIBRARY_SEARCH_DEFAULT_DIRS;
        if(path.is_absolute())
            flags |= LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR;
        h = LoadLibraryExW(path.c_str(), nullptr, flags);
        return h ? CK_C_GetFunctionList(GetProcAddress(h, "C_GetFunctionList")) : nullptr;
#else
        return nullptr;
#endif
	}

    HMODULE h {};
#else
    CK_C_GetFunctionList load(const std::string &driver) {
        h = dlopen(driver.c_str(), RTLD_LAZY);
        return h ? CK_C_GetFunctionList(dlsym(h, "C_GetFunctionList")) : nullptr;
	}

	void *h {};
#endif

    // Also unloads a driver that the constructor failed to initialize
    ~Private() {
        if(h)
#ifdef _WIN32
            FreeLibrary(h);
#else
            dlclose(h);
#endif
    }

	CK_FUNCTION_LIST *f {};
	CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
    // C_Logout would also end a login that another session of this application made
    bool owns_login = false;
};

libcdoc::result_t
libcdoc::PKCS11Backend::Private::login(int slot, const std::vector<uint8_t>& pin)
{
	if (!f || session) return PKCS11_ERROR;
    CK_RV result = f->C_OpenSession(slot, CKF_SERIAL_SESSION, nullptr, nullptr, &session);
	if(result != CKR_OK) {
        LOG_DBG("PKCS11: C_OpenSession failed, error code: {0:X} ({0:d})", result);
        session = CK_INVALID_HANDLE;
		return PKCS11_ERROR;
	}
	if (!pin.empty()) {
        result = f->C_Login(session, CKU_USER, CK_BYTE_PTR(pin.data()), CK_ULONG(pin.size()));
		switch(result) {
        case CKR_OK:
            LOG_DBG("PKCS11: C_Login OK");
            owns_login = true;
            break;
        case CKR_USER_ALREADY_LOGGED_IN:
            LOG_DBG("PKCS11: C_Login USER_ALREADY_LOGGED_IN");
            break;
        default:
            LOG_DBG("PKCS11: C_Login {}", result);
            f->C_CloseSession(session);
            session = CK_INVALID_HANDLE;
            return PKCS11_ERROR;
        }
	}
    return OK;
}

void
libcdoc::PKCS11Backend::Private::logout()
{
    if (!f || !session) return;
    if (owns_login)
        f->C_Logout(session);
    owns_login = false;
	f->C_CloseSession(session);
	session = CK_INVALID_HANDLE;
	key = CK_INVALID_HANDLE;
}

std::vector<CK_BYTE>
libcdoc::PKCS11Backend::Private::attribute(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE obj, CK_ATTRIBUTE_TYPE type) const
{
	CK_ATTRIBUTE attr { type, nullptr, 0 };
    if(f->C_GetAttributeValue(session, obj, &attr, 1) != CKR_OK ||
        attr.ulValueLen == CK_UNAVAILABLE_INFORMATION || !attr.ulValueLen)
		return {};
	std::vector<CK_BYTE> value(size_t(attr.ulValueLen));
	attr.pValue = value.data();
    if(f->C_GetAttributeValue(session, obj, &attr, 1) != CKR_OK || attr.ulValueLen > value.size())
		return {};
    value.resize(size_t(attr.ulValueLen));
	return value;
}

std::vector<CK_OBJECT_HANDLE>
libcdoc::PKCS11Backend::Private::findObjects(CK_SESSION_HANDLE session, CK_OBJECT_CLASS cls, const std::vector<CK_BYTE> &id, const std::string& label, const std::function<bool(CK_SESSION_HANDLE, CK_OBJECT_HANDLE)> &validate) const
{
	CK_BBOOL _true = CK_TRUE;
	std::vector<CK_ATTRIBUTE> attrs {
		{ CKA_CLASS, &cls, sizeof(cls) },
		{ CKA_TOKEN, &_true, sizeof(_true) }
	};
	if(!id.empty()) {
		attrs.push_back({ CKA_ID, CK_VOID_PTR(id.data()), CK_ULONG(id.size()) });
	}
	if(!label.empty()) {
		attrs.push_back({ CKA_LABEL, CK_VOID_PTR(label.data()), CK_ULONG(label.size()) });
	}
	CK_RV err = f->C_FindObjectsInit(session, attrs.data(), CK_ULONG(attrs.size()));
    if(err != CKR_OK) {
        LOG_DBG("PKCS11: C_FindObjectsInit {}", err);
		return {};
	}
    // Bounds the search when a driver never reports the end of the results
    constexpr size_t max_objects = 1024;
    std::vector<CK_OBJECT_HANDLE> result;
    std::array<CK_OBJECT_HANDLE, 32> batch;
    for(CK_ULONG count = 0; result.size() < max_objects;) {
        const auto capacity = CK_ULONG(std::min(batch.size(), max_objects - result.size()));
        err = f->C_FindObjects(session, batch.data(), capacity, &count);
        if(err != CKR_OK || count > capacity) {
            LOG_DBG("PKCS11: C_FindObjects {}", err);
            result.clear();
            break;
        }
        if(!count)
            break;
        result.insert(result.end(), batch.begin(), batch.begin() + count);
	}
    if(result.size() >= max_objects)
        LOG_WARN("PKCS11: object search stopped after {} objects", result.size());
    f->C_FindObjectsFinal(session);
    if (validate)
        std::erase_if(result, [&](CK_OBJECT_HANDLE obj) { return !validate(session, obj); });
    return result;
}

std::vector<libcdoc::PKCS11Backend::Handle>
libcdoc::PKCS11Backend::Private::findAllObjects(CK_OBJECT_CLASS klass, const std::vector<uint8_t>& id, const std::string& label, const std::function<bool(CK_SESSION_HANDLE, CK_OBJECT_HANDLE)> &validate)
{
	// Load all slots.
	CK_ULONG size = 0;
	if(f->C_GetSlotList(true, nullptr, &size) != CKR_OK) return {};
	std::vector<CK_SLOT_ID> slots(size);
    if(size && (f->C_GetSlotList(true, slots.data(), &size) != CKR_OK || size > slots.size())) return {};
    slots.resize(size);

	std::vector<libcdoc::PKCS11Backend::Handle> objs;
	// Iterate over all found slots
	for(const CK_SLOT_ID &slot: slots) {
        CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
		if(f->C_OpenSession(slot, CKF_SERIAL_SESSION, nullptr, nullptr, &session) != CKR_OK) continue;
        for(CK_OBJECT_HANDLE obj: findObjects(session, klass, id, label, validate)) {
            std::vector<CK_BYTE> obj_id = attribute(session, obj, CKA_ID);
            if (!id.empty() && obj_id != id) continue;
            if (!label.empty()) {
                std::vector<CK_BYTE> v = attribute(session, obj, CKA_LABEL);
                if (label != std::string_view((const char *) v.data(), v.size())) continue;
            }
            // Id and label match
            if (obj_id.empty()) continue;
            objs.push_back({(uint32_t) slot, std::move(obj_id)});
		}
        f->C_CloseSession(session);
	}
    return objs;
}

libcdoc::PKCS11Backend::PKCS11Backend(const std::string &driver)
	: d(nullptr)
{
	std::unique_ptr<Private> p = std::make_unique<Private>();
    // dlopen would return the main program for an empty path
    if (auto l = driver.empty() ? nullptr : p->load(driver);
        !l || l(&p->f) != CKR_OK || !p->f || p->f->C_Initialize(nullptr) != CKR_OK) {
        LOG_DBG("PKCS11: failed to load driver {}", driver);
        return;
    }
    LOG_DBG("PKCS11: C_Initialize OK");
	d = std::move(p);
}

libcdoc::PKCS11Backend::~PKCS11Backend()
{
    if (d)
        d->f->C_Finalize(nullptr);
}

std::vector<libcdoc::PKCS11Backend::Handle>
libcdoc::PKCS11Backend::findCertificates(const std::string& label)
{
	if (!d) return {};
	return d->findAllObjects(CKO_CERTIFICATE, {}, label);
}

std::vector<libcdoc::PKCS11Backend::Handle>
libcdoc::PKCS11Backend::findSecretKeys(const std::string& label)
{
	if (!d) return {};
	return d->findAllObjects(CKO_SECRET_KEY, {}, label);
}

std::vector<libcdoc::PKCS11Backend::Handle>
libcdoc::PKCS11Backend::findCertificates(const std::vector<uint8_t>& public_key)
{
    if(!d) return {};
    return d->findAllObjects(CKO_CERTIFICATE, {}, {}, [&](CK_SESSION_HANDLE session, CK_OBJECT_HANDLE object){
        std::vector<uint8_t> val = d->attribute(session, object, CKA_VALUE);
        return !val.empty() && Certificate(val).getPublicKey() == public_key;
    });
}

libcdoc::result_t
libcdoc::PKCS11Backend::useSecretKey(int slot, const std::vector<uint8_t>& pin, const std::vector<uint8_t>& id, const std::string& label)
{
	if(!d) return CRYPTO_ERROR;
    if (!d->session) {
        int result = d->login(slot, pin);
        if (result != OK) return result;
    }
    std::vector<CK_OBJECT_HANDLE> handles = d->findObjects(d->session, CKO_SECRET_KEY, id, label, nullptr);
    LOG_DBG("PKCS11: useSecretKey id={}; label={}; found {} keys", toHex(id), label, handles.size());
    if (handles.size() != 1) {
    	d->logout();
        return CRYPTO_ERROR;
    }
    d->key = handles[0];
    LOG_DBG("PKCS11: useSecretKey Using key {}", d->key);
    return OK;
}

libcdoc::result_t
libcdoc::PKCS11Backend::usePrivateKey(int slot, const std::vector<uint8_t>& pin, const std::vector<uint8_t>& id, const std::string& label)
{
    if(!d) return CRYPTO_ERROR;
    if (!d->session) {
        int result = d->login(slot, pin);
        if (result != OK) return result;
    }
    std::vector<CK_OBJECT_HANDLE> handles = d->findObjects(d->session, CKO_PRIVATE_KEY, id, label, nullptr);
    LOG_DBG("PKCS11: usePrivateKey id={}; label={}; found {} keys", toHex(id), label, handles.size());
    if (handles.size() != 1) {
    	d->logout();
        return CRYPTO_ERROR;
    }
    d->key = handles[0];
    LOG_DBG("PKCS11: usePrivateKey Using key {}", d->key);
    return OK;
}

libcdoc::result_t
libcdoc::PKCS11Backend::getCertificate(std::vector<uint8_t>& val, int slot, const std::vector<uint8_t>& pin, const std::vector<uint8_t>& id, const std::string& label)
{
    if(!d) return CRYPTO_ERROR;
    if (!d->session) {
        int result = d->login(slot, pin);
        if (result != OK) return result;
    }
    std::vector<CK_OBJECT_HANDLE> handles = d->findObjects(d->session, CKO_CERTIFICATE, id, label, nullptr);
    LOG_DBG("PKCS11: getCertificate id={}; label={}; found {} certificates", toHex(id), label, handles.size());
    if (handles.size() != 1) {
    	d->logout();
        return CRYPTO_ERROR;
    }
    CK_OBJECT_HANDLE handle = handles[0];
    val = d->attribute(d->session, handle, CKA_VALUE);
    if (val.empty()) {
        LOG_DBG("PKCS11: getCertificate CKA_VALUE error");
    	d->logout();
        return CRYPTO_ERROR;
    }
	d->logout();
    return OK;
}

libcdoc::result_t
libcdoc::PKCS11Backend::getPublicKey(std::vector<uint8_t>& val, int slot, const std::vector<uint8_t>& pin, const std::vector<uint8_t>& id, const std::string& label)
{
	if(!d) return CRYPTO_ERROR;
    if (!d->session) {
        int result = d->login(slot, pin);
        if (result != OK) return result;
    }
    std::vector<CK_OBJECT_HANDLE> handles = d->findObjects(d->session, CKO_PUBLIC_KEY, id, label, nullptr);
    LOG_DBG("PKCS11: getPublicKey id={}; label={}; found {} objects", toHex(id), label, handles.size());
    if (handles.size() != 1) {
    	d->logout();
        return CRYPTO_ERROR;
    }
	CK_OBJECT_HANDLE handle = handles[0];
	std::vector<uint8_t> v = d->attribute(d->session, handle, CKA_KEY_TYPE);
    if (v.size() != sizeof(CK_KEY_TYPE)) {
        LOG_DBG("PKCS11: getPublicKey CKA_KEY_TYPE error");
    	d->logout();
		return CRYPTO_ERROR;
	}
    if (*((CK_KEY_TYPE *) v.data()) != CKK_EC) {
        d->logout();
        return libcdoc::NOT_IMPLEMENTED;
    }
    std::vector<uint8_t> params = d->attribute(d->session, handle, CKA_EC_PARAMS);
    std::vector<uint8_t> point = d->attribute(d->session, handle, CKA_EC_POINT);
    d->logout();
    const uint8_t *p = params.data();
    auto curve = make_unique_ptr<ASN1_OBJECT_free>(d2i_ASN1_OBJECT(nullptr, &p, long(params.size())));
    int nid = curve ? OBJ_obj2nid(curve.get()) : NID_undef;
    if (nid == NID_undef) {
        LOG_DBG("PKCS11: CKA_EC_PARAMS is not a named curve");
        return CRYPTO_ERROR;
    }
    auto group = make_unique_ptr<EC_GROUP_free>(EC_GROUP_new_by_curve_name(nid));
    if (!group) {
        LOG_DBG("PKCS11: unsupported curve {}", nid);
        return CRYPTO_ERROR;
    }
    // PKCS#11 wraps the point in an OCTET STRING, some tokens return it raw. A raw uncompressed
    // point also starts with 0x04 and can parse as DER, so it is recognized by its length.
    const size_t raw_size = 1 + 2 * ((size_t(EC_GROUP_get_degree(group.get())) + 7) / 8);
    if (point.size() != raw_size && !point.empty() && point[0] == V_ASN1_OCTET_STRING) {
        p = point.data();
        if (auto wrapped = make_unique_ptr<ASN1_OCTET_STRING_free>(d2i_ASN1_OCTET_STRING(nullptr, &p, long(point.size())));
            wrapped && p == point.data() + point.size()) {
            const uint8_t *data = ASN1_STRING_get0_data(wrapped.get());
            point.assign(data, data + ASN1_STRING_length(wrapped.get()));
        }
    }
    auto key = Crypto::fromECPublicKeyDer(point, nid);
    if (!key) return CRYPTO_ERROR;
    val = Crypto::toPublicKeyDerLong(key.get());
    return val.empty() ? CRYPTO_ERROR : OK;
}

libcdoc::result_t
libcdoc::PKCS11Backend::decryptRSA(std::vector<uint8_t> &dst, const std::vector<uint8_t> &data, bool oaep, unsigned int idx)
{
    if(!d) return CRYPTO_ERROR;

    int result = connectToKey(idx, true);
    if (result != OK) return result;

    if (!oaep) {
        // If oaep is false, dst must be pre-allocated to the expected length.
        // This is required to apply the implicit-rejection countermeasure on padding failure.
        if (dst.empty()) {
            LOG_ERROR("PKCS11Backend::decryptRSA: dst must be pre-allocated for PKCS#1 v1.5 decryption");
            return CRYPTO_ERROR;
        }
        // Use raw RSA (CKM_RSA_X_509) so libcdoc can apply RFC 8017 implicit
        // rejection in user space. CKM_RSA_PKCS lets the token strip the
        // padding, but most PKCS#11 tokens leak the success/failure bit
        // through CKR_ENCRYPTED_DATA_INVALID vs CKR_OK and through the time
        // taken; the only portable mitigation is to never let the token see
        // the padding decision. CKM_RSA_X_509 is a baseline mechanism
        // supported by every PKCS#11 token that supports RSA.
        CK_MECHANISM mech { CKM_RSA_X_509, nullptr, 0 };
        if (d->f->C_DecryptInit(d->session, &mech, d->key) != CKR_OK) {
            d->logout();
            return CRYPTO_ERROR;
        }

        CK_ULONG em_size = 0;
        if (d->f->C_Decrypt(d->session, CK_CHAR_PTR(data.data()), CK_ULONG(data.size()), nullptr, &em_size) != CKR_OK) {
            d->logout();
            return CRYPTO_ERROR;
        }
        std::vector<uint8_t> em(size_t(em_size), 0);
        if (d->f->C_Decrypt(d->session, CK_CHAR_PTR(data.data()), CK_ULONG(data.size()), em.data(), &em_size) != CKR_OK ||
            em_size > em.size()) {
            libcdoc::cleanse(em);
            d->logout();
            return CRYPTO_ERROR;
        }
        em.resize(size_t(em_size));
        d->logout();

        // Derive a per-(key, ct) synthetic plaintext from the raw RSA
        // output (EM). EM is private-key-dependent and unpredictable to
        // attackers who do not know the private key.
        std::vector<uint8_t> synth = libcdoc::Crypto::syntheticPlaintextFromEM(em, data, dst.size());

        int rv = libcdoc::Crypto::rsaImplicitRejectFromEM(dst, em, data, synth, dst.size());
        libcdoc::cleanse(em);
        libcdoc::cleanse(synth);
        return rv;
    }

    CK_RSA_PKCS_OAEP_PARAMS params { CKM_SHA256, CKG_MGF1_SHA256, 0, nullptr, 0 };
    CK_MECHANISM mech { CKM_RSA_PKCS_OAEP, &params, sizeof(params) };
    if(d->f->C_DecryptInit(d->session, &mech, d->key) != CKR_OK) {
        d->logout();
        return CRYPTO_ERROR;
    }
    CK_ULONG size = 0;
    if(d->f->C_Decrypt(d->session, CK_CHAR_PTR(data.data()), CK_ULONG(data.size()), nullptr, &size) != CKR_OK) {
        d->logout();
        return CRYPTO_ERROR;
    }
    dst.resize(size);
    if(d->f->C_Decrypt(d->session, CK_CHAR_PTR(data.data()), CK_ULONG(data.size()), dst.data(), &size) != CKR_OK ||
        size > dst.size()) {
        // Always logout - failing to do so would leak the open session and
        // (worse) reveal whether the second C_Decrypt failed for "padding"
        // vs another reason via observable side-effects on the next call.
        libcdoc::cleanse(dst);
        dst.clear();
        d->logout();
        return CRYPTO_ERROR;
    }
    dst.resize(size);
    d->logout();
    return OK;
}

libcdoc::result_t
libcdoc::PKCS11Backend::deriveECDH1(std::vector<uint8_t>& dst, const std::vector<uint8_t> &public_key, unsigned int idx)
{
	if(!d) return CRYPTO_ERROR;
    // The key length below is taken from the uncompressed point
    if (public_key.empty()) return INVALID_PARAMS;

    int result = connectToKey(idx, true);
    if (result != OK) return result;

	CK_ECDH1_DERIVE_PARAMS ecdh_parms = { CKD_NULL, 0, nullptr, CK_ULONG(public_key.size()), CK_BYTE_PTR(public_key.data()) };
	CK_MECHANISM mech = { CKM_ECDH1_DERIVE, &ecdh_parms, sizeof(CK_ECDH1_DERIVE_PARAMS) };
	CK_BBOOL _false = CK_FALSE;
    CK_BBOOL _true = CK_TRUE;
	CK_OBJECT_CLASS newkey_class = CKO_SECRET_KEY;
	CK_KEY_TYPE newkey_type = CKK_GENERIC_SECRET;
    CK_ULONG value_len = (public_key.size() - 1) / 2;
    auto newkey_template = std::to_array<CK_ATTRIBUTE>({
        {CKA_TOKEN, &_false, sizeof(_false)},
        {CKA_CLASS, &newkey_class, sizeof(newkey_class)},
        {CKA_KEY_TYPE, &newkey_type, sizeof(newkey_type)},
        {CKA_SENSITIVE, &_false, sizeof(_false)},
        {CKA_EXTRACTABLE, &_true, sizeof(_true)},
        {CKA_VALUE_LEN, &value_len, sizeof(value_len)},
    });
	CK_OBJECT_HANDLE newkey = CK_INVALID_HANDLE;
    CK_RV p11result = d->f->C_DeriveKey(d->session, &mech, d->key, newkey_template.data(), CK_ULONG(newkey_template.size()), &newkey);
	if(p11result != CKR_OK) {
        LOG_DBG("PKCS11: deriveECDH1() C_DeriveKey {}", p11result);
		d->logout();
		return CRYPTO_ERROR;
	}

    dst = d->attribute(d->session, newkey, CKA_VALUE);
    LOG_TRACE_KEY("PKCS11: deriveECDH1() derived key: {}", dst);
	d->logout();
    return dst.empty() ? CRYPTO_ERROR : OK;
}

libcdoc::result_t
libcdoc::PKCS11Backend::extractHKDF(std::vector<uint8_t>& kek, const std::vector<uint8_t>& salt, const std::vector<uint8_t>& pw_salt, int32_t kdf_iter, unsigned int idx)
{
	if (kdf_iter > 0) return libcdoc::NOT_IMPLEMENTED;

	if(!d) return CRYPTO_ERROR;

    int result = connectToKey(idx, false);
    if (result != OK) return result;

    CK_HKDF_PARAMS hkdf_params {
        .bExtract = CK_TRUE,
        .bExpand = CK_FALSE,
        .prfHashMechanism = CKM_SHA256,
        .ulSaltType = CKF_HKDF_SALT_DATA,
        .pSalt = CK_BYTE_PTR(salt.data()),
        .ulSaltLen = CK_ULONG(salt.size()),
        .hSaltKey = CK_INVALID_HANDLE,
        .pInfo = nullptr,
        .ulInfoLen = 0,
    };
	CK_MECHANISM mech = {
		CKM_HKDF_DERIVE,
		&hkdf_params,
		sizeof(CK_HKDF_PARAMS)
	};
	CK_BBOOL _false = CK_FALSE;
    CK_BBOOL _true = CK_TRUE;
	CK_OBJECT_CLASS newkey_class = CKO_SECRET_KEY;
	CK_KEY_TYPE newkey_type = CKK_GENERIC_SECRET;
    // The SHA-256 PRK; like in deriveECDH1, tokens release its value only with these attributes
    CK_ULONG value_len = 32;
    auto newkey_template = std::to_array<CK_ATTRIBUTE>({
        {CKA_TOKEN, &_false, sizeof(_false)},
        {CKA_CLASS, &newkey_class, sizeof(newkey_class)},
        {CKA_KEY_TYPE, &newkey_type, sizeof(newkey_type)},
        {CKA_SENSITIVE, &_false, sizeof(_false)},
        {CKA_EXTRACTABLE, &_true, sizeof(_true)},
        {CKA_VALUE_LEN, &value_len, sizeof(value_len)},
    });
	CK_OBJECT_HANDLE newkey = CK_INVALID_HANDLE;
    CK_RV p11result = d->f->C_DeriveKey(d->session, &mech, d->key, newkey_template.data(), CK_ULONG(newkey_template.size()), &newkey);
	if(p11result != CKR_OK) {
        LOG_DBG("PKCS11: extractHKDF() C_DeriveKey {}", p11result);
		d->logout();
		return CRYPTO_ERROR;
	}

    kek = d->attribute(d->session, newkey, CKA_VALUE);
    LOG_TRACE_KEY("PKCS11: extractHKDF() derived key: {}", kek);
	d->logout();
    return kek.empty() ? CRYPTO_ERROR : OK;
}

libcdoc::result_t
libcdoc::PKCS11Backend::sign(std::vector<uint8_t>& dst, HashAlgorithm algorithm, const std::vector<uint8_t> &digest, unsigned int idx)
{
    if(!d) return CRYPTO_ERROR;

    int result = connectToKey(idx, true);
    if (result != OK) return result;

    CK_KEY_TYPE keyType {};
    CK_ATTRIBUTE attribute { CKA_KEY_TYPE, &keyType, sizeof(keyType) };
    if(d->f->C_GetAttributeValue(d->session, d->key, &attribute, 1) != CKR_OK ||
        attribute.ulValueLen != sizeof(keyType)) {
        d->logout();
        return PKCS11_ERROR;
    }
    if(keyType != CKK_RSA && keyType != CKK_EC) {
        d->logout();
        return NOT_IMPLEMENTED;
    }

    CK_RSA_PKCS_PSS_PARAMS pssParams {};
    CK_MECHANISM mech { CKM_ECDSA, nullptr, 0 };
    if(keyType == CKK_RSA) {
        switch(algorithm) {
        case libcdoc::CryptoBackend::HashAlgorithm::SHA_224: pssParams = { CKM_SHA224, CKG_MGF1_SHA224, 24 }; break;
        case libcdoc::CryptoBackend::HashAlgorithm::SHA_256: pssParams = { CKM_SHA256, CKG_MGF1_SHA256, 32 }; break;
        case libcdoc::CryptoBackend::HashAlgorithm::SHA_384: pssParams = { CKM_SHA384, CKG_MGF1_SHA384, 48 }; break;
        case libcdoc::CryptoBackend::HashAlgorithm::SHA_512: pssParams = { CKM_SHA512, CKG_MGF1_SHA512, 64 }; break;
        default:
            d->logout();
            return INVALID_PARAMS;
        }
        mech = { CKM_RSA_PKCS_PSS, &pssParams, sizeof(pssParams) };
    }

    if(d->f->C_SignInit(d->session, &mech, d->key) != CKR_OK) {
    	d->logout();
        return PKCS11_ERROR;
    }
    CK_ULONG size = 0;
    if(d->f->C_Sign(d->session, CK_BYTE_PTR(digest.data()), CK_ULONG(digest.size()), nullptr, &size) != CKR_OK) {
    	d->logout();
        return PKCS11_ERROR;
    }
    dst.resize(size_t(size));
    if(d->f->C_Sign(d->session, CK_BYTE_PTR(digest.data()), CK_ULONG(digest.size()), CK_BYTE_PTR(dst.data()), &size) != CKR_OK ||
        size > dst.size()) {
    	d->logout();
        return PKCS11_ERROR;
    }
    dst.resize(size);
    d->logout();
    return OK;
}
