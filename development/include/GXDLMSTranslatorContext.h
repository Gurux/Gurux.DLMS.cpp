// --------------------------------------------------------------------------
// Gurux Ltd
//
// Copyright (c) Gurux Ltd.
//
// This file is part of Gurux Device Framework.
//
// Commit: $Format:%H$
// Date:   $Format:%cI$
//
// This software is available under either of the following licenses:
//
// 1. GNU General Public License, version 2 only (GPL-2.0-only).
//    See the LICENSE file included with this distribution.
//
// 2. A commercial license granted by Gurux Ltd under a separate written
//    agreement. Use under this option requires a valid commercial license
//    and is governed by the terms of that agreement.
//
// If you have not obtained a commercial license from Gurux Ltd,
// use of this software is governed by GPL-2.0-only.
//
// Commercial licensing: https://www.gurux.fi/
//
// SPDX-License-Identifier: GPL-2.0-only OR LicenseRef-Gurux-Commercial
// --------------------------------------------------------------------------

#ifndef GXDLMSTRANSLATORCONTEXT_H
#define GXDLMSTRANSLATORCONTEXT_H

#include "GXIgnore.h"
#ifndef DLMS_IGNORE_XML_TRANSLATOR
#include "GXCipher.h"
#include "GXCryptoKeyParameter.h"
#include "GXPkcs8.h"

/** @brief Synchronous per-call cryptographic configuration for translation.
 *
 * The caller owns the cipher, key pairs and certificates. A context is not
 * retained by the translator. Serialize access to a shared context or cipher.
 * This separate type extends security features without changing the layout of
 * the existing CGXDLMSTranslator class.
 */
class CGXDLMSTranslatorContext
{
public:
    /** @brief Callback supplying keys or performing an entire cryptographic operation.
     * @param state Caller-owned state; may be NULL.
     * @param args Operation metadata and input/output buffers, borrowed for this call.
     * @return Zero on success, otherwise a DLMS error code.
     * @note Callbacks run synchronously and must not retain args references.
     */
    typedef int (*Callback)(void* state, CGXCryptoKeyParameter& args);

    /** @brief Borrowed native cipher, including suite, ECDH/signing key pairs and certificates. */
    CGXCipher& Cipher;
    /** @brief Sender system title for received protected messages; exactly eight bytes. */
    CGXByteBuffer ServerSystemTitle;
    /** @brief Optional key-encrypting key for general-ciphering wrapped keys. */
    CGXByteBuffer KeyEncryptionKey;
    /** @brief Optional broadcast key for identified-key ID one. */
    CGXByteBuffer BroadcastBlockCipherKey;
    /** @brief Trusted private-key/certificate pairs available to title-based key resolution. */
    std::vector<std::pair<CGXPkcs8, CGXx509Certificate> > Keys;
    /** @brief Optional TLS key metadata; transport TLS handshakes remain caller-owned. */
    std::pair<CGXPublicKey, CGXPrivateKey> TlsKeyPair;
    /** @brief Optional ephemeral key metadata for caller-provided cryptographic callbacks. */
    std::pair<CGXPublicKey, CGXPrivateKey> EphemeralKeyPair;
    /** @brief Request keys for each operation; NULL uses keys already in Cipher. */
    Callback OnKeys;
    /** @brief Perform cryptography externally; NULL selects the native AES-GCM implementation. */
    Callback OnCrypto;
    /** @brief Caller-owned callback state, never freed by the translator. */
    void* State;
    /** @brief Use general GLO/DED ciphering envelopes for outbound encryption. */
    bool UseGeneralProtection;
    /** @brief Interpret datetime deviations as UTC-to-local instead of local-to-UTC. */
    bool UseUtc2NormalTime;

    /** @brief Create a context borrowing an existing configured native cipher.
     * @param cipher Borrowed cipher; must outlive the context and synchronous calls.
     */
    explicit CGXDLMSTranslatorContext(CGXCipher& cipher) : Cipher(cipher),
        OnKeys(NULL), OnCrypto(NULL), State(NULL), UseGeneralProtection(false), UseUtc2NormalTime(false)
    {
    }
};
#endif
#endif
