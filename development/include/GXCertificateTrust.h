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

#ifndef GX_CERTIFICATE_TRUST_H
#define GX_CERTIFICATE_TRUST_H
#include "enums.h"
#include <vector>

/**
 * @brief Check DLMS certificate profiles using caller-provisioned trust material.
 * Inputs are borrowed for the call. No network or operating system trust store is used.
 */
class CGXCertificateTrust
{
public:
    /** One DER certificate, at most 8192 bytes. */
    typedef std::vector<unsigned char> Der;
    /** Caller-owned collection of complete DER certificates. */
    typedef std::vector<Der> Certificates;
    /**
     * @brief Validate a pinned end-entity certificate at the current UTC time.
     * @param leaf Incoming certificate.
     * @param scheme Expected P-256 or P-384 key scheme.
     * @param pin Locally provisioned certificate in its original DER encoding.
     * @return True only for a valid end entity with an exact DER match.
     */
    static bool Direct(const Der& leaf, ECC scheme, const Der& pin);
    /**
     * @brief Verify a bounded issuer path at the current UTC time.
     * @param leaf Incoming end entity or non-self-issued intermediate CA.
     * @param scheme Expected curve for an end entity.
     * @param roots Trusted self-signed signing authorities.
     * @param intermediates Untrusted issuer candidates.
     * @return True if the path terminates at a supplied valid root.
     */
    static bool Chain(const Der& leaf, ECC scheme, const Certificates& roots,
                      const Certificates& intermediates);
};
#endif
