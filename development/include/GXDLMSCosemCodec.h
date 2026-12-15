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

#ifndef GXDLMSCOSEMCODEC_H
#define GXDLMSCOSEMCODEC_H

#include "GXDLMSObject.h"
#include "GXDLMSSettings.h"

class CGXDLMSClient;

/** @brief Shared value conversion for COSEM interface-class implementations.
 * @note All buffers and values remain caller-owned. Calls perform no I/O and
 *       use the library's existing dynamically allocated variant storage. */
class CGXDLMSCosemCodec
{
public:
    /** @brief Encodes a client action request without sending it.
     * @param client Client used for addressing, authentication and framing; not NULL.
     * @param object Target instance; not NULL.
     * @param index One-based method index supported by the selected object version.
     * @param parameters Decoded COSEM action arguments.
     * @param reply Receives request frames that the application must send.
     * @return Zero on success, or a DLMS validation/encoding error. */
    static int MethodRequest(CGXDLMSClient* client, CGXDLMSObject* object, int index,
        CGXDLMSVariant& parameters, std::vector<CGXByteBuffer>& reply);
    /** @brief Recognizes the integer-zero parameter used by local reset actions.
     * @param value Decoded method parameter.
     * @return True for an INT8/UINT8/INT16/UINT16/INT32 value equal to zero. */
    static bool IsResetParameter(const CGXDLMSVariant& value);
    /** @brief Decodes a complete hexadecimal A-XDR value.
     * @param hex NUL-terminated protocol bytes in hexadecimal notation.
     * @param value Receives the decoded value.
     * @return Zero on success, or a DLMS decoding error. */
    static int Decode(const char* hex, CGXDLMSVariant& value);

    /** @brief Checks and converts an attribute before updating object state.
     * @param input Decoded protocol value.
     * @param type Required wire type, or NONE for a dynamically typed value.
     * @param value Receives the validated copy; input remains unchanged.
     * @return Zero on success, or a DLMS type/conversion error. */
    static int Normalize(const CGXDLMSVariant& input, DLMS_DATA_TYPE type, CGXDLMSVariant& value);

    /** @brief Validates and normalizes a fixed COSEM structure recursively.
     * @param input Decoded value to validate.
     * @param schema Initialized structure defining field counts and wire types.
     *               Empty arrays allow variable-length record collections.
     * @param value Receives the normalized copy only after successful validation.
     * @return Zero on success, or a DLMS type/conversion error. */
    static int NormalizeStructure(const CGXDLMSVariant& input,
        const CGXDLMSVariant& schema, CGXDLMSVariant& value);

    /** @brief Validates every record in a decoded COSEM array atomically.
     * @param input Array of decoded records; remains unchanged.
     * @param schemaHex Complete hexadecimal A-XDR structure defining one row.
     * @param value Receives normalized records only after all rows are valid.
     * @return Zero on success, or a DLMS decoding/type/conversion error. */
    static int NormalizeArray(const CGXDLMSVariant& input,
        const char* schemaHex, std::vector<CGXDLMSVariant>& value);

    /** @brief Places a typed value in an attribute event.
     * @param settings Session serialization settings.
     * @param e Receives the value; composite values are marked as encoded bytes.
     * @param type Attribute wire type.
     * @param value Decoded value to serialize.
     * @return Zero on success, or a DLMS encoding error. */
    static int ReturnValue(CGXDLMSSettings& settings, CGXDLMSValueEventArg& e,
        DLMS_DATA_TYPE type, CGXDLMSVariant& value);

    /** @brief Takes a decoded snapshot of an object attribute.
     * @param settings Session settings used by the target.
     * @param target Source object; must not be NULL.
     * @param index One-based attribute index.
     * @param value Receives an independent snapshot.
     * @return Zero on success, or the target/decoding error. */
    static int ReadAttribute(CGXDLMSSettings& settings, CGXDLMSObject* target,
        int index, CGXDLMSVariant& value);
};

#endif //GXDLMSCOSEMCODEC_H
