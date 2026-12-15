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

#ifndef GXDLMSDATAPROTECTION_H
#define GXDLMSDATAPROTECTION_H

#include "GXIgnore.h"
#include "GXDLMSObject.h"
#include "GXDLMSCosemEnums.h"

class CGXDLMSClient;

#ifndef DLMS_IGNORE_DATA_PROTECTION

/**
 * @brief COSEM interface class 30: DataProtection.
 * @note Composite attributes retain their decoded COSEM array/structure types.
 *       Instances own their values; callers synchronize concurrent access.
 */
class CGXDLMSDataProtection : public CGXDLMSObject
{
    void Initialize();
    /** COSEM OCTET_STRING value for Buffer. */
    CGXByteBuffer m_Buffer;
    /** COSEM ARRAY value for Objects. */
    std::vector<CGXDLMSVariant> m_Objects;
    /** COSEM ARRAY value for GetParameters. */
    std::vector<CGXDLMSVariant> m_GetParameters;
    /** COSEM ARRAY value for SetParameters. */
    std::vector<CGXDLMSVariant> m_SetParameters;
    /** COSEM ENUM value for RequiredProtection. */
    DLMS_REQUIRED_PROTECTION m_RequiredProtection;

public:
    /** @brief Initializes the standard logical-name instance. */
    CGXDLMSDataProtection();
    /** @brief Initializes a logical-name instance. @param ln Six-component OBIS name. */
    CGXDLMSDataProtection(std::string ln);
    /** @brief Initializes an instance. @param ln OBIS name. @param sn Short-name base address. */
    CGXDLMSDataProtection(std::string ln, unsigned short sn);

    /** @brief Returns Buffer (COSEM OCTET_STRING).
     * @return Object-owned value; the reference expires with this instance. */
    CGXByteBuffer& GetBuffer();
    /** @brief Updates Buffer.
     * @param value OCTET_STRING protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetBuffer(const CGXByteBuffer& value);

    /** @brief Returns Objects (COSEM ARRAY).
     * @return Object-owned value; the reference expires with this instance. */
    std::vector<CGXDLMSVariant>& GetObjects();
    /** @brief Updates Objects.
     * @param value ARRAY protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetObjects(const std::vector<CGXDLMSVariant>& value);

    /** @brief Returns GetParameters (COSEM ARRAY).
     * @return Object-owned value; the reference expires with this instance. */
    std::vector<CGXDLMSVariant>& GetGetParameters();
    /** @brief Updates GetParameters.
     * @param value ARRAY protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetGetParameters(const std::vector<CGXDLMSVariant>& value);

    /** @brief Returns SetParameters (COSEM ARRAY).
     * @return Object-owned value; the reference expires with this instance. */
    std::vector<CGXDLMSVariant>& GetSetParameters();
    /** @brief Updates SetParameters.
     * @param value ARRAY protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetSetParameters(const std::vector<CGXDLMSVariant>& value);

    /** @brief Returns RequiredProtection (COSEM ENUM).
     * @return Current protocol value. */
    DLMS_REQUIRED_PROTECTION GetRequiredProtection();
    /** @brief Updates RequiredProtection.
     * @param value ENUM protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetRequiredProtection(DLMS_REQUIRED_PROTECTION value);

    /** @brief Encodes protected COSEM action 1: GetProtectedAttributes; performs no I/O.
     * @param client Client used for addressing and framing; not NULL.
     * @param parameters Complete protocol action value prepared by the caller,
     * including the protection envelope; no local cryptography is performed.
     * @param reply Receives request frames to send to the device.
     * @return Zero on success, or a DLMS validation/encoding error. */
    int GetProtectedAttributes(CGXDLMSClient* client, CGXDLMSVariant& parameters, std::vector<CGXByteBuffer>& reply);

    /** @brief Encodes protected COSEM action 2: SetProtectedAttributes; performs no I/O.
     * @param client Client used for addressing and framing; not NULL.
     * @param parameters Complete protocol action value prepared by the caller,
     * including the protection envelope; no local cryptography is performed.
     * @param reply Receives request frames to send to the device.
     * @return Zero on success, or a DLMS validation/encoding error. */
    int SetProtectedAttributes(CGXDLMSClient* client, CGXDLMSVariant& parameters, std::vector<CGXByteBuffer>& reply);

    /** @brief Encodes protected COSEM action 3: InvokeProtectedMethod; performs no I/O.
     * @param client Client used for addressing and framing; not NULL.
     * @param parameters Complete protocol action value prepared by the caller,
     * including the protection envelope; no local cryptography is performed.
     * @param reply Receives request frames to send to the device.
     * @return Zero on success, or a DLMS validation/encoding error. */
    int InvokeProtectedMethod(CGXDLMSClient* client, CGXDLMSVariant& parameters, std::vector<CGXByteBuffer>& reply);

    /** @brief Number of attributes in the selected version. */
    int GetAttributeCount();
    /** @brief Number of methods in the selected version. */
    int GetMethodCount();
    /** @brief Replaces values with the attribute values in protocol order. */
    void GetValues(std::vector<std::string>& values);
    /** @brief Appends all attributes, or only readable attributes when all is false. */
    void GetAttributeIndexToRead(bool all, std::vector<int>& attributes);
    /** @brief Returns the wire type; rejects unsupported attribute indices. */
    int GetDataType(int index, DLMS_DATA_TYPE& type);
    /** @brief Reads an attribute; composite values are returned as encoded A-XDR. */
    int GetValue(CGXDLMSSettings& settings, CGXDLMSValueEventArg& e);
    /** @brief Updates a decoded attribute after checking its protocol type. */
    int SetValue(CGXDLMSSettings& settings, CGXDLMSValueEventArg& e);
    /** @brief Executes a supported COSEM action; reports access errors in e. */
    int Invoke(CGXDLMSSettings& settings, CGXDLMSValueEventArg& e);
};

#endif //DLMS_IGNORE_DATA_PROTECTION
#endif //GXDLMSDATAPROTECTION_H
