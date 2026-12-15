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

#ifndef GXDLMSIEC61334432LLCSETUP_H
#define GXDLMSIEC61334432LLCSETUP_H

#include "GXIgnore.h"
#include "GXDLMSObject.h"
#include "GXDLMSCosemEnums.h"

#ifndef DLMS_IGNORE_IEC_61334_4_32_LLC_SETUP

/**
 * @brief COSEM interface class 55: Iec61334_4_32LlcSetup.
 * @note Composite attributes retain their decoded COSEM array/structure types.
 *       Instances own their values; callers synchronize concurrent access.
 */
class CGXDLMSIec61334432LlcSetup : public CGXDLMSObject
{
    void Initialize();
    /** COSEM UINT16 value for MaxFrameLength. */
    unsigned short m_MaxFrameLength;
    /** COSEM ARRAY value for ReplyStatusList. */
    std::vector<CGXDLMSVariant> m_ReplyStatusList;

public:
    /** @brief Initializes the standard logical-name instance. */
    CGXDLMSIec61334432LlcSetup();
    /** @brief Initializes a logical-name instance. @param ln Six-component OBIS name. */
    CGXDLMSIec61334432LlcSetup(std::string ln);
    /** @brief Initializes an instance. @param ln OBIS name. @param sn Short-name base address. */
    CGXDLMSIec61334432LlcSetup(std::string ln, unsigned short sn);

    /** @brief Returns MaxFrameLength (COSEM UINT16).
     * @return Current protocol value. */
    unsigned short GetMaxFrameLength();
    /** @brief Updates MaxFrameLength.
     * @param value UINT16 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMaxFrameLength(unsigned short value);

    /** @brief Returns ReplyStatusList (COSEM ARRAY).
     * @return Object-owned value; the reference expires with this instance. */
    std::vector<CGXDLMSVariant>& GetReplyStatusList();
    /** @brief Updates ReplyStatusList.
     * @param value ARRAY protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetReplyStatusList(const std::vector<CGXDLMSVariant>& value);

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

#endif //DLMS_IGNORE_IEC_61334_4_32_LLC_SETUP
#endif //GXDLMSIEC61334432LLCSETUP_H
