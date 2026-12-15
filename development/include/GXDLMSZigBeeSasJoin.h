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

#ifndef GXDLMSZIGBEESASJOIN_H
#define GXDLMSZIGBEESASJOIN_H

#include "GXIgnore.h"
#include "GXDLMSObject.h"
#include "GXDLMSCosemEnums.h"

#ifndef DLMS_IGNORE_ZIG_BEE_SAS_JOIN

/**
 * @brief COSEM interface class 102: ZigBeeSasJoin.
 * @note Composite attributes retain their decoded COSEM array/structure types.
 *       Instances own their values; callers synchronize concurrent access.
 */
class CGXDLMSZigBeeSasJoin : public CGXDLMSObject
{
    void Initialize();
    /** COSEM UINT8 value for ScanAttempts. */
    unsigned char m_ScanAttempts;
    /** COSEM UINT16 value for TimeBetweenScans. */
    unsigned short m_TimeBetweenScans;
    /** COSEM UINT16 value for RejoinInterval. */
    unsigned short m_RejoinInterval;
    /** COSEM UINT16 value for RejoinRetryInterval. */
    unsigned short m_RejoinRetryInterval;

public:
    /** @brief Initializes the standard logical-name instance. */
    CGXDLMSZigBeeSasJoin();
    /** @brief Initializes a logical-name instance. @param ln Six-component OBIS name. */
    CGXDLMSZigBeeSasJoin(std::string ln);
    /** @brief Initializes an instance. @param ln OBIS name. @param sn Short-name base address. */
    CGXDLMSZigBeeSasJoin(std::string ln, unsigned short sn);

    /** @brief Returns ScanAttempts (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetScanAttempts();
    /** @brief Updates ScanAttempts.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetScanAttempts(unsigned char value);

    /** @brief Returns TimeBetweenScans (COSEM UINT16).
     * @return Current protocol value. */
    unsigned short GetTimeBetweenScans();
    /** @brief Updates TimeBetweenScans.
     * @param value UINT16 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetTimeBetweenScans(unsigned short value);

    /** @brief Returns RejoinInterval (COSEM UINT16).
     * @return Current protocol value. */
    unsigned short GetRejoinInterval();
    /** @brief Updates RejoinInterval.
     * @param value UINT16 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetRejoinInterval(unsigned short value);

    /** @brief Returns RejoinRetryInterval (COSEM UINT16).
     * @return Current protocol value. */
    unsigned short GetRejoinRetryInterval();
    /** @brief Updates RejoinRetryInterval.
     * @param value UINT16 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetRejoinRetryInterval(unsigned short value);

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

#endif //DLMS_IGNORE_ZIG_BEE_SAS_JOIN
#endif //GXDLMSZIGBEESASJOIN_H
