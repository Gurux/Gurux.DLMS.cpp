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

#ifndef GXDLMSZIGBEETUNNELSETUP_H
#define GXDLMSZIGBEETUNNELSETUP_H

#include "GXIgnore.h"
#include "GXDLMSObject.h"
#include "GXDLMSCosemEnums.h"

#ifndef DLMS_IGNORE_ZIG_BEE_TUNNEL_SETUP

/**
 * @brief COSEM interface class 105: ZigBeeTunnelSetup.
 * @note Composite attributes retain their decoded COSEM array/structure types.
 *       Instances own their values; callers synchronize concurrent access.
 */
class CGXDLMSZigBeeTunnelSetup : public CGXDLMSObject
{
    void Initialize();
    /** COSEM UINT16 value for MaximumIncomingTransferSize. */
    unsigned short m_MaximumIncomingTransferSize;
    /** COSEM UINT16 value for MaximumOutgoingTransferSize. */
    unsigned short m_MaximumOutgoingTransferSize;
    /** COSEM OCTET_STRING value for ProtocolAddress. */
    CGXByteBuffer m_ProtocolAddress;
    /** COSEM UINT16 value for CloseTunnelTimeout. */
    unsigned short m_CloseTunnelTimeout;

public:
    /** @brief Initializes the standard logical-name instance. */
    CGXDLMSZigBeeTunnelSetup();
    /** @brief Initializes a logical-name instance. @param ln Six-component OBIS name. */
    CGXDLMSZigBeeTunnelSetup(std::string ln);
    /** @brief Initializes an instance. @param ln OBIS name. @param sn Short-name base address. */
    CGXDLMSZigBeeTunnelSetup(std::string ln, unsigned short sn);

    /** @brief Returns MaximumIncomingTransferSize (COSEM UINT16).
     * @return Current protocol value. */
    unsigned short GetMaximumIncomingTransferSize();
    /** @brief Updates MaximumIncomingTransferSize.
     * @param value UINT16 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMaximumIncomingTransferSize(unsigned short value);

    /** @brief Returns MaximumOutgoingTransferSize (COSEM UINT16).
     * @return Current protocol value. */
    unsigned short GetMaximumOutgoingTransferSize();
    /** @brief Updates MaximumOutgoingTransferSize.
     * @param value UINT16 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMaximumOutgoingTransferSize(unsigned short value);

    /** @brief Returns ProtocolAddress (COSEM OCTET_STRING).
     * @return Object-owned value; the reference expires with this instance. */
    CGXByteBuffer& GetProtocolAddress();
    /** @brief Updates ProtocolAddress.
     * @param value OCTET_STRING protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetProtocolAddress(const CGXByteBuffer& value);

    /** @brief Returns CloseTunnelTimeout (COSEM UINT16).
     * @return Current protocol value. */
    unsigned short GetCloseTunnelTimeout();
    /** @brief Updates CloseTunnelTimeout.
     * @param value UINT16 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetCloseTunnelTimeout(unsigned short value);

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

#endif //DLMS_IGNORE_ZIG_BEE_TUNNEL_SETUP
#endif //GXDLMSZIGBEETUNNELSETUP_H
