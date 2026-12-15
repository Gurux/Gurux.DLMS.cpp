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

#ifndef GXDLMSWIRELESSMODEQCHANNEL_H
#define GXDLMSWIRELESSMODEQCHANNEL_H

#include "GXIgnore.h"
#include "GXDLMSObject.h"
#include "GXDLMSCosemEnums.h"

#ifndef DLMS_IGNORE_WIRELESS_MODE_Q_CHANNEL

/**
 * @brief COSEM interface class 73: WirelessModeQchannel.
 * @note Composite attributes retain their decoded COSEM array/structure types.
 *       Instances own their values; callers synchronize concurrent access.
 */
class CGXDLMSWirelessModeQchannel : public CGXDLMSObject
{
    void Initialize();
    /** COSEM ENUM value for AddressState. */
    DLMS_ADDRESS_STATE m_AddressState;
    /** COSEM OCTET_STRING value for DeviceAddress. */
    CGXByteBuffer m_DeviceAddress;
    /** COSEM OCTET_STRING value for AddressMask. */
    CGXByteBuffer m_AddressMask;

public:
    /** @brief Initializes the standard logical-name instance. */
    CGXDLMSWirelessModeQchannel();
    /** @brief Initializes a logical-name instance. @param ln Six-component OBIS name. */
    CGXDLMSWirelessModeQchannel(std::string ln);
    /** @brief Initializes an instance. @param ln OBIS name. @param sn Short-name base address. */
    CGXDLMSWirelessModeQchannel(std::string ln, unsigned short sn);

    /** @brief Returns AddressState (COSEM ENUM).
     * @return Current protocol value. */
    DLMS_ADDRESS_STATE GetAddressState();
    /** @brief Updates AddressState.
     * @param value ENUM protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetAddressState(DLMS_ADDRESS_STATE value);

    /** @brief Returns DeviceAddress (COSEM OCTET_STRING).
     * @return Object-owned value; the reference expires with this instance. */
    CGXByteBuffer& GetDeviceAddress();
    /** @brief Updates DeviceAddress.
     * @param value OCTET_STRING protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetDeviceAddress(const CGXByteBuffer& value);

    /** @brief Returns AddressMask (COSEM OCTET_STRING).
     * @return Object-owned value; the reference expires with this instance. */
    CGXByteBuffer& GetAddressMask();
    /** @brief Updates AddressMask.
     * @param value OCTET_STRING protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetAddressMask(const CGXByteBuffer& value);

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

#endif //DLMS_IGNORE_WIRELESS_MODE_Q_CHANNEL
#endif //GXDLMSWIRELESSMODEQCHANNEL_H
