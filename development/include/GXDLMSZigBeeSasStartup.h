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

#ifndef GXDLMSZIGBEESASSTARTUP_H
#define GXDLMSZIGBEESASSTARTUP_H

#include "GXIgnore.h"
#include "GXDLMSObject.h"
#include "GXDLMSCosemEnums.h"

#ifndef DLMS_IGNORE_ZIG_BEE_SAS_STARTUP

/**
 * @brief COSEM interface class 101: ZigBeeSasStartup.
 * @note Composite attributes retain their decoded COSEM array/structure types.
 *       Instances own their values; callers synchronize concurrent access.
 */
class CGXDLMSZigBeeSasStartup : public CGXDLMSObject
{
    void Initialize();
    /** COSEM UINT16 value for ShortAddress. */
    unsigned short m_ShortAddress;
    /** COSEM OCTET_STRING value for ExtendedPanId. */
    CGXByteBuffer m_ExtendedPanId;
    /** COSEM UINT16 value for PanId. */
    unsigned short m_PanId;
    /** COSEM UINT32 value for ChannelMask. */
    uint32_t m_ChannelMask;
    /** COSEM UINT8 value for ProtocolVersion. */
    unsigned char m_ProtocolVersion;
    /** COSEM ENUM value for StackProfile. */
    unsigned char m_StackProfile;
    /** COSEM UINT8 value for StartUpControl. */
    unsigned char m_StartUpControl;
    /** COSEM OCTET_STRING value for TrustCenterAddress. */
    CGXByteBuffer m_TrustCenterAddress;
    /** COSEM OCTET_STRING value for LinkKey. */
    CGXByteBuffer m_LinkKey;
    /** COSEM OCTET_STRING value for NetworkKey. */
    CGXByteBuffer m_NetworkKey;
    /** COSEM BOOLEAN value for UseInsecureJoin. */
    bool m_UseInsecureJoin;

public:
    /** @brief Initializes the standard logical-name instance. */
    CGXDLMSZigBeeSasStartup();
    /** @brief Initializes a logical-name instance. @param ln Six-component OBIS name. */
    CGXDLMSZigBeeSasStartup(std::string ln);
    /** @brief Initializes an instance. @param ln OBIS name. @param sn Short-name base address. */
    CGXDLMSZigBeeSasStartup(std::string ln, unsigned short sn);

    /** @brief Returns ShortAddress (COSEM UINT16).
     * @return Current protocol value. */
    unsigned short GetShortAddress();
    /** @brief Updates ShortAddress.
     * @param value UINT16 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetShortAddress(unsigned short value);

    /** @brief Returns ExtendedPanId (COSEM OCTET_STRING).
     * @return Object-owned value; the reference expires with this instance. */
    CGXByteBuffer& GetExtendedPanId();
    /** @brief Updates ExtendedPanId.
     * @param value OCTET_STRING protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetExtendedPanId(const CGXByteBuffer& value);

    /** @brief Returns PanId (COSEM UINT16).
     * @return Current protocol value. */
    unsigned short GetPanId();
    /** @brief Updates PanId.
     * @param value UINT16 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetPanId(unsigned short value);

    /** @brief Returns ChannelMask (COSEM UINT32).
     * @return Current protocol value. */
    uint32_t GetChannelMask();
    /** @brief Updates ChannelMask.
     * @param value UINT32 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetChannelMask(uint32_t value);

    /** @brief Returns ProtocolVersion (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetProtocolVersion();
    /** @brief Updates ProtocolVersion.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetProtocolVersion(unsigned char value);

    /** @brief Returns StackProfile (COSEM ENUM).
     * @return Current protocol value. */
    unsigned char GetStackProfile();
    /** @brief Updates StackProfile.
     * @param value ENUM protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetStackProfile(unsigned char value);

    /** @brief Returns StartUpControl (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetStartUpControl();
    /** @brief Updates StartUpControl.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetStartUpControl(unsigned char value);

    /** @brief Returns TrustCenterAddress (COSEM OCTET_STRING).
     * @return Object-owned value; the reference expires with this instance. */
    CGXByteBuffer& GetTrustCenterAddress();
    /** @brief Updates TrustCenterAddress.
     * @param value OCTET_STRING protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetTrustCenterAddress(const CGXByteBuffer& value);

    /** @brief Returns LinkKey (COSEM OCTET_STRING).
     * @return Object-owned value; the reference expires with this instance. */
    CGXByteBuffer& GetLinkKey();
    /** @brief Updates LinkKey.
     * @param value OCTET_STRING protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetLinkKey(const CGXByteBuffer& value);

    /** @brief Returns NetworkKey (COSEM OCTET_STRING).
     * @return Object-owned value; the reference expires with this instance. */
    CGXByteBuffer& GetNetworkKey();
    /** @brief Updates NetworkKey.
     * @param value OCTET_STRING protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetNetworkKey(const CGXByteBuffer& value);

    /** @brief Returns UseInsecureJoin (COSEM BOOLEAN).
     * @return Current protocol value. */
    bool GetUseInsecureJoin();
    /** @brief Updates UseInsecureJoin.
     * @param value BOOLEAN protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetUseInsecureJoin(bool value);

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

#endif //DLMS_IGNORE_ZIG_BEE_SAS_STARTUP
#endif //GXDLMSZIGBEESASSTARTUP_H
