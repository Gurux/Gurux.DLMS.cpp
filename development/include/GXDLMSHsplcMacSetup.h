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

#ifndef GXDLMSHSPLCMACSETUP_H
#define GXDLMSHSPLCMACSETUP_H

#include "GXIgnore.h"
#include "GXDLMSObject.h"
#include "GXDLMSCosemEnums.h"

#ifndef DLMS_IGNORE_HS_PLC_MAC_SETUP

/**
 * @brief COSEM interface class 140: HsplcMacSetup.
 * @note Composite attributes retain their decoded COSEM array/structure types.
 *       Instances own their values; callers synchronize concurrent access.
 */
class CGXDLMSHsplcMacSetup : public CGXDLMSObject
{
    void Initialize();
    /** COSEM UINT64 value for GroupId. */
    uint64_t m_GroupId;
    /** COSEM UINT64 value for SecondaryGroupId. */
    uint64_t m_SecondaryGroupId;
    /** COSEM UINT64 value for StationId. */
    uint64_t m_StationId;
    /** COSEM UINT64 value for ParentStationId. */
    uint64_t m_ParentStationId;
    /** COSEM BOOLEAN value for RepeaterStatus. */
    bool m_RepeaterStatus;
    /** COSEM ENUM value for EncryptionMode. */
    DLMS_HS_PLC_ENCRYPTION_MODE m_EncryptionMode;
    /** COSEM OCTET_STRING value for InitialEncryptionKey. */
    CGXByteBuffer m_InitialEncryptionKey;
    /** COSEM BOOLEAN value for RtsCts. */
    bool m_RtsCts;

public:
    /** @brief Initializes the standard logical-name instance. */
    CGXDLMSHsplcMacSetup();
    /** @brief Initializes a logical-name instance. @param ln Six-component OBIS name. */
    CGXDLMSHsplcMacSetup(std::string ln);
    /** @brief Initializes an instance. @param ln OBIS name. @param sn Short-name base address. */
    CGXDLMSHsplcMacSetup(std::string ln, unsigned short sn);

    /** @brief Returns GroupId (COSEM UINT64).
     * @return Current protocol value. */
    uint64_t GetGroupId();
    /** @brief Updates GroupId.
     * @param value UINT64 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetGroupId(uint64_t value);

    /** @brief Returns SecondaryGroupId (COSEM UINT64).
     * @return Current protocol value. */
    uint64_t GetSecondaryGroupId();
    /** @brief Updates SecondaryGroupId.
     * @param value UINT64 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetSecondaryGroupId(uint64_t value);

    /** @brief Returns StationId (COSEM UINT64).
     * @return Current protocol value. */
    uint64_t GetStationId();
    /** @brief Updates StationId.
     * @param value UINT64 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetStationId(uint64_t value);

    /** @brief Returns ParentStationId (COSEM UINT64).
     * @return Current protocol value. */
    uint64_t GetParentStationId();
    /** @brief Updates ParentStationId.
     * @param value UINT64 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetParentStationId(uint64_t value);

    /** @brief Returns RepeaterStatus (COSEM BOOLEAN).
     * @return Current protocol value. */
    bool GetRepeaterStatus();
    /** @brief Updates RepeaterStatus.
     * @param value BOOLEAN protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetRepeaterStatus(bool value);

    /** @brief Returns EncryptionMode (COSEM ENUM).
     * @return Current protocol value. */
    DLMS_HS_PLC_ENCRYPTION_MODE GetEncryptionMode();
    /** @brief Updates EncryptionMode.
     * @param value ENUM protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetEncryptionMode(DLMS_HS_PLC_ENCRYPTION_MODE value);

    /** @brief Returns InitialEncryptionKey (COSEM OCTET_STRING).
     * @return Object-owned value; the reference expires with this instance. */
    CGXByteBuffer& GetInitialEncryptionKey();
    /** @brief Updates InitialEncryptionKey.
     * @param value OCTET_STRING protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetInitialEncryptionKey(const CGXByteBuffer& value);

    /** @brief Returns RtsCts (COSEM BOOLEAN).
     * @return Current protocol value. */
    bool GetRtsCts();
    /** @brief Updates RtsCts.
     * @param value BOOLEAN protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetRtsCts(bool value);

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

#endif //DLMS_IGNORE_HS_PLC_MAC_SETUP
#endif //GXDLMSHSPLCMACSETUP_H
