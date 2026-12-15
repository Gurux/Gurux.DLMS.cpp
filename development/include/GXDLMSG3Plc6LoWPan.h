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

#ifndef GXDLMSG3PLC6LOWPAN_H
#define GXDLMSG3PLC6LOWPAN_H

#include "GXIgnore.h"
#include "GXDLMSObject.h"
#include "GXDLMSCosemEnums.h"

#ifndef DLMS_IGNORE_G3_PLC_6LO_WPAN

/**
 * @brief COSEM interface class 92: G3Plc6LoWPan.
 * @note Composite attributes retain their decoded COSEM array/structure types.
 *       Instances own their values; callers synchronize concurrent access.
 */
class CGXDLMSG3Plc6LoWPan : public CGXDLMSObject
{
    void Initialize();
    /** COSEM UINT8 value for MaxHops. */
    unsigned char m_MaxHops;
    /** COSEM UINT8 value for WeakLqiValue. */
    unsigned char m_WeakLqiValue;
    /** COSEM UINT8 value for SecurityLevel. */
    unsigned char m_SecurityLevel;
    /** COSEM ARRAY value for PrefixTable. */
    std::vector<CGXDLMSVariant> m_PrefixTable;
    /** COSEM ARRAY value for RoutingConfiguration. */
    std::vector<CGXDLMSVariant> m_RoutingConfiguration;
    /** COSEM UINT16 value for BroadcastLogTableEntryTtl. */
    unsigned short m_BroadcastLogTableEntryTtl;
    /** COSEM ARRAY value for RoutingTable. */
    std::vector<CGXDLMSVariant> m_RoutingTable;
    /** COSEM ARRAY value for ContextInformationTable. */
    std::vector<CGXDLMSVariant> m_ContextInformationTable;
    /** COSEM ARRAY value for BlacklistTable. */
    std::vector<CGXDLMSVariant> m_BlacklistTable;
    /** COSEM ARRAY value for BroadcastLogTable. */
    std::vector<CGXDLMSVariant> m_BroadcastLogTable;
    /** COSEM ARRAY value for GroupTable. */
    std::vector<CGXDLMSVariant> m_GroupTable;
    /** COSEM UINT16 value for MaxJoinWaitTime. */
    unsigned short m_MaxJoinWaitTime;
    /** COSEM UINT8 value for PathDiscoveryTime. */
    unsigned char m_PathDiscoveryTime;
    /** COSEM UINT8 value for ActiveKeyIndex. */
    unsigned char m_ActiveKeyIndex;
    /** COSEM UINT8 value for MetricType. */
    unsigned char m_MetricType;
    /** COSEM UINT16 value for CoordShortAddress. */
    unsigned short m_CoordShortAddress;
    /** COSEM BOOLEAN value for DisableDefaultRouting. */
    bool m_DisableDefaultRouting;
    /** COSEM ENUM value for DeviceType. */
    DLMS_DEVICE_TYPE m_DeviceType;
    /** COSEM BOOLEAN value for DefaultCoordRouteEnabled. */
    bool m_DefaultCoordRouteEnabled;
    /** COSEM ARRAY value for DestinationAddress. */
    std::vector<CGXDLMSVariant> m_DestinationAddress;
    /** COSEM UINT8 value for LowLQI. */
    unsigned char m_LowLQI;
    /** COSEM UINT8 value for HighLQI. */
    unsigned char m_HighLQI;

public:
    /** @brief Initializes the standard logical-name instance. */
    CGXDLMSG3Plc6LoWPan();
    /** @brief Initializes a logical-name instance. @param ln Six-component OBIS name. */
    CGXDLMSG3Plc6LoWPan(std::string ln);
    /** @brief Initializes an instance. @param ln OBIS name. @param sn Short-name base address. */
    CGXDLMSG3Plc6LoWPan(std::string ln, unsigned short sn);

    /** @brief Returns MaxHops (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetMaxHops();
    /** @brief Updates MaxHops.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMaxHops(unsigned char value);

    /** @brief Returns WeakLqiValue (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetWeakLqiValue();
    /** @brief Updates WeakLqiValue.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetWeakLqiValue(unsigned char value);

    /** @brief Returns SecurityLevel (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetSecurityLevel();
    /** @brief Updates SecurityLevel.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetSecurityLevel(unsigned char value);

    /** @brief Returns PrefixTable (COSEM ARRAY).
     * @return Object-owned value; the reference expires with this instance. */
    std::vector<CGXDLMSVariant>& GetPrefixTable();
    /** @brief Updates PrefixTable.
     * @param value ARRAY protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetPrefixTable(const std::vector<CGXDLMSVariant>& value);

    /** @brief Returns RoutingConfiguration (COSEM ARRAY).
     * @return Object-owned value; the reference expires with this instance. */
    std::vector<CGXDLMSVariant>& GetRoutingConfiguration();
    /** @brief Updates RoutingConfiguration.
     * @param value ARRAY protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetRoutingConfiguration(const std::vector<CGXDLMSVariant>& value);

    /** @brief Returns BroadcastLogTableEntryTtl (COSEM UINT16).
     * @return Current protocol value. */
    unsigned short GetBroadcastLogTableEntryTtl();
    /** @brief Updates BroadcastLogTableEntryTtl.
     * @param value UINT16 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetBroadcastLogTableEntryTtl(unsigned short value);

    /** @brief Returns RoutingTable (COSEM ARRAY).
     * @return Object-owned value; the reference expires with this instance. */
    std::vector<CGXDLMSVariant>& GetRoutingTable();
    /** @brief Updates RoutingTable.
     * @param value ARRAY protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetRoutingTable(const std::vector<CGXDLMSVariant>& value);

    /** @brief Returns ContextInformationTable (COSEM ARRAY).
     * @return Object-owned value; the reference expires with this instance. */
    std::vector<CGXDLMSVariant>& GetContextInformationTable();
    /** @brief Updates ContextInformationTable.
     * @param value ARRAY protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetContextInformationTable(const std::vector<CGXDLMSVariant>& value);

    /** @brief Returns BlacklistTable (COSEM ARRAY).
     * @return Object-owned value; the reference expires with this instance. */
    std::vector<CGXDLMSVariant>& GetBlacklistTable();
    /** @brief Updates BlacklistTable.
     * @param value ARRAY protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetBlacklistTable(const std::vector<CGXDLMSVariant>& value);

    /** @brief Returns BroadcastLogTable (COSEM ARRAY).
     * @return Object-owned value; the reference expires with this instance. */
    std::vector<CGXDLMSVariant>& GetBroadcastLogTable();
    /** @brief Updates BroadcastLogTable.
     * @param value ARRAY protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetBroadcastLogTable(const std::vector<CGXDLMSVariant>& value);

    /** @brief Returns GroupTable (COSEM ARRAY).
     * @return Object-owned value; the reference expires with this instance. */
    std::vector<CGXDLMSVariant>& GetGroupTable();
    /** @brief Updates GroupTable.
     * @param value ARRAY protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetGroupTable(const std::vector<CGXDLMSVariant>& value);

    /** @brief Returns MaxJoinWaitTime (COSEM UINT16).
     * @return Current protocol value. */
    unsigned short GetMaxJoinWaitTime();
    /** @brief Updates MaxJoinWaitTime.
     * @param value UINT16 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMaxJoinWaitTime(unsigned short value);

    /** @brief Returns PathDiscoveryTime (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetPathDiscoveryTime();
    /** @brief Updates PathDiscoveryTime.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetPathDiscoveryTime(unsigned char value);

    /** @brief Returns ActiveKeyIndex (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetActiveKeyIndex();
    /** @brief Updates ActiveKeyIndex.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetActiveKeyIndex(unsigned char value);

    /** @brief Returns MetricType (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetMetricType();
    /** @brief Updates MetricType.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMetricType(unsigned char value);

    /** @brief Returns CoordShortAddress (COSEM UINT16).
     * @return Current protocol value. */
    unsigned short GetCoordShortAddress();
    /** @brief Updates CoordShortAddress.
     * @param value UINT16 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetCoordShortAddress(unsigned short value);

    /** @brief Returns DisableDefaultRouting (COSEM BOOLEAN).
     * @return Current protocol value. */
    bool GetDisableDefaultRouting();
    /** @brief Updates DisableDefaultRouting.
     * @param value BOOLEAN protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetDisableDefaultRouting(bool value);

    /** @brief Returns DeviceType (COSEM ENUM).
     * @return Current protocol value. */
    DLMS_DEVICE_TYPE GetDeviceType();
    /** @brief Updates DeviceType.
     * @param value ENUM protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetDeviceType(DLMS_DEVICE_TYPE value);

    /** @brief Returns DefaultCoordRouteEnabled (COSEM BOOLEAN).
     * @return Current protocol value. */
    bool GetDefaultCoordRouteEnabled();
    /** @brief Updates DefaultCoordRouteEnabled.
     * @param value BOOLEAN protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetDefaultCoordRouteEnabled(bool value);

    /** @brief Returns DestinationAddress (COSEM ARRAY).
     * @return Object-owned value; the reference expires with this instance. */
    std::vector<CGXDLMSVariant>& GetDestinationAddress();
    /** @brief Updates DestinationAddress.
     * @param value ARRAY protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetDestinationAddress(const std::vector<CGXDLMSVariant>& value);

    /** @brief Returns LowLQI (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetLowLQI();
    /** @brief Updates LowLQI.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetLowLQI(unsigned char value);

    /** @brief Returns HighLQI (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetHighLQI();
    /** @brief Updates HighLQI.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetHighLQI(unsigned char value);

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

#endif //DLMS_IGNORE_G3_PLC_6LO_WPAN
#endif //GXDLMSG3PLC6LOWPAN_H
