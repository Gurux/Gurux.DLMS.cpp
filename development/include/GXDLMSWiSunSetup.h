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

#ifndef GXDLMSWISUNSETUP_H
#define GXDLMSWISUNSETUP_H

#include "GXIgnore.h"
#include "GXDLMSObject.h"
#include "GXBitString.h"
#include "GXDLMSCosemEnums.h"

class CGXDLMSClient;

#ifndef DLMS_IGNORE_WI_SUN_SETUP

class CGXWiSunChannelPlan
{
    unsigned char m_RegulatoryDomainIdentifier;
    unsigned char m_OperatingClassDesignator;

public:
    CGXWiSunChannelPlan();

    unsigned char GetRegulatoryDomainIdentifier() const;
    void SetRegulatoryDomainIdentifier(unsigned char value);

    unsigned char GetOperatingClassDesignator() const;
    void SetOperatingClassDesignator(unsigned char value);
};

class CGXWiSunChannelExclusions
{
    unsigned short m_NumberOfChannels;
    CGXBitString m_ExcludedChannels;

public:
    CGXWiSunChannelExclusions();

    unsigned short GetNumberOfChannels() const;
    void SetNumberOfChannels(unsigned short value);

    const CGXBitString& GetExcludedChannels() const;
    void SetExcludedChannels(const CGXBitString& value);
};

/**
 * @brief COSEM interface class 95: WiSunSetup.
 * @note Instances own their values. Callers synchronize concurrent access.
 */
class CGXDLMSWiSunSetup : public CGXDLMSObject
{
    static int Assign(CGXWiSunChannelPlan& data, const CGXDLMSVariant& value);
    static int Assign(CGXWiSunChannelExclusions& data, const CGXDLMSVariant& value);

    void Initialize();
    /** COSEM OCTET_STRING value for NetworkName. */
    CGXByteBuffer m_NetworkName;
    /** COSEM ENUM value for RoutingMethod. */
    DLMS_WI_SUN_ROUTING_METHOD m_RoutingMethod;
    /** COSEM UINT16 value for PanId. */
    unsigned short m_PanId;
    /** COSEM UINT8 value for DiscoveryMinimumInterval. */
    unsigned char m_DiscoveryMinimumInterval;
    /** COSEM UINT8 value for DiscoveryMaximumInterval. */
    unsigned char m_DiscoveryMaximumInterval;
    /** COSEM UINT8 value for DataMessageMinimumInterval. */
    unsigned char m_DataMessageMinimumInterval;
    /** COSEM UINT8 value for DataMessageMaximumInterval. */
    unsigned char m_DataMessageMaximumInterval;
    /** COSEM UINT8 value for DefaultDioIntervalMinimum. */
    unsigned char m_DefaultDioIntervalMinimum;
    /** COSEM UINT8 value for DefaultDioIntervalDoublings. */
    unsigned char m_DefaultDioIntervalDoublings;
    /** COSEM STRUCTURE value for ChannelPlan. */
    CGXWiSunChannelPlan m_ChannelPlan;
    /** COSEM ENUM value for ChannelFunction. */
    DLMS_WI_SUN_CHANNEL_FUNCTION m_ChannelFunction;
    /** COSEM NONE value for ExcludedChannels. */
    CGXDLMSVariant m_ExcludedChannels;
    /** COSEM ENUM value for JoinState. */
    DLMS_WI_SUN_JOIN_STATE m_JoinState;
    /** COSEM STRUCTURE value for RegulatoryChannelExclusions. */
    CGXWiSunChannelExclusions m_RegulatoryChannelExclusions;

public:
    /** @brief Initializes the standard logical-name instance. */
    CGXDLMSWiSunSetup();
    /** @brief Initializes a logical-name instance. @param ln Six-component OBIS name. */
    CGXDLMSWiSunSetup(std::string ln);
    /** @brief Initializes an instance. @param ln OBIS name. @param sn Short-name base address. */
    CGXDLMSWiSunSetup(std::string ln, unsigned short sn);

    /** @brief Returns NetworkName (COSEM OCTET_STRING).
     * @return Object-owned value; the reference expires with this instance. */
    CGXByteBuffer& GetNetworkName();
    /** @brief Updates NetworkName.
     * @param value OCTET_STRING protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetNetworkName(const CGXByteBuffer& value);

    /** @brief Returns RoutingMethod (COSEM ENUM).
     * @return Current protocol value. */
    DLMS_WI_SUN_ROUTING_METHOD GetRoutingMethod();
    /** @brief Updates RoutingMethod.
     * @param value ENUM protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetRoutingMethod(DLMS_WI_SUN_ROUTING_METHOD value);

    /** @brief Returns PanId (COSEM UINT16).
     * @return Current protocol value. */
    unsigned short GetPanId();
    /** @brief Updates PanId.
     * @param value UINT16 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetPanId(unsigned short value);

    /** @brief Returns DiscoveryMinimumInterval (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetDiscoveryMinimumInterval();
    /** @brief Updates DiscoveryMinimumInterval.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetDiscoveryMinimumInterval(unsigned char value);

    /** @brief Returns DiscoveryMaximumInterval (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetDiscoveryMaximumInterval();
    /** @brief Updates DiscoveryMaximumInterval.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetDiscoveryMaximumInterval(unsigned char value);

    /** @brief Returns DataMessageMinimumInterval (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetDataMessageMinimumInterval();
    /** @brief Updates DataMessageMinimumInterval.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetDataMessageMinimumInterval(unsigned char value);

    /** @brief Returns DataMessageMaximumInterval (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetDataMessageMaximumInterval();
    /** @brief Updates DataMessageMaximumInterval.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetDataMessageMaximumInterval(unsigned char value);

    /** @brief Returns DefaultDioIntervalMinimum (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetDefaultDioIntervalMinimum();
    /** @brief Updates DefaultDioIntervalMinimum.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetDefaultDioIntervalMinimum(unsigned char value);

    /** @brief Returns DefaultDioIntervalDoublings (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetDefaultDioIntervalDoublings();
    /** @brief Updates DefaultDioIntervalDoublings.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetDefaultDioIntervalDoublings(unsigned char value);

    /** @brief Returns ChannelPlan (COSEM STRUCTURE).
     * @return Object-owned value; the reference expires with this instance. */
    CGXWiSunChannelPlan& GetChannelPlan();
    /** @brief Updates ChannelPlan.
     * @param value STRUCTURE protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetChannelPlan(const CGXDLMSVariant& value);
    /** Copy the typed ChannelPlan without constructing a protocol value. */
    int SetChannelPlan(const CGXWiSunChannelPlan& value);

    /** @brief Returns ChannelFunction (COSEM ENUM).
     * @return Current protocol value. */
    DLMS_WI_SUN_CHANNEL_FUNCTION GetChannelFunction();
    /** @brief Updates ChannelFunction.
     * @param value ENUM protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetChannelFunction(DLMS_WI_SUN_CHANNEL_FUNCTION value);

    /** @brief Returns ExcludedChannels (COSEM NONE).
     * @return Object-owned value; the reference expires with this instance. */
    CGXDLMSVariant& GetExcludedChannels();
    /** @brief Updates ExcludedChannels.
     * @param value NONE protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetExcludedChannels(const CGXDLMSVariant& value);

    /** @brief Returns JoinState (COSEM ENUM).
     * @return Current protocol value. */
    DLMS_WI_SUN_JOIN_STATE GetJoinState();
    /** @brief Updates JoinState.
     * @param value ENUM protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetJoinState(DLMS_WI_SUN_JOIN_STATE value);

    /** @brief Returns RegulatoryChannelExclusions (COSEM STRUCTURE).
     * @return Object-owned value; the reference expires with this instance. */
    CGXWiSunChannelExclusions& GetRegulatoryChannelExclusions();
    /** @brief Updates RegulatoryChannelExclusions.
     * @param value STRUCTURE protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetRegulatoryChannelExclusions(const CGXDLMSVariant& value);
    /** Copy the typed RegulatoryChannelExclusions without constructing a protocol value. */
    int SetRegulatoryChannelExclusions(const CGXWiSunChannelExclusions& value);

    /** @brief Encodes COSEM action 1: ResetJoinState; performs no I/O.
     * @param client Client used to frame the request; must not be NULL.

     * @param reply Receives the request frames that the application sends.
     * @return Zero on success, or a DLMS validation/encoding error. */
    int ResetJoinState(CGXDLMSClient* client, std::vector<CGXByteBuffer>& reply);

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

#endif //DLMS_IGNORE_WI_SUN_SETUP
#endif //GXDLMSWISUNSETUP_H
