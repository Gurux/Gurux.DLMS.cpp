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

#ifndef GXDLMSLORAWANSETUP_H
#define GXDLMSLORAWANSETUP_H

#include "GXIgnore.h"
#include "GXDLMSObject.h"
#include "GXDLMSCosemEnums.h"

class CGXDLMSClient;

#ifndef DLMS_IGNORE_LORA_WAN_SETUP

class CGXLoRaWanDeviceOperation
{
    unsigned short m_TotalJoinRequestCounter;
    unsigned short m_TimeSinceLastJoinRequest;
    unsigned short m_TimeSinceLastJoinAccept;

public:
    CGXLoRaWanDeviceOperation();

    unsigned short GetTotalJoinRequestCounter() const;
    void SetTotalJoinRequestCounter(unsigned short value);

    unsigned short GetTimeSinceLastJoinRequest() const;
    void SetTimeSinceLastJoinRequest(unsigned short value);

    unsigned short GetTimeSinceLastJoinAccept() const;
    void SetTimeSinceLastJoinAccept(unsigned short value);
};

class CGXLoRaWanModemVersions
{
    CGXByteBuffer m_HardwareVersion;
    CGXByteBuffer m_SoftwareVersion;
    CGXByteBuffer m_RegionalParametersVersion;
    CGXByteBuffer m_ProtocolVersion;

public:
    CGXLoRaWanModemVersions();

    const CGXByteBuffer& GetHardwareVersion() const;
    CGXByteBuffer& GetHardwareVersion();
    void SetHardwareVersion(const CGXByteBuffer& value);

    const CGXByteBuffer& GetSoftwareVersion() const;
    CGXByteBuffer& GetSoftwareVersion();
    void SetSoftwareVersion(const CGXByteBuffer& value);

    const CGXByteBuffer& GetRegionalParametersVersion() const;
    CGXByteBuffer& GetRegionalParametersVersion();
    void SetRegionalParametersVersion(const CGXByteBuffer& value);

    const CGXByteBuffer& GetProtocolVersion() const;
    CGXByteBuffer& GetProtocolVersion();
    void SetProtocolVersion(const CGXByteBuffer& value);
};

/**
 * @brief COSEM interface class 128: LoRaWanSetup.
 * @note Instances own their values. Callers synchronize concurrent access.
 */
class CGXDLMSLoRaWanSetup : public CGXDLMSObject
{
    static int Assign(CGXLoRaWanDeviceOperation& data, const CGXDLMSVariant& value);
    static int Assign(CGXLoRaWanModemVersions& data, const CGXDLMSVariant& value);

    void Initialize();
    /** COSEM ENUM value for Class. */
    DLMS_LORA_WAN_CLASS m_Class;
    /** COSEM ENUM value for State. */
    DLMS_LORA_WAN_STATE m_State;
    /** COSEM INT8 value for MaximumTransmitEirpSetting. */
    signed char m_MaximumTransmitEirpSetting;
    /** COSEM BOOLEAN value for AdaptiveDataRateMode. */
    bool m_AdaptiveDataRateMode;
    /** COSEM ENUM value for RegionalParameters. */
    DLMS_LORA_WAN_REGION m_RegionalParameters;
    /** COSEM STRUCTURE value for DeviceOperation. */
    CGXLoRaWanDeviceOperation m_DeviceOperation;
    /** COSEM STRUCTURE value for ModemVersions. */
    CGXLoRaWanModemVersions m_ModemVersions;
    /** COSEM UINT32 value for DeviceAddress. */
    uint32_t m_DeviceAddress;
    /** COSEM ENUM value for JoinStrategy. */
    unsigned char m_JoinStrategy;
    /** COSEM ARRAY value for MulticastParameters. */
    std::vector<CGXDLMSVariant> m_MulticastParameters;

public:
    /** @brief Initializes the standard logical-name instance. */
    CGXDLMSLoRaWanSetup();
    /** @brief Initializes a logical-name instance. @param ln Six-component OBIS name. */
    CGXDLMSLoRaWanSetup(std::string ln);
    /** @brief Initializes an instance. @param ln OBIS name. @param sn Short-name base address. */
    CGXDLMSLoRaWanSetup(std::string ln, unsigned short sn);

    /** @brief Returns Class (COSEM ENUM).
     * @return Current protocol value. */
    DLMS_LORA_WAN_CLASS GetClass();
    /** @brief Updates Class.
     * @param value ENUM protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetClass(DLMS_LORA_WAN_CLASS value);

    /** @brief Returns State (COSEM ENUM).
     * @return Current protocol value. */
    DLMS_LORA_WAN_STATE GetState();
    /** @brief Updates State.
     * @param value ENUM protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetState(DLMS_LORA_WAN_STATE value);

    /** @brief Returns MaximumTransmitEirpSetting (COSEM INT8).
     * @return Current protocol value. */
    signed char GetMaximumTransmitEirpSetting();
    /** @brief Updates MaximumTransmitEirpSetting.
     * @param value INT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMaximumTransmitEirpSetting(signed char value);

    /** @brief Returns AdaptiveDataRateMode (COSEM BOOLEAN).
     * @return Current protocol value. */
    bool GetAdaptiveDataRateMode();
    /** @brief Updates AdaptiveDataRateMode.
     * @param value BOOLEAN protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetAdaptiveDataRateMode(bool value);

    /** @brief Returns RegionalParameters (COSEM ENUM).
     * @return Current protocol value. */
    DLMS_LORA_WAN_REGION GetRegionalParameters();
    /** @brief Updates RegionalParameters.
     * @param value ENUM protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetRegionalParameters(DLMS_LORA_WAN_REGION value);

    /** @brief Returns DeviceOperation (COSEM STRUCTURE).
     * @return Object-owned value; the reference expires with this instance. */
    CGXLoRaWanDeviceOperation& GetDeviceOperation();
    /** @brief Updates DeviceOperation.
     * @param value STRUCTURE protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetDeviceOperation(const CGXDLMSVariant& value);
    /** Copy the typed DeviceOperation without constructing a protocol value. */
    int SetDeviceOperation(const CGXLoRaWanDeviceOperation& value);

    /** @brief Returns ModemVersions (COSEM STRUCTURE).
     * @return Object-owned value; the reference expires with this instance. */
    CGXLoRaWanModemVersions& GetModemVersions();
    /** @brief Updates ModemVersions.
     * @param value STRUCTURE protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetModemVersions(const CGXDLMSVariant& value);
    /** Copy the typed ModemVersions without constructing a protocol value. */
    int SetModemVersions(const CGXLoRaWanModemVersions& value);

    /** @brief Returns DeviceAddress (COSEM UINT32).
     * @return Current protocol value. */
    uint32_t GetDeviceAddress();
    /** @brief Updates DeviceAddress.
     * @param value UINT32 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetDeviceAddress(uint32_t value);

    /** @brief Returns JoinStrategy (COSEM ENUM).
     * @return Current protocol value. */
    unsigned char GetJoinStrategy();
    /** @brief Updates JoinStrategy.
     * @param value ENUM protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetJoinStrategy(unsigned char value);

    /** @brief Returns MulticastParameters (COSEM ARRAY).
     * @return Object-owned value; the reference expires with this instance. */
    std::vector<CGXDLMSVariant>& GetMulticastParameters();
    /** @brief Updates MulticastParameters.
     * @param value ARRAY protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetMulticastParameters(const std::vector<CGXDLMSVariant>& value);

    /** @brief Encodes COSEM action 1: DisconnectFromNetwork; performs no I/O.
     * @param client Client used to frame the request; must not be NULL.

     * @param reply Receives the request frames that the application sends.
     * @return Zero on success, or a DLMS validation/encoding error. */
    int DisconnectFromNetwork(CGXDLMSClient* client, std::vector<CGXByteBuffer>& reply);

    /** @brief Encodes COSEM action 2: ChangeClass; performs no I/O.
     * @param client Client used to frame the request; must not be NULL.
     * @param value Protocol argument (LoRaWanClass).
     * @param reply Receives the request frames that the application sends.
     * @return Zero on success, or a DLMS validation/encoding error. */
    int ChangeClass(CGXDLMSClient* client, DLMS_LORA_WAN_CLASS value, std::vector<CGXByteBuffer>& reply);

    /** @brief Encodes COSEM action 3: ChangeRegion; performs no I/O.
     * @param client Client used to frame the request; must not be NULL.
     * @param value Protocol argument (LoRaWanRegion).
     * @param reply Receives the request frames that the application sends.
     * @return Zero on success, or a DLMS validation/encoding error. */
    int ChangeRegion(CGXDLMSClient* client, DLMS_LORA_WAN_REGION value, std::vector<CGXByteBuffer>& reply);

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

#endif //DLMS_IGNORE_LORA_WAN_SETUP
#endif //GXDLMSLORAWANSETUP_H
