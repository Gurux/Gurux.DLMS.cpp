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

#include "../include/GXDLMSLoRaWanSetup.h"
#include "../include/GXDLMSSettings.h"
#include "../include/GXDLMSClient.h"

#ifndef DLMS_IGNORE_LORA_WAN_SETUP

CGXLoRaWanDeviceOperation::CGXLoRaWanDeviceOperation() :
    m_TotalJoinRequestCounter(0),
    m_TimeSinceLastJoinRequest(0),
    m_TimeSinceLastJoinAccept(0)
{
}

unsigned short CGXLoRaWanDeviceOperation::GetTotalJoinRequestCounter() const
{
    return m_TotalJoinRequestCounter;
}

void CGXLoRaWanDeviceOperation::SetTotalJoinRequestCounter(unsigned short value)
{
    m_TotalJoinRequestCounter = value;
}

unsigned short CGXLoRaWanDeviceOperation::GetTimeSinceLastJoinRequest() const
{
    return m_TimeSinceLastJoinRequest;
}

void CGXLoRaWanDeviceOperation::SetTimeSinceLastJoinRequest(unsigned short value)
{
    m_TimeSinceLastJoinRequest = value;
}

unsigned short CGXLoRaWanDeviceOperation::GetTimeSinceLastJoinAccept() const
{
    return m_TimeSinceLastJoinAccept;
}

void CGXLoRaWanDeviceOperation::SetTimeSinceLastJoinAccept(unsigned short value)
{
    m_TimeSinceLastJoinAccept = value;
}

CGXLoRaWanModemVersions::CGXLoRaWanModemVersions()
{
}

const CGXByteBuffer& CGXLoRaWanModemVersions::GetHardwareVersion() const
{
    return m_HardwareVersion;
}

CGXByteBuffer& CGXLoRaWanModemVersions::GetHardwareVersion()
{
    return m_HardwareVersion;
}

void CGXLoRaWanModemVersions::SetHardwareVersion(const CGXByteBuffer& value)
{
    m_HardwareVersion = value;
}

const CGXByteBuffer& CGXLoRaWanModemVersions::GetSoftwareVersion() const
{
    return m_SoftwareVersion;
}

CGXByteBuffer& CGXLoRaWanModemVersions::GetSoftwareVersion()
{
    return m_SoftwareVersion;
}

void CGXLoRaWanModemVersions::SetSoftwareVersion(const CGXByteBuffer& value)
{
    m_SoftwareVersion = value;
}

const CGXByteBuffer& CGXLoRaWanModemVersions::GetRegionalParametersVersion() const
{
    return m_RegionalParametersVersion;
}

CGXByteBuffer& CGXLoRaWanModemVersions::GetRegionalParametersVersion()
{
    return m_RegionalParametersVersion;
}

void CGXLoRaWanModemVersions::SetRegionalParametersVersion(const CGXByteBuffer& value)
{
    m_RegionalParametersVersion = value;
}

const CGXByteBuffer& CGXLoRaWanModemVersions::GetProtocolVersion() const
{
    return m_ProtocolVersion;
}

CGXByteBuffer& CGXLoRaWanModemVersions::GetProtocolVersion()
{
    return m_ProtocolVersion;
}

void CGXLoRaWanModemVersions::SetProtocolVersion(const CGXByteBuffer& value)
{
    m_ProtocolVersion = value;
}

static int ToVariant(const CGXLoRaWanDeviceOperation& data, CGXDLMSVariant& value)
{
    value.Clear();
    value.vt = DLMS_DATA_TYPE_STRUCTURE;
    value.Arr.resize(3);
    value.Arr[0] = data.GetTotalJoinRequestCounter();
    value.Arr[1] = data.GetTimeSinceLastJoinRequest();
    value.Arr[2] = data.GetTimeSinceLastJoinAccept();
    return 0;
}

int CGXDLMSLoRaWanSetup::Assign(CGXLoRaWanDeviceOperation& data, const CGXDLMSVariant& value)
{
    static const DLMS_DATA_TYPE types[] = {
        DLMS_DATA_TYPE_UINT16, DLMS_DATA_TYPE_UINT16, DLMS_DATA_TYPE_UINT16
    };
    std::vector<CGXDLMSVariant> fields;
    int ret = GetFields(value, types, sizeof(types) / sizeof(types[0]), fields);
    if (ret != 0)
    {
        return ret;
    }
    data.SetTotalJoinRequestCounter(fields[0].uiVal);
    data.SetTimeSinceLastJoinRequest(fields[1].uiVal);
    data.SetTimeSinceLastJoinAccept(fields[2].uiVal);
    return 0;
}

static int ToVariant(CGXLoRaWanModemVersions& data, CGXDLMSVariant& value)
{
    if (data.GetHardwareVersion().GetSize() > 65535 ||
        data.GetSoftwareVersion().GetSize() > 65535 ||
        data.GetRegionalParametersVersion().GetSize() > 65535 ||
        data.GetProtocolVersion().GetSize() > 65535)
    {
        return DLMS_ERROR_CODE_OUTOFMEMORY;
    }
    value.Clear();
    value.vt = DLMS_DATA_TYPE_STRUCTURE;
    value.Arr.resize(4);
    value.Arr[0] = data.GetHardwareVersion();
    value.Arr[1] = data.GetSoftwareVersion();
    value.Arr[2] = data.GetRegionalParametersVersion();
    value.Arr[3] = data.GetProtocolVersion();
    return 0;
}

int CGXDLMSLoRaWanSetup::Assign(CGXLoRaWanModemVersions& data, const CGXDLMSVariant& value)
{
    static const DLMS_DATA_TYPE types[] = {
        DLMS_DATA_TYPE_OCTET_STRING, DLMS_DATA_TYPE_OCTET_STRING, DLMS_DATA_TYPE_OCTET_STRING,
        DLMS_DATA_TYPE_OCTET_STRING
    };
    std::vector<CGXDLMSVariant> fields;
    int ret = GetFields(value, types, sizeof(types) / sizeof(types[0]), fields);
    if (ret != 0)
    {
        return ret;
    }
    CGXLoRaWanModemVersions versions;
    if ((ret = versions.GetHardwareVersion().Set(fields[0].byteArr, fields[0].GetSize())) != 0)
    {
        return ret;
    }
    if ((ret = versions.GetSoftwareVersion().Set(fields[1].byteArr, fields[1].GetSize())) != 0)
    {
        return ret;
    }
    if ((ret = versions.GetRegionalParametersVersion().Set(fields[2].byteArr, fields[2].GetSize())) != 0)
    {
        return ret;
    }
    if ((ret = versions.GetProtocolVersion().Set(fields[3].byteArr, fields[3].GetSize())) != 0)
    {
        return ret;
    }
    data = versions;
    return 0;
}

CGXDLMSLoRaWanSetup::CGXDLMSLoRaWanSetup() :
    CGXDLMSObject(DLMS_OBJECT_TYPE_LORA_WAN_SETUP)
{
    GXHelpers::SetLogicalName("0.0.25.14.0.255", m_LN);
    Initialize();
}

CGXDLMSLoRaWanSetup::CGXDLMSLoRaWanSetup(std::string ln) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_LORA_WAN_SETUP, ln, 0)
{
    Initialize();
}

CGXDLMSLoRaWanSetup::CGXDLMSLoRaWanSetup(std::string ln, unsigned short sn) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_LORA_WAN_SETUP, ln, sn)
{
    Initialize();
}

void CGXDLMSLoRaWanSetup::Initialize()
{
    m_Version = 0;
    m_Class = (DLMS_LORA_WAN_CLASS)0;
    m_State = (DLMS_LORA_WAN_STATE)0;
    m_MaximumTransmitEirpSetting = (signed char)0;
    m_AdaptiveDataRateMode = (bool)0;
    m_RegionalParameters = (DLMS_LORA_WAN_REGION)0;
    m_DeviceAddress = (uint32_t)0;
    m_JoinStrategy = (unsigned char)0;
    m_MulticastParameters.clear();
}

DLMS_LORA_WAN_CLASS CGXDLMSLoRaWanSetup::GetClass()
{
    return m_Class;
}

void CGXDLMSLoRaWanSetup::SetClass(DLMS_LORA_WAN_CLASS value)
{
    m_Class = value;
}

DLMS_LORA_WAN_STATE CGXDLMSLoRaWanSetup::GetState()
{
    return m_State;
}

void CGXDLMSLoRaWanSetup::SetState(DLMS_LORA_WAN_STATE value)
{
    m_State = value;
}

signed char CGXDLMSLoRaWanSetup::GetMaximumTransmitEirpSetting()
{
    return m_MaximumTransmitEirpSetting;
}

void CGXDLMSLoRaWanSetup::SetMaximumTransmitEirpSetting(signed char value)
{
    m_MaximumTransmitEirpSetting = value;
}

bool CGXDLMSLoRaWanSetup::GetAdaptiveDataRateMode()
{
    return m_AdaptiveDataRateMode;
}

void CGXDLMSLoRaWanSetup::SetAdaptiveDataRateMode(bool value)
{
    m_AdaptiveDataRateMode = value;
}

DLMS_LORA_WAN_REGION CGXDLMSLoRaWanSetup::GetRegionalParameters()
{
    return m_RegionalParameters;
}

void CGXDLMSLoRaWanSetup::SetRegionalParameters(DLMS_LORA_WAN_REGION value)
{
    m_RegionalParameters = value;
}

CGXLoRaWanDeviceOperation& CGXDLMSLoRaWanSetup::GetDeviceOperation()
{
    return m_DeviceOperation;
}

int CGXDLMSLoRaWanSetup::SetDeviceOperation(const CGXLoRaWanDeviceOperation& value)
{
    m_DeviceOperation = value;
    return 0;
}

int CGXDLMSLoRaWanSetup::SetDeviceOperation(const CGXDLMSVariant& value)
{
    return Assign(m_DeviceOperation, value);
}

CGXLoRaWanModemVersions& CGXDLMSLoRaWanSetup::GetModemVersions()
{
    return m_ModemVersions;
}

int CGXDLMSLoRaWanSetup::SetModemVersions(const CGXLoRaWanModemVersions& value)
{
    if (value.GetHardwareVersion().GetSize() > 65535 || value.GetSoftwareVersion().GetSize() > 65535 ||
        value.GetRegionalParametersVersion().GetSize() > 65535 || value.GetProtocolVersion().GetSize() > 65535)
    {
        return DLMS_ERROR_CODE_OUTOFMEMORY;
    }
    if (&value == &m_ModemVersions)
    {
        return 0;
    }
    m_ModemVersions = value;
    return 0;
}

int CGXDLMSLoRaWanSetup::SetModemVersions(const CGXDLMSVariant& value)
{
    return Assign(m_ModemVersions, value);
}

uint32_t CGXDLMSLoRaWanSetup::GetDeviceAddress()
{
    return m_DeviceAddress;
}

void CGXDLMSLoRaWanSetup::SetDeviceAddress(uint32_t value)
{
    m_DeviceAddress = value;
}

unsigned char CGXDLMSLoRaWanSetup::GetJoinStrategy()
{
    return m_JoinStrategy;
}

void CGXDLMSLoRaWanSetup::SetJoinStrategy(unsigned char value)
{
    m_JoinStrategy = value;
}

std::vector<CGXDLMSVariant>& CGXDLMSLoRaWanSetup::GetMulticastParameters()
{
    return m_MulticastParameters;
}

int CGXDLMSLoRaWanSetup::SetMulticastParameters(const std::vector<CGXDLMSVariant>& value)
{
    m_MulticastParameters = value;
    return 0;
}

int CGXDLMSLoRaWanSetup::DisconnectFromNetwork(CGXDLMSClient* client, std::vector<CGXByteBuffer>& reply)
{
    CGXDLMSVariant parameters((char)0);
    return MethodRequest(client, 1, parameters, reply);
}

int CGXDLMSLoRaWanSetup::ChangeClass(CGXDLMSClient* client, DLMS_LORA_WAN_CLASS value, std::vector<CGXByteBuffer>& reply)
{
    CGXDLMSVariant argument0((unsigned char)value);
    argument0.vt = DLMS_DATA_TYPE_ENUM;
    CGXDLMSVariant parameters(argument0);
    return MethodRequest(client, 2, parameters, reply);
}

int CGXDLMSLoRaWanSetup::ChangeRegion(CGXDLMSClient* client, DLMS_LORA_WAN_REGION value, std::vector<CGXByteBuffer>& reply)
{
    CGXDLMSVariant argument0((unsigned char)value);
    argument0.vt = DLMS_DATA_TYPE_ENUM;
    CGXDLMSVariant parameters(argument0);
    return MethodRequest(client, 3, parameters, reply);
}

int CGXDLMSLoRaWanSetup::GetAttributeCount()
{
    return 11;
}

int CGXDLMSLoRaWanSetup::GetMethodCount()
{
    return 3;
}

int CGXDLMSLoRaWanSetup::GetDataType(int index, DLMS_DATA_TYPE& type)
{
    if (index < 1 || index > GetAttributeCount())
    {
        return DLMS_ERROR_CODE_INVALID_PARAMETER;
    }
    switch (index)
    {
    case 1:
        type = DLMS_DATA_TYPE_OCTET_STRING;
        return 0;
    case 2:
        type = DLMS_DATA_TYPE_ENUM;
        return 0;
    case 3:
        type = DLMS_DATA_TYPE_ENUM;
        return 0;
    case 4:
        type = DLMS_DATA_TYPE_INT8;
        return 0;
    case 5:
        type = DLMS_DATA_TYPE_BOOLEAN;
        return 0;
    case 6:
        type = DLMS_DATA_TYPE_ENUM;
        return 0;
    case 7:
        type = DLMS_DATA_TYPE_STRUCTURE;
        return 0;
    case 8:
        type = DLMS_DATA_TYPE_STRUCTURE;
        return 0;
    case 9:
        type = DLMS_DATA_TYPE_UINT32;
        return 0;
    case 10:
        type = DLMS_DATA_TYPE_ENUM;
        return 0;
    case 11:
        type = DLMS_DATA_TYPE_ARRAY;
        return 0;
    }
    return DLMS_ERROR_CODE_INVALID_PARAMETER;
}

void CGXDLMSLoRaWanSetup::GetAttributeIndexToRead(bool all, std::vector<int>& attributes)
{
    if (all || IsLogicalNameEmpty(m_LN))
    {
        attributes.push_back(1);
    }
    for (int index = 2; index <= GetAttributeCount(); ++index)
    {
        if (all || CanRead(index))
        {
            attributes.push_back(index);
        }
    }
}

int CGXDLMSLoRaWanSetup::GetValue(CGXDLMSSettings& settings, CGXDLMSValueEventArg& e)
{
    DLMS_DATA_TYPE type;
    int ret = GetDataType(e.GetIndex(), type);
    if (ret != 0)
    {
        return ret;
    }
    CGXDLMSVariant value;
    switch (e.GetIndex())
    {
    case 1:
        ret = GetLogicalName(this, value);
        break;
    case 2:
        value = (unsigned char)m_Class;
        value.vt = DLMS_DATA_TYPE_ENUM;
        break;
    case 3:
        value = (unsigned char)m_State;
        value.vt = DLMS_DATA_TYPE_ENUM;
        break;
    case 4:
        value = m_MaximumTransmitEirpSetting;
        break;
    case 5:
        value = m_AdaptiveDataRateMode;
        break;
    case 6:
        value = (unsigned char)m_RegionalParameters;
        value.vt = DLMS_DATA_TYPE_ENUM;
        break;
    case 7:
        ret = ToVariant(m_DeviceOperation, value);
        break;
    case 8:
        ret = ToVariant(m_ModemVersions, value);
        break;
    case 9:
        value = m_DeviceAddress;
        break;
    case 10:
        value = (unsigned char)m_JoinStrategy;
        value.vt = DLMS_DATA_TYPE_ENUM;
        break;
    case 11:
        value.vt = DLMS_DATA_TYPE_ARRAY;
        value.Arr = m_MulticastParameters;
        break;
    }
    if (ret != 0)
    {
        return ret;
    }
    return e.SetTypedValue(settings, type, value);
}

int CGXDLMSLoRaWanSetup::SetValue(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
{
    DLMS_DATA_TYPE type;
    int ret = GetDataType(e.GetIndex(), type);
    if (ret != 0)
    {
        return ret;
    }
    if (e.GetIndex() == 1)
    {
        return SetLogicalName(this, e.GetValue());
    }
    CGXDLMSVariant value;
    ret = Normalize(e.GetValue(), type, value);
    if (ret != 0)
    {
        return ret;
    }
    switch (e.GetIndex())
    {
    case 2:
        m_Class = (DLMS_LORA_WAN_CLASS)value.bVal;
        break;
    case 3:
        m_State = (DLMS_LORA_WAN_STATE)value.bVal;
        break;
    case 4:
        m_MaximumTransmitEirpSetting = (signed char)value.cVal;
        break;
    case 5:
        m_AdaptiveDataRateMode = (bool)value.boolVal;
        break;
    case 6:
        m_RegionalParameters = (DLMS_LORA_WAN_REGION)value.bVal;
        break;
    case 7:
        return SetDeviceOperation(value);
    case 8:
        return SetModemVersions(value);
    case 9:
        m_DeviceAddress = (uint32_t)value.ulVal;
        break;
    case 10:
        m_JoinStrategy = (unsigned char)value.bVal;
        break;
    case 11:
        m_MulticastParameters = value.Arr;
        break;
    }
    return 0;
}

void CGXDLMSLoRaWanSetup::GetValues(std::vector<std::string>& values)
{
    values.clear();
    std::string logicalName;
    GetLogicalName(logicalName);
    values.push_back(logicalName);
    CGXDLMSSettings settings(false);
    for (int index = 2; index <= GetAttributeCount(); ++index)
    {
        CGXDLMSVariant value;
        if (CGXDLMSObject::ReadAttribute(settings, this, index, value) == 0)
        {
            values.push_back(value.ToString());
        }
        else
        {
            values.push_back(std::string());
        }
    }
}

int CGXDLMSLoRaWanSetup::Invoke(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
{
    e.SetError(DLMS_ERROR_CODE_READ_WRITE_DENIED);
    return 0;
}

#endif //DLMS_IGNORE_LORA_WAN_SETUP
