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

#include "../include/GXDLMSZigBeeNetworkControl.h"
#include "../include/GXDLMSCosemCodec.h"
#include "../include/GXDLMSClient.h"

#ifndef DLMS_IGNORE_ZIG_BEE_NETWORK_CONTROL

CGXDLMSZigBeeNetworkControl::CGXDLMSZigBeeNetworkControl() :
    CGXDLMSObject(DLMS_OBJECT_TYPE_ZIG_BEE_NETWORK_CONTROL)
{
    GXHelpers::SetLogicalName("0.0.30.3.0.255", m_LN);
    Initialize();
}

CGXDLMSZigBeeNetworkControl::CGXDLMSZigBeeNetworkControl(std::string ln) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_ZIG_BEE_NETWORK_CONTROL, ln, 0)
{
    Initialize();
}

CGXDLMSZigBeeNetworkControl::CGXDLMSZigBeeNetworkControl(std::string ln, unsigned short sn) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_ZIG_BEE_NETWORK_CONTROL, ln, sn)
{
    Initialize();
}

void CGXDLMSZigBeeNetworkControl::Initialize()
{
    m_Version = 0;
    m_EnableDisableJoining = (bool)0;
    m_JoinTimeout = (unsigned short)60;
    m_ActiveDevices.clear();
}

bool CGXDLMSZigBeeNetworkControl::GetEnableDisableJoining()
{
    return m_EnableDisableJoining;
}

void CGXDLMSZigBeeNetworkControl::SetEnableDisableJoining(bool value)
{
    m_EnableDisableJoining = value;
}

unsigned short CGXDLMSZigBeeNetworkControl::GetJoinTimeout()
{
    return m_JoinTimeout;
}

void CGXDLMSZigBeeNetworkControl::SetJoinTimeout(unsigned short value)
{
    m_JoinTimeout = value;
}

std::vector<CGXDLMSVariant>& CGXDLMSZigBeeNetworkControl::GetActiveDevices()
{
    return m_ActiveDevices;
}

int CGXDLMSZigBeeNetworkControl::SetActiveDevices(const std::vector<CGXDLMSVariant>& value)
{
    m_ActiveDevices = value;
    return 0;
}

int CGXDLMSZigBeeNetworkControl::RegisterDevice(CGXDLMSClient* client, CGXByteBuffer& ieeeAddress, unsigned char keyType, CGXByteBuffer& key, unsigned char deviceType, std::vector<CGXByteBuffer>& reply)
{
    CGXDLMSVariant argument0(ieeeAddress);
    CGXDLMSVariant argument1(keyType);
    CGXDLMSVariant argument2(key);
    CGXDLMSVariant argument3(deviceType);
    CGXDLMSVariant parameters;
    parameters.vt = DLMS_DATA_TYPE_STRUCTURE;
    parameters.Arr.push_back(argument0);
    parameters.Arr.push_back(argument1);
    parameters.Arr.push_back(argument2);
    parameters.Arr.push_back(argument3);
    return CGXDLMSCosemCodec::MethodRequest(client, this, 1, parameters, reply);
}

int CGXDLMSZigBeeNetworkControl::UnregisterDevice(CGXDLMSClient* client, CGXByteBuffer& data, std::vector<CGXByteBuffer>& reply)
{
    CGXDLMSVariant argument0(data);
    CGXDLMSVariant parameters(argument0);
    return CGXDLMSCosemCodec::MethodRequest(client, this, 2, parameters, reply);
}

int CGXDLMSZigBeeNetworkControl::UnregisterAllDevices(CGXDLMSClient* client, std::vector<CGXByteBuffer>& reply)
{
    CGXDLMSVariant parameters((char)0);
    return CGXDLMSCosemCodec::MethodRequest(client, this, 3, parameters, reply);
}

int CGXDLMSZigBeeNetworkControl::BackupPan(CGXDLMSClient* client, std::vector<CGXByteBuffer>& reply)
{
    CGXDLMSVariant parameters((char)0);
    return CGXDLMSCosemCodec::MethodRequest(client, this, 4, parameters, reply);
}

int CGXDLMSZigBeeNetworkControl::RestorePan(CGXDLMSClient* client, CGXByteBuffer& extendedPanId, const std::vector<CGXDLMSVariant>& devices, std::vector<CGXByteBuffer>& reply)
{
    CGXDLMSVariant argument0(extendedPanId);
    CGXDLMSVariant argument1;
    argument1.vt = DLMS_DATA_TYPE_ARRAY;
    argument1.Arr = devices;
    CGXDLMSVariant parameters;
    parameters.vt = DLMS_DATA_TYPE_STRUCTURE;
    parameters.Arr.push_back(argument0);
    parameters.Arr.push_back(argument1);
    return CGXDLMSCosemCodec::MethodRequest(client, this, 5, parameters, reply);
}

int CGXDLMSZigBeeNetworkControl::IdentifyDevice(CGXDLMSClient* client, CGXByteBuffer& data, std::vector<CGXByteBuffer>& reply)
{
    CGXDLMSVariant argument0(data);
    CGXDLMSVariant parameters(argument0);
    return CGXDLMSCosemCodec::MethodRequest(client, this, 6, parameters, reply);
}

int CGXDLMSZigBeeNetworkControl::RemoveMirror(CGXDLMSClient* client, CGXByteBuffer& macAddress, const std::string& mirrorControl, std::vector<CGXByteBuffer>& reply)
{
    CGXDLMSVariant argument0(macAddress);
    CGXDLMSVariant argument1(mirrorControl);
    argument1.vt = DLMS_DATA_TYPE_BIT_STRING;
    CGXDLMSVariant parameters;
    parameters.vt = DLMS_DATA_TYPE_STRUCTURE;
    parameters.Arr.push_back(argument0);
    parameters.Arr.push_back(argument1);
    return CGXDLMSCosemCodec::MethodRequest(client, this, 7, parameters, reply);
}

int CGXDLMSZigBeeNetworkControl::UpdateNetworkKey(CGXDLMSClient* client, std::vector<CGXByteBuffer>& reply)
{
    CGXDLMSVariant parameters((char)0);
    return CGXDLMSCosemCodec::MethodRequest(client, this, 8, parameters, reply);
}

int CGXDLMSZigBeeNetworkControl::UpdateLinkKey(CGXDLMSClient* client, CGXByteBuffer& data, std::vector<CGXByteBuffer>& reply)
{
    CGXDLMSVariant argument0(data);
    CGXDLMSVariant parameters(argument0);
    return CGXDLMSCosemCodec::MethodRequest(client, this, 9, parameters, reply);
}

int CGXDLMSZigBeeNetworkControl::CreatePan(CGXDLMSClient* client, std::vector<CGXByteBuffer>& reply)
{
    CGXDLMSVariant parameters((char)0);
    return CGXDLMSCosemCodec::MethodRequest(client, this, 10, parameters, reply);
}

int CGXDLMSZigBeeNetworkControl::RemovePan(CGXDLMSClient* client, std::vector<CGXByteBuffer>& reply)
{
    CGXDLMSVariant parameters((char)0);
    return CGXDLMSCosemCodec::MethodRequest(client, this, 11, parameters, reply);
}

int CGXDLMSZigBeeNetworkControl::GetAttributeCount()
{
    return 4;
}

int CGXDLMSZigBeeNetworkControl::GetMethodCount()
{
    return 11;
}

int CGXDLMSZigBeeNetworkControl::GetDataType(int index, DLMS_DATA_TYPE& type)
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
        type = DLMS_DATA_TYPE_BOOLEAN;
        return 0;
    case 3:
        type = DLMS_DATA_TYPE_UINT16;
        return 0;
    case 4:
        type = DLMS_DATA_TYPE_ARRAY;
        return 0;
    }
    return DLMS_ERROR_CODE_INVALID_PARAMETER;
}

void CGXDLMSZigBeeNetworkControl::GetAttributeIndexToRead(bool all, std::vector<int>& attributes)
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

int CGXDLMSZigBeeNetworkControl::GetValue(CGXDLMSSettings& settings, CGXDLMSValueEventArg& e)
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
        value = m_EnableDisableJoining;
        break;
    case 3:
        value = m_JoinTimeout;
        break;
    case 4:
        value.vt = DLMS_DATA_TYPE_ARRAY;
        value.Arr = m_ActiveDevices;
        break;
    }
    if (ret != 0)
    {
        return ret;
    }
    return CGXDLMSCosemCodec::ReturnValue(settings, e, type, value);
}

int CGXDLMSZigBeeNetworkControl::SetValue(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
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
    ret = CGXDLMSCosemCodec::Normalize(e.GetValue(), type, value);
    if (ret != 0)
    {
        return ret;
    }
    switch (e.GetIndex())
    {
    case 2:
        m_EnableDisableJoining = (bool)value.boolVal;
        break;
    case 3:
        m_JoinTimeout = (unsigned short)value.uiVal;
        break;
    case 4:
        m_ActiveDevices = value.Arr;
        break;
    }
    return 0;
}

void CGXDLMSZigBeeNetworkControl::GetValues(std::vector<std::string>& values)
{
    values.clear();
    std::string logicalName;
    GetLogicalName(logicalName);
    values.push_back(logicalName);
    CGXDLMSSettings settings(false);
    for (int index = 2; index <= GetAttributeCount(); ++index)
    {
        CGXDLMSVariant value;
        if (CGXDLMSCosemCodec::ReadAttribute(settings, this, index, value) == 0)
        {
            values.push_back(value.ToString());
        }
        else
        {
            values.push_back(std::string());
        }
    }
}

int CGXDLMSZigBeeNetworkControl::Invoke(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
{
    e.SetError(DLMS_ERROR_CODE_READ_WRITE_DENIED);
    return 0;
}

#endif //DLMS_IGNORE_ZIG_BEE_NETWORK_CONTROL
