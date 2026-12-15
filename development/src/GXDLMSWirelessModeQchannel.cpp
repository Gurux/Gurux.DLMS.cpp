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

#include "../include/GXDLMSWirelessModeQchannel.h"
#include "../include/GXDLMSCosemCodec.h"
#include "../include/GXDLMSClient.h"

#ifndef DLMS_IGNORE_WIRELESS_MODE_Q_CHANNEL

CGXDLMSWirelessModeQchannel::CGXDLMSWirelessModeQchannel() :
    CGXDLMSObject(DLMS_OBJECT_TYPE_WIRELESS_MODE_Q_CHANNEL)
{
    GXHelpers::SetLogicalName("0.0.0.0.0.0", m_LN);
    Initialize();
}

CGXDLMSWirelessModeQchannel::CGXDLMSWirelessModeQchannel(std::string ln) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_WIRELESS_MODE_Q_CHANNEL, ln, 0)
{
    Initialize();
}

CGXDLMSWirelessModeQchannel::CGXDLMSWirelessModeQchannel(std::string ln, unsigned short sn) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_WIRELESS_MODE_Q_CHANNEL, ln, sn)
{
    Initialize();
}

void CGXDLMSWirelessModeQchannel::Initialize()
{
    m_Version = 1;
    m_AddressState = (DLMS_ADDRESS_STATE)0;
    m_DeviceAddress.Clear();
    m_AddressMask.Clear();
}

DLMS_ADDRESS_STATE CGXDLMSWirelessModeQchannel::GetAddressState()
{
    return m_AddressState;
}

void CGXDLMSWirelessModeQchannel::SetAddressState(DLMS_ADDRESS_STATE value)
{
    m_AddressState = value;
}

CGXByteBuffer& CGXDLMSWirelessModeQchannel::GetDeviceAddress()
{
    return m_DeviceAddress;
}

int CGXDLMSWirelessModeQchannel::SetDeviceAddress(const CGXByteBuffer& value)
{
    CGXByteBuffer copy;
    int ret = copy.Set(const_cast<CGXByteBuffer&>(value).GetData(), const_cast<CGXByteBuffer&>(value).GetSize());
    if (ret == 0)
    {
        m_DeviceAddress = copy;
    }
    return ret;
}

CGXByteBuffer& CGXDLMSWirelessModeQchannel::GetAddressMask()
{
    return m_AddressMask;
}

int CGXDLMSWirelessModeQchannel::SetAddressMask(const CGXByteBuffer& value)
{
    CGXByteBuffer copy;
    int ret = copy.Set(const_cast<CGXByteBuffer&>(value).GetData(), const_cast<CGXByteBuffer&>(value).GetSize());
    if (ret == 0)
    {
        m_AddressMask = copy;
    }
    return ret;
}

int CGXDLMSWirelessModeQchannel::GetAttributeCount()
{
    return 4;
}

int CGXDLMSWirelessModeQchannel::GetMethodCount()
{
    return 0;
}

int CGXDLMSWirelessModeQchannel::GetDataType(int index, DLMS_DATA_TYPE& type)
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
        type = DLMS_DATA_TYPE_OCTET_STRING;
        return 0;
    case 4:
        type = DLMS_DATA_TYPE_OCTET_STRING;
        return 0;
    }
    return DLMS_ERROR_CODE_INVALID_PARAMETER;
}

void CGXDLMSWirelessModeQchannel::GetAttributeIndexToRead(bool all, std::vector<int>& attributes)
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

int CGXDLMSWirelessModeQchannel::GetValue(CGXDLMSSettings& settings, CGXDLMSValueEventArg& e)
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
        value = (unsigned char)m_AddressState;
        value.vt = DLMS_DATA_TYPE_ENUM;
        break;
    case 3:
        value = m_DeviceAddress;
        break;
    case 4:
        value = m_AddressMask;
        break;
    }
    if (ret != 0)
    {
        return ret;
    }
    return CGXDLMSCosemCodec::ReturnValue(settings, e, type, value);
}

int CGXDLMSWirelessModeQchannel::SetValue(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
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
        m_AddressState = (DLMS_ADDRESS_STATE)value.bVal;
        break;
    case 3:
        m_DeviceAddress.Clear();
        if ((ret = m_DeviceAddress.Set(value.byteArr, value.GetSize())) != 0)
        {
            return ret;
        }
        break;
    case 4:
        m_AddressMask.Clear();
        if ((ret = m_AddressMask.Set(value.byteArr, value.GetSize())) != 0)
        {
            return ret;
        }
        break;
    }
    return 0;
}

void CGXDLMSWirelessModeQchannel::GetValues(std::vector<std::string>& values)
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

int CGXDLMSWirelessModeQchannel::Invoke(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
{
    e.SetError(DLMS_ERROR_CODE_READ_WRITE_DENIED);
    return 0;
}

#endif //DLMS_IGNORE_WIRELESS_MODE_Q_CHANNEL
