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

#include "../include/GXDLMSZigBeeTunnelSetup.h"
#include "../include/GXDLMSCosemCodec.h"
#include "../include/GXDLMSClient.h"

#ifndef DLMS_IGNORE_ZIG_BEE_TUNNEL_SETUP

CGXDLMSZigBeeTunnelSetup::CGXDLMSZigBeeTunnelSetup() :
    CGXDLMSObject(DLMS_OBJECT_TYPE_ZIG_BEE_TUNNEL_SETUP)
{
    GXHelpers::SetLogicalName("0.0.30.4.0.255", m_LN);
    Initialize();
}

CGXDLMSZigBeeTunnelSetup::CGXDLMSZigBeeTunnelSetup(std::string ln) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_ZIG_BEE_TUNNEL_SETUP, ln, 0)
{
    Initialize();
}

CGXDLMSZigBeeTunnelSetup::CGXDLMSZigBeeTunnelSetup(std::string ln, unsigned short sn) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_ZIG_BEE_TUNNEL_SETUP, ln, sn)
{
    Initialize();
}

void CGXDLMSZigBeeTunnelSetup::Initialize()
{
    CGXDLMSVariant value;
    int ret;
    m_Version = 0;
    m_MaximumIncomingTransferSize = (unsigned short)1500;
    m_MaximumOutgoingTransferSize = (unsigned short)1500;
    value.Clear();
    ret = CGXDLMSCosemCodec::Decode("0906000000000000", value);
    if (ret == 0)
    {
        m_ProtocolAddress.Clear();
        ret = m_ProtocolAddress.Set(value.byteArr, value.GetSize());
        if (ret != 0)
        {
            return;
        }
    }
    m_CloseTunnelTimeout = (unsigned short)65535;
}

unsigned short CGXDLMSZigBeeTunnelSetup::GetMaximumIncomingTransferSize()
{
    return m_MaximumIncomingTransferSize;
}

void CGXDLMSZigBeeTunnelSetup::SetMaximumIncomingTransferSize(unsigned short value)
{
    m_MaximumIncomingTransferSize = value;
}

unsigned short CGXDLMSZigBeeTunnelSetup::GetMaximumOutgoingTransferSize()
{
    return m_MaximumOutgoingTransferSize;
}

void CGXDLMSZigBeeTunnelSetup::SetMaximumOutgoingTransferSize(unsigned short value)
{
    m_MaximumOutgoingTransferSize = value;
}

CGXByteBuffer& CGXDLMSZigBeeTunnelSetup::GetProtocolAddress()
{
    return m_ProtocolAddress;
}

int CGXDLMSZigBeeTunnelSetup::SetProtocolAddress(const CGXByteBuffer& value)
{
    CGXByteBuffer copy;
    int ret = copy.Set(const_cast<CGXByteBuffer&>(value).GetData(), const_cast<CGXByteBuffer&>(value).GetSize());
    if (ret == 0)
    {
        m_ProtocolAddress = copy;
    }
    return ret;
}

unsigned short CGXDLMSZigBeeTunnelSetup::GetCloseTunnelTimeout()
{
    return m_CloseTunnelTimeout;
}

void CGXDLMSZigBeeTunnelSetup::SetCloseTunnelTimeout(unsigned short value)
{
    m_CloseTunnelTimeout = value;
}

int CGXDLMSZigBeeTunnelSetup::GetAttributeCount()
{
    return 5;
}

int CGXDLMSZigBeeTunnelSetup::GetMethodCount()
{
    return 0;
}

int CGXDLMSZigBeeTunnelSetup::GetDataType(int index, DLMS_DATA_TYPE& type)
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
        type = DLMS_DATA_TYPE_UINT16;
        return 0;
    case 3:
        type = DLMS_DATA_TYPE_UINT16;
        return 0;
    case 4:
        type = DLMS_DATA_TYPE_OCTET_STRING;
        return 0;
    case 5:
        type = DLMS_DATA_TYPE_UINT16;
        return 0;
    }
    return DLMS_ERROR_CODE_INVALID_PARAMETER;
}

void CGXDLMSZigBeeTunnelSetup::GetAttributeIndexToRead(bool all, std::vector<int>& attributes)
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

int CGXDLMSZigBeeTunnelSetup::GetValue(CGXDLMSSettings& settings, CGXDLMSValueEventArg& e)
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
        value = m_MaximumIncomingTransferSize;
        break;
    case 3:
        value = m_MaximumOutgoingTransferSize;
        break;
    case 4:
        value = m_ProtocolAddress;
        break;
    case 5:
        value = m_CloseTunnelTimeout;
        break;
    }
    if (ret != 0)
    {
        return ret;
    }
    return CGXDLMSCosemCodec::ReturnValue(settings, e, type, value);
}

int CGXDLMSZigBeeTunnelSetup::SetValue(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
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
        m_MaximumIncomingTransferSize = (unsigned short)value.uiVal;
        break;
    case 3:
        m_MaximumOutgoingTransferSize = (unsigned short)value.uiVal;
        break;
    case 4:
        m_ProtocolAddress.Clear();
        if ((ret = m_ProtocolAddress.Set(value.byteArr, value.GetSize())) != 0)
        {
            return ret;
        }
        break;
    case 5:
        m_CloseTunnelTimeout = (unsigned short)value.uiVal;
        break;
    }
    return 0;
}

void CGXDLMSZigBeeTunnelSetup::GetValues(std::vector<std::string>& values)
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

int CGXDLMSZigBeeTunnelSetup::Invoke(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
{
    e.SetError(DLMS_ERROR_CODE_READ_WRITE_DENIED);
    return 0;
}

#endif //DLMS_IGNORE_ZIG_BEE_TUNNEL_SETUP
