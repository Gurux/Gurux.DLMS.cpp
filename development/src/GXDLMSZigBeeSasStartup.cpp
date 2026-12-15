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

#include "../include/GXDLMSZigBeeSasStartup.h"
#include "../include/GXDLMSCosemCodec.h"
#include "../include/GXDLMSClient.h"

#ifndef DLMS_IGNORE_ZIG_BEE_SAS_STARTUP

CGXDLMSZigBeeSasStartup::CGXDLMSZigBeeSasStartup() :
    CGXDLMSObject(DLMS_OBJECT_TYPE_ZIG_BEE_SAS_STARTUP)
{
    GXHelpers::SetLogicalName("0.0.30.0.0.255", m_LN);
    Initialize();
}

CGXDLMSZigBeeSasStartup::CGXDLMSZigBeeSasStartup(std::string ln) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_ZIG_BEE_SAS_STARTUP, ln, 0)
{
    Initialize();
}

CGXDLMSZigBeeSasStartup::CGXDLMSZigBeeSasStartup(std::string ln, unsigned short sn) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_ZIG_BEE_SAS_STARTUP, ln, sn)
{
    Initialize();
}

void CGXDLMSZigBeeSasStartup::Initialize()
{
    CGXDLMSVariant value;
    int ret;
    m_Version = 0;
    m_ShortAddress = (unsigned short)65535;
    value.Clear();
    ret = CGXDLMSCosemCodec::Decode("09080000000000000000", value);
    if (ret == 0)
    {
        m_ExtendedPanId.Clear();
        ret = m_ExtendedPanId.Set(value.byteArr, value.GetSize());
        if (ret != 0)
        {
            return;
        }
    }
    m_PanId = (unsigned short)65535;
    m_ChannelMask = (uint32_t)0;
    m_ProtocolVersion = (unsigned char)2;
    m_StackProfile = (unsigned char)2;
    m_StartUpControl = (unsigned char)2;
    value.Clear();
    ret = CGXDLMSCosemCodec::Decode("09080000000000000000", value);
    if (ret == 0)
    {
        m_TrustCenterAddress.Clear();
        ret = m_TrustCenterAddress.Set(value.byteArr, value.GetSize());
        if (ret != 0)
        {
            return;
        }
    }
    value.Clear();
    ret = CGXDLMSCosemCodec::Decode("091000000000000000000000000000000000", value);
    if (ret == 0)
    {
        m_LinkKey.Clear();
        ret = m_LinkKey.Set(value.byteArr, value.GetSize());
        if (ret != 0)
        {
            return;
        }
    }
    value.Clear();
    ret = CGXDLMSCosemCodec::Decode("091000000000000000000000000000000000", value);
    if (ret == 0)
    {
        m_NetworkKey.Clear();
        ret = m_NetworkKey.Set(value.byteArr, value.GetSize());
        if (ret != 0)
        {
            return;
        }
    }
    m_UseInsecureJoin = (bool)0;
}

unsigned short CGXDLMSZigBeeSasStartup::GetShortAddress()
{
    return m_ShortAddress;
}

void CGXDLMSZigBeeSasStartup::SetShortAddress(unsigned short value)
{
    m_ShortAddress = value;
}

CGXByteBuffer& CGXDLMSZigBeeSasStartup::GetExtendedPanId()
{
    return m_ExtendedPanId;
}

int CGXDLMSZigBeeSasStartup::SetExtendedPanId(const CGXByteBuffer& value)
{
    CGXByteBuffer copy;
    int ret = copy.Set(const_cast<CGXByteBuffer&>(value).GetData(), const_cast<CGXByteBuffer&>(value).GetSize());
    if (ret == 0)
    {
        m_ExtendedPanId = copy;
    }
    return ret;
}

unsigned short CGXDLMSZigBeeSasStartup::GetPanId()
{
    return m_PanId;
}

void CGXDLMSZigBeeSasStartup::SetPanId(unsigned short value)
{
    m_PanId = value;
}

uint32_t CGXDLMSZigBeeSasStartup::GetChannelMask()
{
    return m_ChannelMask;
}

void CGXDLMSZigBeeSasStartup::SetChannelMask(uint32_t value)
{
    m_ChannelMask = value;
}

unsigned char CGXDLMSZigBeeSasStartup::GetProtocolVersion()
{
    return m_ProtocolVersion;
}

void CGXDLMSZigBeeSasStartup::SetProtocolVersion(unsigned char value)
{
    m_ProtocolVersion = value;
}

unsigned char CGXDLMSZigBeeSasStartup::GetStackProfile()
{
    return m_StackProfile;
}

void CGXDLMSZigBeeSasStartup::SetStackProfile(unsigned char value)
{
    m_StackProfile = value;
}

unsigned char CGXDLMSZigBeeSasStartup::GetStartUpControl()
{
    return m_StartUpControl;
}

void CGXDLMSZigBeeSasStartup::SetStartUpControl(unsigned char value)
{
    m_StartUpControl = value;
}

CGXByteBuffer& CGXDLMSZigBeeSasStartup::GetTrustCenterAddress()
{
    return m_TrustCenterAddress;
}

int CGXDLMSZigBeeSasStartup::SetTrustCenterAddress(const CGXByteBuffer& value)
{
    CGXByteBuffer copy;
    int ret = copy.Set(const_cast<CGXByteBuffer&>(value).GetData(), const_cast<CGXByteBuffer&>(value).GetSize());
    if (ret == 0)
    {
        m_TrustCenterAddress = copy;
    }
    return ret;
}

CGXByteBuffer& CGXDLMSZigBeeSasStartup::GetLinkKey()
{
    return m_LinkKey;
}

int CGXDLMSZigBeeSasStartup::SetLinkKey(const CGXByteBuffer& value)
{
    CGXByteBuffer copy;
    int ret = copy.Set(const_cast<CGXByteBuffer&>(value).GetData(), const_cast<CGXByteBuffer&>(value).GetSize());
    if (ret == 0)
    {
        m_LinkKey = copy;
    }
    return ret;
}

CGXByteBuffer& CGXDLMSZigBeeSasStartup::GetNetworkKey()
{
    return m_NetworkKey;
}

int CGXDLMSZigBeeSasStartup::SetNetworkKey(const CGXByteBuffer& value)
{
    CGXByteBuffer copy;
    int ret = copy.Set(const_cast<CGXByteBuffer&>(value).GetData(), const_cast<CGXByteBuffer&>(value).GetSize());
    if (ret == 0)
    {
        m_NetworkKey = copy;
    }
    return ret;
}

bool CGXDLMSZigBeeSasStartup::GetUseInsecureJoin()
{
    return m_UseInsecureJoin;
}

void CGXDLMSZigBeeSasStartup::SetUseInsecureJoin(bool value)
{
    m_UseInsecureJoin = value;
}

int CGXDLMSZigBeeSasStartup::GetAttributeCount()
{
    return 12;
}

int CGXDLMSZigBeeSasStartup::GetMethodCount()
{
    return 0;
}

int CGXDLMSZigBeeSasStartup::GetDataType(int index, DLMS_DATA_TYPE& type)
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
        type = DLMS_DATA_TYPE_OCTET_STRING;
        return 0;
    case 4:
        type = DLMS_DATA_TYPE_UINT16;
        return 0;
    case 5:
        type = DLMS_DATA_TYPE_UINT32;
        return 0;
    case 6:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 7:
        type = DLMS_DATA_TYPE_ENUM;
        return 0;
    case 8:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 9:
        type = DLMS_DATA_TYPE_OCTET_STRING;
        return 0;
    case 10:
        type = DLMS_DATA_TYPE_OCTET_STRING;
        return 0;
    case 11:
        type = DLMS_DATA_TYPE_OCTET_STRING;
        return 0;
    case 12:
        type = DLMS_DATA_TYPE_BOOLEAN;
        return 0;
    }
    return DLMS_ERROR_CODE_INVALID_PARAMETER;
}

void CGXDLMSZigBeeSasStartup::GetAttributeIndexToRead(bool all, std::vector<int>& attributes)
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

int CGXDLMSZigBeeSasStartup::GetValue(CGXDLMSSettings& settings, CGXDLMSValueEventArg& e)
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
        value = m_ShortAddress;
        break;
    case 3:
        value = m_ExtendedPanId;
        break;
    case 4:
        value = m_PanId;
        break;
    case 5:
        value = m_ChannelMask;
        break;
    case 6:
        value = m_ProtocolVersion;
        break;
    case 7:
        value = (unsigned char)m_StackProfile;
        value.vt = DLMS_DATA_TYPE_ENUM;
        break;
    case 8:
        value = m_StartUpControl;
        break;
    case 9:
        value = m_TrustCenterAddress;
        break;
    case 10:
        value = m_LinkKey;
        break;
    case 11:
        value = m_NetworkKey;
        break;
    case 12:
        value = m_UseInsecureJoin;
        break;
    }
    if (ret != 0)
    {
        return ret;
    }
    return CGXDLMSCosemCodec::ReturnValue(settings, e, type, value);
}

int CGXDLMSZigBeeSasStartup::SetValue(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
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
        m_ShortAddress = (unsigned short)value.uiVal;
        break;
    case 3:
        m_ExtendedPanId.Clear();
        if ((ret = m_ExtendedPanId.Set(value.byteArr, value.GetSize())) != 0)
        {
            return ret;
        }
        break;
    case 4:
        m_PanId = (unsigned short)value.uiVal;
        break;
    case 5:
        m_ChannelMask = (uint32_t)value.ulVal;
        break;
    case 6:
        m_ProtocolVersion = (unsigned char)value.bVal;
        break;
    case 7:
        m_StackProfile = (unsigned char)value.bVal;
        break;
    case 8:
        m_StartUpControl = (unsigned char)value.bVal;
        break;
    case 9:
        m_TrustCenterAddress.Clear();
        if ((ret = m_TrustCenterAddress.Set(value.byteArr, value.GetSize())) != 0)
        {
            return ret;
        }
        break;
    case 10:
        m_LinkKey.Clear();
        if ((ret = m_LinkKey.Set(value.byteArr, value.GetSize())) != 0)
        {
            return ret;
        }
        break;
    case 11:
        m_NetworkKey.Clear();
        if ((ret = m_NetworkKey.Set(value.byteArr, value.GetSize())) != 0)
        {
            return ret;
        }
        break;
    case 12:
        m_UseInsecureJoin = (bool)value.boolVal;
        break;
    }
    return 0;
}

void CGXDLMSZigBeeSasStartup::GetValues(std::vector<std::string>& values)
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

int CGXDLMSZigBeeSasStartup::Invoke(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
{
    e.SetError(DLMS_ERROR_CODE_READ_WRITE_DENIED);
    return 0;
}

#endif //DLMS_IGNORE_ZIG_BEE_SAS_STARTUP
