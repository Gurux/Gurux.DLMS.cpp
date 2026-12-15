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

#include "../include/GXDLMSHsplcIpSsasSetup.h"
#include "../include/GXDLMSCosemCodec.h"
#include "../include/GXDLMSClient.h"

#ifndef DLMS_IGNORE_HS_PLC_IP_SSAS_SETUP

CGXDLMSHsplcIpSsasSetup::CGXDLMSHsplcIpSsasSetup() :
    CGXDLMSObject(DLMS_OBJECT_TYPE_HS_PLC_IP_SSAS_SETUP)
{
    GXHelpers::SetLogicalName("0.0.33.2.0.255", m_LN);
    Initialize();
}

CGXDLMSHsplcIpSsasSetup::CGXDLMSHsplcIpSsasSetup(std::string ln) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_HS_PLC_IP_SSAS_SETUP, ln, 0)
{
    Initialize();
}

CGXDLMSHsplcIpSsasSetup::CGXDLMSHsplcIpSsasSetup(std::string ln, unsigned short sn) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_HS_PLC_IP_SSAS_SETUP, ln, sn)
{
    Initialize();
}

void CGXDLMSHsplcIpSsasSetup::Initialize()
{
    m_Version = 0;
    m_IpHeaderCompType = (DLMS_HS_PLC_IP_HEADER_COMPRESSION)0;
    m_IpAliveTime = (unsigned short)0;
}

DLMS_HS_PLC_IP_HEADER_COMPRESSION CGXDLMSHsplcIpSsasSetup::GetIpHeaderCompType()
{
    return m_IpHeaderCompType;
}

void CGXDLMSHsplcIpSsasSetup::SetIpHeaderCompType(DLMS_HS_PLC_IP_HEADER_COMPRESSION value)
{
    m_IpHeaderCompType = value;
}

unsigned short CGXDLMSHsplcIpSsasSetup::GetIpAliveTime()
{
    return m_IpAliveTime;
}

void CGXDLMSHsplcIpSsasSetup::SetIpAliveTime(unsigned short value)
{
    m_IpAliveTime = value;
}

int CGXDLMSHsplcIpSsasSetup::GetAttributeCount()
{
    return 3;
}

int CGXDLMSHsplcIpSsasSetup::GetMethodCount()
{
    return 0;
}

int CGXDLMSHsplcIpSsasSetup::GetDataType(int index, DLMS_DATA_TYPE& type)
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
        type = DLMS_DATA_TYPE_UINT16;
        return 0;
    }
    return DLMS_ERROR_CODE_INVALID_PARAMETER;
}

void CGXDLMSHsplcIpSsasSetup::GetAttributeIndexToRead(bool all, std::vector<int>& attributes)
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

int CGXDLMSHsplcIpSsasSetup::GetValue(CGXDLMSSettings& settings, CGXDLMSValueEventArg& e)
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
        value = (unsigned char)m_IpHeaderCompType;
        value.vt = DLMS_DATA_TYPE_ENUM;
        break;
    case 3:
        value = m_IpAliveTime;
        break;
    }
    if (ret != 0)
    {
        return ret;
    }
    return CGXDLMSCosemCodec::ReturnValue(settings, e, type, value);
}

int CGXDLMSHsplcIpSsasSetup::SetValue(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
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
        m_IpHeaderCompType = (DLMS_HS_PLC_IP_HEADER_COMPRESSION)value.bVal;
        break;
    case 3:
        m_IpAliveTime = (unsigned short)value.uiVal;
        break;
    }
    return 0;
}

void CGXDLMSHsplcIpSsasSetup::GetValues(std::vector<std::string>& values)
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

int CGXDLMSHsplcIpSsasSetup::Invoke(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
{
    e.SetError(DLMS_ERROR_CODE_READ_WRITE_DENIED);
    return 0;
}

#endif //DLMS_IGNORE_HS_PLC_IP_SSAS_SETUP
