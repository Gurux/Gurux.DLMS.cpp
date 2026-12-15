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

#include "../include/GXDLMSIec61334432LlcSetup.h"
#include "../include/GXDLMSCosemCodec.h"
#include "../include/GXDLMSClient.h"

#ifndef DLMS_IGNORE_IEC_61334_4_32_LLC_SETUP

CGXDLMSIec61334432LlcSetup::CGXDLMSIec61334432LlcSetup() :
    CGXDLMSObject(DLMS_OBJECT_TYPE_IEC_61334_4_32_LLC_SETUP)
{
    GXHelpers::SetLogicalName("0.0.26.5.0.255", m_LN);
    Initialize();
}

CGXDLMSIec61334432LlcSetup::CGXDLMSIec61334432LlcSetup(std::string ln) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_IEC_61334_4_32_LLC_SETUP, ln, 0)
{
    Initialize();
}

CGXDLMSIec61334432LlcSetup::CGXDLMSIec61334432LlcSetup(std::string ln, unsigned short sn) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_IEC_61334_4_32_LLC_SETUP, ln, sn)
{
    Initialize();
}

void CGXDLMSIec61334432LlcSetup::Initialize()
{
    m_Version = 1;
    m_MaxFrameLength = (unsigned short)134;
    m_ReplyStatusList.clear();
}

unsigned short CGXDLMSIec61334432LlcSetup::GetMaxFrameLength()
{
    return m_MaxFrameLength;
}

void CGXDLMSIec61334432LlcSetup::SetMaxFrameLength(unsigned short value)
{
    m_MaxFrameLength = value;
}

std::vector<CGXDLMSVariant>& CGXDLMSIec61334432LlcSetup::GetReplyStatusList()
{
    return m_ReplyStatusList;
}

int CGXDLMSIec61334432LlcSetup::SetReplyStatusList(const std::vector<CGXDLMSVariant>& value)
{
    m_ReplyStatusList = value;
    return 0;
}

int CGXDLMSIec61334432LlcSetup::GetAttributeCount()
{
    switch (m_Version)
    {
    case 0:
    {
        return 2;
    }
    case 1:
    default:
    {
        return 3;
    }
    }
}

int CGXDLMSIec61334432LlcSetup::GetMethodCount()
{
    return 0;
}

int CGXDLMSIec61334432LlcSetup::GetDataType(int index, DLMS_DATA_TYPE& type)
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
        type = DLMS_DATA_TYPE_ARRAY;
        return 0;
    }
    return DLMS_ERROR_CODE_INVALID_PARAMETER;
}

void CGXDLMSIec61334432LlcSetup::GetAttributeIndexToRead(bool all, std::vector<int>& attributes)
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

int CGXDLMSIec61334432LlcSetup::GetValue(CGXDLMSSettings& settings, CGXDLMSValueEventArg& e)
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
        value = m_MaxFrameLength;
        break;
    case 3:
        value.vt = DLMS_DATA_TYPE_ARRAY;
        value.Arr = m_ReplyStatusList;
        break;
    }
    if (ret != 0)
{
    return ret;
}
return CGXDLMSCosemCodec::ReturnValue(settings, e, type, value);
}

int CGXDLMSIec61334432LlcSetup::SetValue(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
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
        m_MaxFrameLength = (unsigned short)value.uiVal;
        break;
    case 3:
        m_ReplyStatusList = value.Arr;
        break;
    }
    return 0;
}

void CGXDLMSIec61334432LlcSetup::GetValues(std::vector<std::string>& values)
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

int CGXDLMSIec61334432LlcSetup::Invoke(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
{
    e.SetError(DLMS_ERROR_CODE_READ_WRITE_DENIED);
    return 0;
}

#endif //DLMS_IGNORE_IEC_61334_4_32_LLC_SETUP
