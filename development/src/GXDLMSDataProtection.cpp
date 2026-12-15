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

#include "../include/GXDLMSDataProtection.h"
#include "../include/GXDLMSCosemCodec.h"
#include "../include/GXDLMSClient.h"

#ifndef DLMS_IGNORE_DATA_PROTECTION

CGXDLMSDataProtection::CGXDLMSDataProtection() :
    CGXDLMSObject(DLMS_OBJECT_TYPE_DATA_PROTECTION)
{
    GXHelpers::SetLogicalName("0.0.43.2.0.255", m_LN);
    Initialize();
}

CGXDLMSDataProtection::CGXDLMSDataProtection(std::string ln) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_DATA_PROTECTION, ln, 0)
{
    Initialize();
}

CGXDLMSDataProtection::CGXDLMSDataProtection(std::string ln, unsigned short sn) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_DATA_PROTECTION, ln, sn)
{
    Initialize();
}

void CGXDLMSDataProtection::Initialize()
{
    m_Version = 0;
    m_Buffer.Clear();
    m_Objects.clear();
    m_GetParameters.clear();
    m_SetParameters.clear();
    m_RequiredProtection = (DLMS_REQUIRED_PROTECTION)0;
}

CGXByteBuffer& CGXDLMSDataProtection::GetBuffer()
{
    return m_Buffer;
}

int CGXDLMSDataProtection::SetBuffer(const CGXByteBuffer& value)
{
    CGXByteBuffer copy;
    int ret = copy.Set(const_cast<CGXByteBuffer&>(value).GetData(), const_cast<CGXByteBuffer&>(value).GetSize());
    if (ret == 0)
    {
        m_Buffer = copy;
    }
    return ret;
}

std::vector<CGXDLMSVariant>& CGXDLMSDataProtection::GetObjects()
{
    return m_Objects;
}

int CGXDLMSDataProtection::SetObjects(const std::vector<CGXDLMSVariant>& value)
{
    m_Objects = value;
    return 0;
}

std::vector<CGXDLMSVariant>& CGXDLMSDataProtection::GetGetParameters()
{
    return m_GetParameters;
}

int CGXDLMSDataProtection::SetGetParameters(const std::vector<CGXDLMSVariant>& value)
{
    m_GetParameters = value;
    return 0;
}

std::vector<CGXDLMSVariant>& CGXDLMSDataProtection::GetSetParameters()
{
    return m_SetParameters;
}

int CGXDLMSDataProtection::SetSetParameters(const std::vector<CGXDLMSVariant>& value)
{
    m_SetParameters = value;
    return 0;
}

DLMS_REQUIRED_PROTECTION CGXDLMSDataProtection::GetRequiredProtection()
{
    return m_RequiredProtection;
}

void CGXDLMSDataProtection::SetRequiredProtection(DLMS_REQUIRED_PROTECTION value)
{
    m_RequiredProtection = value;
}

int CGXDLMSDataProtection::GetProtectedAttributes(CGXDLMSClient* client, CGXDLMSVariant& parameters, std::vector<CGXByteBuffer>& reply)
{
    return CGXDLMSCosemCodec::MethodRequest(client, this, 1, parameters, reply);
}

int CGXDLMSDataProtection::SetProtectedAttributes(CGXDLMSClient* client, CGXDLMSVariant& parameters, std::vector<CGXByteBuffer>& reply)
{
    return CGXDLMSCosemCodec::MethodRequest(client, this, 2, parameters, reply);
}

int CGXDLMSDataProtection::InvokeProtectedMethod(CGXDLMSClient* client, CGXDLMSVariant& parameters, std::vector<CGXByteBuffer>& reply)
{
    return CGXDLMSCosemCodec::MethodRequest(client, this, 3, parameters, reply);
}

int CGXDLMSDataProtection::GetAttributeCount()
{
    return 6;
}

int CGXDLMSDataProtection::GetMethodCount()
{
    return 3;
}

int CGXDLMSDataProtection::GetDataType(int index, DLMS_DATA_TYPE& type)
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
        type = DLMS_DATA_TYPE_OCTET_STRING;
        return 0;
    case 3:
        type = DLMS_DATA_TYPE_ARRAY;
        return 0;
    case 4:
        type = DLMS_DATA_TYPE_ARRAY;
        return 0;
    case 5:
        type = DLMS_DATA_TYPE_ARRAY;
        return 0;
    case 6:
        type = DLMS_DATA_TYPE_ENUM;
        return 0;
    }
    return DLMS_ERROR_CODE_INVALID_PARAMETER;
}

void CGXDLMSDataProtection::GetAttributeIndexToRead(bool all, std::vector<int>& attributes)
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

int CGXDLMSDataProtection::GetValue(CGXDLMSSettings& settings, CGXDLMSValueEventArg& e)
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
        value = m_Buffer;
        break;
    case 3:
        value.vt = DLMS_DATA_TYPE_ARRAY;
        value.Arr = m_Objects;
        break;
    case 4:
        value.vt = DLMS_DATA_TYPE_ARRAY;
        value.Arr = m_GetParameters;
        break;
    case 5:
        value.vt = DLMS_DATA_TYPE_ARRAY;
        value.Arr = m_SetParameters;
        break;
    case 6:
        value = (unsigned char)m_RequiredProtection;
        value.vt = DLMS_DATA_TYPE_ENUM;
        break;
    }
    if (ret != 0)
    {
        return ret;
    }
    return CGXDLMSCosemCodec::ReturnValue(settings, e, type, value);
}

int CGXDLMSDataProtection::SetValue(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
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
        m_Buffer.Clear();
        if ((ret = m_Buffer.Set(value.byteArr, value.GetSize())) != 0)
        {
            return ret;
        }
        break;
    case 3:
        m_Objects = value.Arr;
        break;
    case 4:
        m_GetParameters = value.Arr;
        break;
    case 5:
        m_SetParameters = value.Arr;
        break;
    case 6:
        m_RequiredProtection = (DLMS_REQUIRED_PROTECTION)value.bVal;
        break;
    }
    return 0;
}

void CGXDLMSDataProtection::GetValues(std::vector<std::string>& values)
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

int CGXDLMSDataProtection::Invoke(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
{
    e.SetError(DLMS_ERROR_CODE_READ_WRITE_DENIED);
    return 0;
}

#endif //DLMS_IGNORE_DATA_PROTECTION
