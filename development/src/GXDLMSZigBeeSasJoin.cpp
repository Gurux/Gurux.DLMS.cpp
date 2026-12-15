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

#include "../include/GXDLMSZigBeeSasJoin.h"
#include "../include/GXDLMSCosemCodec.h"
#include "../include/GXDLMSClient.h"

#ifndef DLMS_IGNORE_ZIG_BEE_SAS_JOIN

CGXDLMSZigBeeSasJoin::CGXDLMSZigBeeSasJoin() :
    CGXDLMSObject(DLMS_OBJECT_TYPE_ZIG_BEE_SAS_JOIN)
{
    GXHelpers::SetLogicalName("0.0.30.1.0.255", m_LN);
    Initialize();
}

CGXDLMSZigBeeSasJoin::CGXDLMSZigBeeSasJoin(std::string ln) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_ZIG_BEE_SAS_JOIN, ln, 0)
{
    Initialize();
}

CGXDLMSZigBeeSasJoin::CGXDLMSZigBeeSasJoin(std::string ln, unsigned short sn) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_ZIG_BEE_SAS_JOIN, ln, sn)
{
    Initialize();
}

void CGXDLMSZigBeeSasJoin::Initialize()
{
    m_Version = 0;
    m_ScanAttempts = (unsigned char)3;
    m_TimeBetweenScans = (unsigned short)1;
    m_RejoinInterval = (unsigned short)60;
    m_RejoinRetryInterval = (unsigned short)900;
}

unsigned char CGXDLMSZigBeeSasJoin::GetScanAttempts()
{
    return m_ScanAttempts;
}

void CGXDLMSZigBeeSasJoin::SetScanAttempts(unsigned char value)
{
    m_ScanAttempts = value;
}

unsigned short CGXDLMSZigBeeSasJoin::GetTimeBetweenScans()
{
    return m_TimeBetweenScans;
}

void CGXDLMSZigBeeSasJoin::SetTimeBetweenScans(unsigned short value)
{
    m_TimeBetweenScans = value;
}

unsigned short CGXDLMSZigBeeSasJoin::GetRejoinInterval()
{
    return m_RejoinInterval;
}

void CGXDLMSZigBeeSasJoin::SetRejoinInterval(unsigned short value)
{
    m_RejoinInterval = value;
}

unsigned short CGXDLMSZigBeeSasJoin::GetRejoinRetryInterval()
{
    return m_RejoinRetryInterval;
}

void CGXDLMSZigBeeSasJoin::SetRejoinRetryInterval(unsigned short value)
{
    m_RejoinRetryInterval = value;
}

int CGXDLMSZigBeeSasJoin::GetAttributeCount()
{
    return 5;
}

int CGXDLMSZigBeeSasJoin::GetMethodCount()
{
    return 0;
}

int CGXDLMSZigBeeSasJoin::GetDataType(int index, DLMS_DATA_TYPE& type)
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
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 3:
        type = DLMS_DATA_TYPE_UINT16;
        return 0;
    case 4:
        type = DLMS_DATA_TYPE_UINT16;
        return 0;
    case 5:
        type = DLMS_DATA_TYPE_UINT16;
        return 0;
    }
    return DLMS_ERROR_CODE_INVALID_PARAMETER;
}

void CGXDLMSZigBeeSasJoin::GetAttributeIndexToRead(bool all, std::vector<int>& attributes)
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

int CGXDLMSZigBeeSasJoin::GetValue(CGXDLMSSettings& settings, CGXDLMSValueEventArg& e)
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
        value = m_ScanAttempts;
        break;
    case 3:
        value = m_TimeBetweenScans;
        break;
    case 4:
        value = m_RejoinInterval;
        break;
    case 5:
        value = m_RejoinRetryInterval;
        break;
    }
    if (ret != 0)
    {
        return ret;
    }
    return CGXDLMSCosemCodec::ReturnValue(settings, e, type, value);
}

int CGXDLMSZigBeeSasJoin::SetValue(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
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
        m_ScanAttempts = (unsigned char)value.bVal;
        break;
    case 3:
        m_TimeBetweenScans = (unsigned short)value.uiVal;
        break;
    case 4:
        m_RejoinInterval = (unsigned short)value.uiVal;
        break;
    case 5:
        m_RejoinRetryInterval = (unsigned short)value.uiVal;
        break;
    }
    return 0;
}

void CGXDLMSZigBeeSasJoin::GetValues(std::vector<std::string>& values)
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

int CGXDLMSZigBeeSasJoin::Invoke(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
{
    e.SetError(DLMS_ERROR_CODE_READ_WRITE_DENIED);
    return 0;
}

#endif //DLMS_IGNORE_ZIG_BEE_SAS_JOIN
