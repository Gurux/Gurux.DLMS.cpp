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

#include "../include/GXDLMSMBusDiagnostic.h"
#include "../include/GXDLMSCosemCodec.h"
#include "../include/GXDLMSClient.h"

#ifndef DLMS_IGNORE_MBUS_DIAGNOSTIC

CGXDLMSMBusDiagnostic::CGXDLMSMBusDiagnostic() :
    CGXDLMSObject(DLMS_OBJECT_TYPE_MBUS_DIAGNOSTIC)
{
    GXHelpers::SetLogicalName("0.0.24.9.0.255", m_LN);
    Initialize();
}

CGXDLMSMBusDiagnostic::CGXDLMSMBusDiagnostic(std::string ln) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_MBUS_DIAGNOSTIC, ln, 0)
{
    Initialize();
}

CGXDLMSMBusDiagnostic::CGXDLMSMBusDiagnostic(std::string ln, unsigned short sn) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_MBUS_DIAGNOSTIC, ln, sn)
{
    Initialize();
}

void CGXDLMSMBusDiagnostic::Initialize()
{
    m_Version = 0;
    m_ReceivedSignalStrength = (unsigned char)0;
    m_ChannelId = (unsigned char)0;
    m_LinkStatus = (DLMS_MBUS_LINK_STATUS)0;
    m_BroadcastFrames.clear();
    m_Transmissions = (uint32_t)0;
    m_ReceivedFrames = (uint32_t)0;
    m_FailedReceivedFrames = (uint32_t)0;
    m_CaptureTime.Clear();
    m_CaptureTime.vt = DLMS_DATA_TYPE_STRUCTURE;
    m_CaptureTime.Arr.push_back(CGXDLMSVariant((unsigned char)0));
    CGXDateTime timestamp;
    timestamp.SetSkip((DATETIME_SKIPS)0x3FF);
    m_CaptureTime.Arr.push_back(CGXDLMSVariant(timestamp));
}

unsigned char CGXDLMSMBusDiagnostic::GetReceivedSignalStrength()
{
    return m_ReceivedSignalStrength;
}

void CGXDLMSMBusDiagnostic::SetReceivedSignalStrength(unsigned char value)
{
    m_ReceivedSignalStrength = value;
}

unsigned char CGXDLMSMBusDiagnostic::GetChannelId()
{
    return m_ChannelId;
}

void CGXDLMSMBusDiagnostic::SetChannelId(unsigned char value)
{
    m_ChannelId = value;
}

DLMS_MBUS_LINK_STATUS CGXDLMSMBusDiagnostic::GetLinkStatus()
{
    return m_LinkStatus;
}

void CGXDLMSMBusDiagnostic::SetLinkStatus(DLMS_MBUS_LINK_STATUS value)
{
    m_LinkStatus = value;
}

std::vector<CGXDLMSVariant>& CGXDLMSMBusDiagnostic::GetBroadcastFrames()
{
    return m_BroadcastFrames;
}

int CGXDLMSMBusDiagnostic::SetBroadcastFrames(const std::vector<CGXDLMSVariant>& value)
{
    m_BroadcastFrames = value;
    return 0;
}

uint32_t CGXDLMSMBusDiagnostic::GetTransmissions()
{
    return m_Transmissions;
}

void CGXDLMSMBusDiagnostic::SetTransmissions(uint32_t value)
{
    m_Transmissions = value;
}

uint32_t CGXDLMSMBusDiagnostic::GetReceivedFrames()
{
    return m_ReceivedFrames;
}

void CGXDLMSMBusDiagnostic::SetReceivedFrames(uint32_t value)
{
    m_ReceivedFrames = value;
}

uint32_t CGXDLMSMBusDiagnostic::GetFailedReceivedFrames()
{
    return m_FailedReceivedFrames;
}

void CGXDLMSMBusDiagnostic::SetFailedReceivedFrames(uint32_t value)
{
    m_FailedReceivedFrames = value;
}

CGXDLMSVariant& CGXDLMSMBusDiagnostic::GetCaptureTime()
{
    return m_CaptureTime;
}

int CGXDLMSMBusDiagnostic::SetCaptureTime(const CGXDLMSVariant& value)
{
    CGXDLMSVariant normalized;
    int ret = CGXDLMSCosemCodec::NormalizeStructure(value, m_CaptureTime, normalized);
    if (ret == 0)
    {
        m_CaptureTime = normalized;
    }
    return ret;
}

int CGXDLMSMBusDiagnostic::Reset(CGXDLMSClient* client, std::vector<CGXByteBuffer>& reply)
{
    CGXDLMSVariant parameters((char)0);
    return CGXDLMSCosemCodec::MethodRequest(client, this, 1, parameters, reply);
}

int CGXDLMSMBusDiagnostic::GetAttributeCount()
{
    return 9;
}

int CGXDLMSMBusDiagnostic::GetMethodCount()
{
    return 1;
}

int CGXDLMSMBusDiagnostic::GetDataType(int index, DLMS_DATA_TYPE& type)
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
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 4:
        type = DLMS_DATA_TYPE_ENUM;
        return 0;
    case 5:
        type = DLMS_DATA_TYPE_ARRAY;
        return 0;
    case 6:
        type = DLMS_DATA_TYPE_UINT32;
        return 0;
    case 7:
        type = DLMS_DATA_TYPE_UINT32;
        return 0;
    case 8:
        type = DLMS_DATA_TYPE_UINT32;
        return 0;
    case 9:
        type = DLMS_DATA_TYPE_STRUCTURE;
        return 0;
    }
    return DLMS_ERROR_CODE_INVALID_PARAMETER;
}

void CGXDLMSMBusDiagnostic::GetAttributeIndexToRead(bool all, std::vector<int>& attributes)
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

int CGXDLMSMBusDiagnostic::GetValue(CGXDLMSSettings& settings, CGXDLMSValueEventArg& e)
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
        value = m_ReceivedSignalStrength;
        break;
    case 3:
        value = m_ChannelId;
        break;
    case 4:
        value = (unsigned char)m_LinkStatus;
        value.vt = DLMS_DATA_TYPE_ENUM;
        break;
    case 5:
        value.vt = DLMS_DATA_TYPE_ARRAY;
        value.Arr = m_BroadcastFrames;
        break;
    case 6:
        value = m_Transmissions;
        break;
    case 7:
        value = m_ReceivedFrames;
        break;
    case 8:
        value = m_FailedReceivedFrames;
        break;
    case 9:
        value = m_CaptureTime;
        break;
    }
    if (ret != 0)
    {
        return ret;
    }
    return CGXDLMSCosemCodec::ReturnValue(settings, e, type, value);
}

int CGXDLMSMBusDiagnostic::SetValue(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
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
        m_ReceivedSignalStrength = (unsigned char)value.bVal;
        break;
    case 3:
        m_ChannelId = (unsigned char)value.bVal;
        break;
    case 4:
        m_LinkStatus = (DLMS_MBUS_LINK_STATUS)value.bVal;
        break;
    case 5:
        m_BroadcastFrames = value.Arr;
        break;
    case 6:
        m_Transmissions = (uint32_t)value.ulVal;
        break;
    case 7:
        m_ReceivedFrames = (uint32_t)value.ulVal;
        break;
    case 8:
        m_FailedReceivedFrames = (uint32_t)value.ulVal;
        break;
    case 9:
        if ((ret = CGXDLMSCosemCodec::NormalizeStructure(value, m_CaptureTime, value)) != 0)
        {
            return ret;
        }
        m_CaptureTime = value;
        break;
    }
    return 0;
}

void CGXDLMSMBusDiagnostic::GetValues(std::vector<std::string>& values)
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

int CGXDLMSMBusDiagnostic::Invoke(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
{
    if (e.GetIndex() != 1 || GetMethodCount() == 0)
    {
        e.SetError(DLMS_ERROR_CODE_READ_WRITE_DENIED);
        return 0;
    }
    m_ReceivedSignalStrength = 0;
    m_Transmissions = 0;
    m_ReceivedFrames = 0;
    m_FailedReceivedFrames = 0;
    m_CaptureTime.Clear();
    m_CaptureTime.vt = DLMS_DATA_TYPE_STRUCTURE;
    m_CaptureTime.Arr.push_back(CGXDLMSVariant((unsigned char)0));
    CGXDateTime timestamp;
    timestamp.SetSkip((DATETIME_SKIPS)0x3FF);
    m_CaptureTime.Arr.push_back(CGXDLMSVariant(timestamp));
    return 0;
}

#endif //DLMS_IGNORE_MBUS_DIAGNOSTIC
