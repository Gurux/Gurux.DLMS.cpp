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

#include "../include/GXDLMSCoAPDiagnostic.h"
#include "../include/GXDLMSCosemCodec.h"
#include "../include/GXDLMSClient.h"

#ifndef DLMS_IGNORE_COAP_DIAGNOSTIC

CGXDLMSCoAPDiagnostic::CGXDLMSCoAPDiagnostic() :
    CGXDLMSObject(DLMS_OBJECT_TYPE_COAP_DIAGNOSTIC)
{
    GXHelpers::SetLogicalName("0.0.25.17.0.255", m_LN);
    Initialize();
}

CGXDLMSCoAPDiagnostic::CGXDLMSCoAPDiagnostic(std::string ln) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_COAP_DIAGNOSTIC, ln, 0)
{
    Initialize();
}

CGXDLMSCoAPDiagnostic::CGXDLMSCoAPDiagnostic(std::string ln, unsigned short sn) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_COAP_DIAGNOSTIC, ln, sn)
{
    Initialize();
}

void CGXDLMSCoAPDiagnostic::Initialize()
{
    CGXDLMSVariant value;
    int ret;
    m_Version = 0;
    value.Clear();
    ret = CGXDLMSCosemCodec::Decode("020A0600000000060000000006000000000600000000060000000006000000000600000000060000000006000000000600000000", value);
    if (ret == 0)
    {
        m_MessagesCounter = value;
    }
    value.Clear();
    ret = CGXDLMSCosemCodec::Decode("020806000000000600000000060000000006000000000600000000060000000006000000000600000000", value);
    if (ret == 0)
    {
        m_RequestResponseCounter = value;
    }
    value.Clear();
    ret = CGXDLMSCosemCodec::Decode("0203060000000006000000000600000000", value);
    if (ret == 0)
    {
        m_BtCounter = value;
    }
    m_CaptureTime.Clear();
    m_CaptureTime.vt = DLMS_DATA_TYPE_STRUCTURE;
    m_CaptureTime.Arr.push_back(CGXDLMSVariant((unsigned char)0));
    CGXDateTime timestamp;
    timestamp.SetSkip((DATETIME_SKIPS)0x3FF);
    m_CaptureTime.Arr.push_back(CGXDLMSVariant(timestamp));
}

CGXDLMSVariant& CGXDLMSCoAPDiagnostic::GetMessagesCounter()
{
    return m_MessagesCounter;
}

int CGXDLMSCoAPDiagnostic::SetMessagesCounter(const CGXDLMSVariant& value)
{
    CGXDLMSVariant normalized;
    int ret = CGXDLMSCosemCodec::NormalizeStructure(value, m_MessagesCounter, normalized);
    if (ret == 0)
    {
        m_MessagesCounter = normalized;
    }
    return ret;
}

CGXDLMSVariant& CGXDLMSCoAPDiagnostic::GetRequestResponseCounter()
{
    return m_RequestResponseCounter;
}

int CGXDLMSCoAPDiagnostic::SetRequestResponseCounter(const CGXDLMSVariant& value)
{
    CGXDLMSVariant normalized;
    int ret = CGXDLMSCosemCodec::NormalizeStructure(value, m_RequestResponseCounter, normalized);
    if (ret == 0)
    {
        m_RequestResponseCounter = normalized;
    }
    return ret;
}

CGXDLMSVariant& CGXDLMSCoAPDiagnostic::GetBtCounter()
{
    return m_BtCounter;
}

int CGXDLMSCoAPDiagnostic::SetBtCounter(const CGXDLMSVariant& value)
{
    CGXDLMSVariant normalized;
    int ret = CGXDLMSCosemCodec::NormalizeStructure(value, m_BtCounter, normalized);
    if (ret == 0)
    {
        m_BtCounter = normalized;
    }
    return ret;
}

CGXDLMSVariant& CGXDLMSCoAPDiagnostic::GetCaptureTime()
{
    return m_CaptureTime;
}

int CGXDLMSCoAPDiagnostic::SetCaptureTime(const CGXDLMSVariant& value)
{
    CGXDLMSVariant normalized;
    int ret = CGXDLMSCosemCodec::NormalizeStructure(value, m_CaptureTime, normalized);
    if (ret == 0)
    {
        m_CaptureTime = normalized;
    }
    return ret;
}

int CGXDLMSCoAPDiagnostic::Reset(CGXDLMSClient* client, std::vector<CGXByteBuffer>& reply)
{
    CGXDLMSVariant parameters((char)0);
    return CGXDLMSCosemCodec::MethodRequest(client, this, 1, parameters, reply);
}

int CGXDLMSCoAPDiagnostic::GetAttributeCount()
{
    return 5;
}

int CGXDLMSCoAPDiagnostic::GetMethodCount()
{
    return 1;
}

int CGXDLMSCoAPDiagnostic::GetDataType(int index, DLMS_DATA_TYPE& type)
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
        type = DLMS_DATA_TYPE_STRUCTURE;
        return 0;
    case 3:
        type = DLMS_DATA_TYPE_STRUCTURE;
        return 0;
    case 4:
        type = DLMS_DATA_TYPE_STRUCTURE;
        return 0;
    case 5:
        type = DLMS_DATA_TYPE_STRUCTURE;
        return 0;
    }
    return DLMS_ERROR_CODE_INVALID_PARAMETER;
}

void CGXDLMSCoAPDiagnostic::GetAttributeIndexToRead(bool all, std::vector<int>& attributes)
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

int CGXDLMSCoAPDiagnostic::GetValue(CGXDLMSSettings& settings, CGXDLMSValueEventArg& e)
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
        value = m_MessagesCounter;
        break;
    case 3:
        value = m_RequestResponseCounter;
        break;
    case 4:
        value = m_BtCounter;
        break;
    case 5:
        value = m_CaptureTime;
        break;
    }
    if (ret != 0)
    {
        return ret;
    }
    return CGXDLMSCosemCodec::ReturnValue(settings, e, type, value);
}

int CGXDLMSCoAPDiagnostic::SetValue(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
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
        if ((ret = CGXDLMSCosemCodec::NormalizeStructure(value, m_MessagesCounter, value)) != 0)
        {
            return ret;
        }
        m_MessagesCounter = value;
        break;
    case 3:
        if ((ret = CGXDLMSCosemCodec::NormalizeStructure(value, m_RequestResponseCounter, value)) != 0)
        {
            return ret;
        }
        m_RequestResponseCounter = value;
        break;
    case 4:
        if ((ret = CGXDLMSCosemCodec::NormalizeStructure(value, m_BtCounter, value)) != 0)
        {
            return ret;
        }
        m_BtCounter = value;
        break;
    case 5:
        if ((ret = CGXDLMSCosemCodec::NormalizeStructure(value, m_CaptureTime, value)) != 0)
        {
            return ret;
        }
        m_CaptureTime = value;
        break;
    }
    return 0;
}

void CGXDLMSCoAPDiagnostic::GetValues(std::vector<std::string>& values)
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

int CGXDLMSCoAPDiagnostic::Invoke(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
{
    e.SetError(DLMS_ERROR_CODE_READ_WRITE_DENIED);
    return 0;
}

#endif //DLMS_IGNORE_COAP_DIAGNOSTIC
