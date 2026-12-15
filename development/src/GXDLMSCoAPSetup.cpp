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

#include "../include/GXDLMSCoAPSetup.h"
#include "../include/GXDLMSCosemCodec.h"
#include "../include/GXDLMSClient.h"

#ifndef DLMS_IGNORE_COAP_SETUP

CGXDLMSCoAPSetup::CGXDLMSCoAPSetup() :
    CGXDLMSObject(DLMS_OBJECT_TYPE_COAP_SETUP)
{
    GXHelpers::SetLogicalName("0.0.25.16.0.255", m_LN);
    Initialize();
}

CGXDLMSCoAPSetup::CGXDLMSCoAPSetup(std::string ln) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_COAP_SETUP, ln, 0)
{
    Initialize();
}

CGXDLMSCoAPSetup::CGXDLMSCoAPSetup(std::string ln, unsigned short sn) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_COAP_SETUP, ln, sn)
{
    Initialize();
}

void CGXDLMSCoAPSetup::Initialize()
{
    CGXDLMSVariant value;
    int ret;
    m_Version = 0;
    value.Clear();
    ret = CGXDLMSCosemCodec::Decode("0900", value);
    if (ret == 0)
    {
        m_UdpReference.clear();
        if (value.GetSize() == 6)
        {
            GXHelpers::GetLogicalName(value.byteArr, m_UdpReference);
        }
    }
    m_AckTimeout = (unsigned short)0;
    m_AckRandomFactor = (unsigned short)0;
    m_MaxRetransmit = (unsigned short)0;
    m_NStart = (unsigned short)0;
    m_DelayAckTimeout = (unsigned short)0;
    m_ExponentialBackOff = (unsigned short)0;
    m_ProbingRate = (unsigned short)0;
    value.Clear();
    ret = CGXDLMSCosemCodec::Decode("00", value);
    if (ret == 0)
    {
        m_CoAPUriPath.clear();
        if (value.GetSize() != 0)
        {
            m_CoAPUriPath.assign((const char*)value.byteArr, value.GetSize());
        }
    }
    m_TransportMode = (DLMS_TRANSPORT_MODE)0;
    m_WrapperVersion.Clear();
    m_TokenLength = (unsigned char)0;
}

std::string& CGXDLMSCoAPSetup::GetUdpReference()
{
    return m_UdpReference;
}

int CGXDLMSCoAPSetup::SetUdpReference(const std::string& value)
{
    unsigned char logicalName[6];
    int ret = GXHelpers::SetLogicalName(value.c_str(), logicalName);
    if (ret == 0)
    {
        m_UdpReference = value;
    }
    return ret;
}

unsigned short CGXDLMSCoAPSetup::GetAckTimeout()
{
    return m_AckTimeout;
}

void CGXDLMSCoAPSetup::SetAckTimeout(unsigned short value)
{
    m_AckTimeout = value;
}

unsigned short CGXDLMSCoAPSetup::GetAckRandomFactor()
{
    return m_AckRandomFactor;
}

void CGXDLMSCoAPSetup::SetAckRandomFactor(unsigned short value)
{
    m_AckRandomFactor = value;
}

unsigned short CGXDLMSCoAPSetup::GetMaxRetransmit()
{
    return m_MaxRetransmit;
}

void CGXDLMSCoAPSetup::SetMaxRetransmit(unsigned short value)
{
    m_MaxRetransmit = value;
}

unsigned short CGXDLMSCoAPSetup::GetNStart()
{
    return m_NStart;
}

void CGXDLMSCoAPSetup::SetNStart(unsigned short value)
{
    m_NStart = value;
}

unsigned short CGXDLMSCoAPSetup::GetDelayAckTimeout()
{
    return m_DelayAckTimeout;
}

void CGXDLMSCoAPSetup::SetDelayAckTimeout(unsigned short value)
{
    m_DelayAckTimeout = value;
}

unsigned short CGXDLMSCoAPSetup::GetExponentialBackOff()
{
    return m_ExponentialBackOff;
}

void CGXDLMSCoAPSetup::SetExponentialBackOff(unsigned short value)
{
    m_ExponentialBackOff = value;
}

unsigned short CGXDLMSCoAPSetup::GetProbingRate()
{
    return m_ProbingRate;
}

void CGXDLMSCoAPSetup::SetProbingRate(unsigned short value)
{
    m_ProbingRate = value;
}

std::string& CGXDLMSCoAPSetup::GetCoAPUriPath()
{
    return m_CoAPUriPath;
}

int CGXDLMSCoAPSetup::SetCoAPUriPath(const std::string& value)
{
    if (value.size() > 65535)
    {
        return DLMS_ERROR_CODE_OUTOFMEMORY;
    }
    m_CoAPUriPath = value;
    return 0;
}

DLMS_TRANSPORT_MODE CGXDLMSCoAPSetup::GetTransportMode()
{
    return m_TransportMode;
}

void CGXDLMSCoAPSetup::SetTransportMode(DLMS_TRANSPORT_MODE value)
{
    m_TransportMode = value;
}

CGXDLMSVariant& CGXDLMSCoAPSetup::GetWrapperVersion()
{
    return m_WrapperVersion;
}

int CGXDLMSCoAPSetup::SetWrapperVersion(const CGXDLMSVariant& value)
{
    m_WrapperVersion = value;
    return 0;
}

unsigned char CGXDLMSCoAPSetup::GetTokenLength()
{
    return m_TokenLength;
}

void CGXDLMSCoAPSetup::SetTokenLength(unsigned char value)
{
    m_TokenLength = value;
}

int CGXDLMSCoAPSetup::GetAttributeCount()
{
    return 13;
}

int CGXDLMSCoAPSetup::GetMethodCount()
{
    return 0;
}

int CGXDLMSCoAPSetup::GetDataType(int index, DLMS_DATA_TYPE& type)
{
    if (index == 12)
    {
        int ret = CGXDLMSObject::GetDataType(index, type);
        if (ret == 0 && type == DLMS_DATA_TYPE_NONE)
        {
            type = m_WrapperVersion.vt;
        }
        return ret;
    }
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
        type = DLMS_DATA_TYPE_UINT16;
        return 0;
    case 4:
        type = DLMS_DATA_TYPE_UINT16;
        return 0;
    case 5:
        type = DLMS_DATA_TYPE_UINT16;
        return 0;
    case 6:
        type = DLMS_DATA_TYPE_UINT16;
        return 0;
    case 7:
        type = DLMS_DATA_TYPE_UINT16;
        return 0;
    case 8:
        type = DLMS_DATA_TYPE_UINT16;
        return 0;
    case 9:
        type = DLMS_DATA_TYPE_UINT16;
        return 0;
    case 10:
        type = DLMS_DATA_TYPE_OCTET_STRING;
        return 0;
    case 11:
        type = DLMS_DATA_TYPE_ENUM;
        return 0;
    case 12:
        type = m_WrapperVersion.vt;
        return 0;
    case 13:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    }
    return DLMS_ERROR_CODE_INVALID_PARAMETER;
}

void CGXDLMSCoAPSetup::GetAttributeIndexToRead(bool all, std::vector<int>& attributes)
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

int CGXDLMSCoAPSetup::GetValue(CGXDLMSSettings& settings, CGXDLMSValueEventArg& e)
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
        {
            if (m_UdpReference.empty())
            {
                CGXByteBuffer empty;
                value = empty;
                break;
            }
            unsigned char logicalName[6];
            ret = GXHelpers::SetLogicalName(m_UdpReference.c_str(), logicalName);
            if (ret == 0)
            {
                value.Add(logicalName, 6);
            }
        }
        break;
    case 3:
        value = m_AckTimeout;
        break;
    case 4:
        value = m_AckRandomFactor;
        break;
    case 5:
        value = m_MaxRetransmit;
        break;
    case 6:
        value = m_NStart;
        break;
    case 7:
        value = m_DelayAckTimeout;
        break;
    case 8:
        value = m_ExponentialBackOff;
        break;
    case 9:
        value = m_ProbingRate;
        break;
    case 10:
        if (m_CoAPUriPath.size() > 65535)
        {
            return DLMS_ERROR_CODE_OUTOFMEMORY;
        }
        value.Add((const unsigned char*)m_CoAPUriPath.c_str(), (int)m_CoAPUriPath.size());
        break;
    case 11:
        value = (unsigned char)m_TransportMode;
        value.vt = DLMS_DATA_TYPE_ENUM;
        break;
    case 12:
        value = m_WrapperVersion;
        break;
    case 13:
        value = m_TokenLength;
        break;
    }
    if (ret != 0)
    {
        return ret;
    }
    return CGXDLMSCosemCodec::ReturnValue(settings, e, type, value);
}

int CGXDLMSCoAPSetup::SetValue(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
{
    if (e.GetIndex() == 12)
    {
        DLMS_DATA_TYPE configured;
        int ret = CGXDLMSObject::GetDataType(12, configured);
        if (ret != 0)
        {
            return ret;
        }
        CGXDLMSVariant value;
        ret = CGXDLMSCosemCodec::Normalize(e.GetValue(), configured, value);
        if (ret == 0)
        {
            m_WrapperVersion = value;
        }
        return ret;
    }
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
        if (value.GetSize() == 0)
        {
            m_UdpReference.clear();
            break;
        }
        if (value.GetSize() != 6)
        {
            return DLMS_ERROR_CODE_UNMATCH_TYPE;
        }
        GXHelpers::GetLogicalName(value.byteArr, m_UdpReference);
        break;
    case 3:
        m_AckTimeout = (unsigned short)value.uiVal;
        break;
    case 4:
        m_AckRandomFactor = (unsigned short)value.uiVal;
        break;
    case 5:
        m_MaxRetransmit = (unsigned short)value.uiVal;
        break;
    case 6:
        m_NStart = (unsigned short)value.uiVal;
        break;
    case 7:
        m_DelayAckTimeout = (unsigned short)value.uiVal;
        break;
    case 8:
        m_ExponentialBackOff = (unsigned short)value.uiVal;
        break;
    case 9:
        m_ProbingRate = (unsigned short)value.uiVal;
        break;
    case 10:
        m_CoAPUriPath.clear();
        if (value.GetSize() != 0)
        {
            m_CoAPUriPath.assign((const char*)value.byteArr, value.GetSize());
        }
        break;
    case 11:
        m_TransportMode = (DLMS_TRANSPORT_MODE)value.bVal;
        break;
    case 12:
        m_WrapperVersion = value;
        break;
    case 13:
        m_TokenLength = (unsigned char)value.bVal;
        break;
    }
    return 0;
}

void CGXDLMSCoAPSetup::GetValues(std::vector<std::string>& values)
{
    values.clear();
    std::string logicalName;
    GetLogicalName(logicalName);
    values.push_back(logicalName);
    CGXDLMSSettings settings(false);
    for (int index = 2; index <= GetAttributeCount(); ++index)
    {
        if (index == 2)
        {
            values.push_back(m_UdpReference);
            continue;
        }
        if (index == 10)
        {
            values.push_back(m_CoAPUriPath);
            continue;
        }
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

int CGXDLMSCoAPSetup::Invoke(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
{
    e.SetError(DLMS_ERROR_CODE_READ_WRITE_DENIED);
    return 0;
}

#endif //DLMS_IGNORE_COAP_SETUP
