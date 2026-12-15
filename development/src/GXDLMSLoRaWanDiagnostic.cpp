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

#include "../include/GXDLMSLoRaWanDiagnostic.h"
#include "../include/GXDLMSCosemCodec.h"
#include "../include/GXDLMSClient.h"

#ifndef DLMS_IGNORE_LORA_WAN_DIAGNOSTIC

CGXDLMSLoRaWanDiagnostic::CGXDLMSLoRaWanDiagnostic() :
    CGXDLMSObject(DLMS_OBJECT_TYPE_LORA_WAN_DIAGNOSTIC)
{
    GXHelpers::SetLogicalName("0.0.25.15.0.255", m_LN);
    Initialize();
}

CGXDLMSLoRaWanDiagnostic::CGXDLMSLoRaWanDiagnostic(std::string ln) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_LORA_WAN_DIAGNOSTIC, ln, 0)
{
    Initialize();
}

CGXDLMSLoRaWanDiagnostic::CGXDLMSLoRaWanDiagnostic(std::string ln, unsigned short sn) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_LORA_WAN_DIAGNOSTIC, ln, sn)
{
    Initialize();
}

void CGXDLMSLoRaWanDiagnostic::Initialize()
{
    m_Version = 0;
    m_InternalErrorCode = (unsigned char)0;
    m_OutFramesUnconfirmedCounter = (uint32_t)0;
    m_OutFramesConfirmedCounter = (uint32_t)0;
    m_InFramesUnconfirmedCounter = (uint32_t)0;
    m_InFramesConfirmedCounter = (uint32_t)0;
    m_InMacCommandCounter = (uint32_t)0;
    m_InMacAnswerErrorCounter = (uint32_t)0;
    m_InMacIgnoredCounter = (uint32_t)0;
    m_PacketErrorRate = (signed char)0;
    m_MeanRssiRx1 = (signed char)0;
    m_MeanSnrRx1 = (signed char)0;
    m_MeanRssiRx2 = (signed char)0;
    m_MeanSnrRx2 = (signed char)0;
}

unsigned char CGXDLMSLoRaWanDiagnostic::GetInternalErrorCode()
{
    return m_InternalErrorCode;
}

void CGXDLMSLoRaWanDiagnostic::SetInternalErrorCode(unsigned char value)
{
    m_InternalErrorCode = value;
}

uint32_t CGXDLMSLoRaWanDiagnostic::GetOutFramesUnconfirmedCounter()
{
    return m_OutFramesUnconfirmedCounter;
}

void CGXDLMSLoRaWanDiagnostic::SetOutFramesUnconfirmedCounter(uint32_t value)
{
    m_OutFramesUnconfirmedCounter = value;
}

uint32_t CGXDLMSLoRaWanDiagnostic::GetOutFramesConfirmedCounter()
{
    return m_OutFramesConfirmedCounter;
}

void CGXDLMSLoRaWanDiagnostic::SetOutFramesConfirmedCounter(uint32_t value)
{
    m_OutFramesConfirmedCounter = value;
}

uint32_t CGXDLMSLoRaWanDiagnostic::GetInFramesUnconfirmedCounter()
{
    return m_InFramesUnconfirmedCounter;
}

void CGXDLMSLoRaWanDiagnostic::SetInFramesUnconfirmedCounter(uint32_t value)
{
    m_InFramesUnconfirmedCounter = value;
}

uint32_t CGXDLMSLoRaWanDiagnostic::GetInFramesConfirmedCounter()
{
    return m_InFramesConfirmedCounter;
}

void CGXDLMSLoRaWanDiagnostic::SetInFramesConfirmedCounter(uint32_t value)
{
    m_InFramesConfirmedCounter = value;
}

uint32_t CGXDLMSLoRaWanDiagnostic::GetInMacCommandCounter()
{
    return m_InMacCommandCounter;
}

void CGXDLMSLoRaWanDiagnostic::SetInMacCommandCounter(uint32_t value)
{
    m_InMacCommandCounter = value;
}

uint32_t CGXDLMSLoRaWanDiagnostic::GetInMacAnswerErrorCounter()
{
    return m_InMacAnswerErrorCounter;
}

void CGXDLMSLoRaWanDiagnostic::SetInMacAnswerErrorCounter(uint32_t value)
{
    m_InMacAnswerErrorCounter = value;
}

uint32_t CGXDLMSLoRaWanDiagnostic::GetInMacIgnoredCounter()
{
    return m_InMacIgnoredCounter;
}

void CGXDLMSLoRaWanDiagnostic::SetInMacIgnoredCounter(uint32_t value)
{
    m_InMacIgnoredCounter = value;
}

signed char CGXDLMSLoRaWanDiagnostic::GetPacketErrorRate()
{
    return m_PacketErrorRate;
}

void CGXDLMSLoRaWanDiagnostic::SetPacketErrorRate(signed char value)
{
    m_PacketErrorRate = value;
}

signed char CGXDLMSLoRaWanDiagnostic::GetMeanRssiRx1()
{
    return m_MeanRssiRx1;
}

void CGXDLMSLoRaWanDiagnostic::SetMeanRssiRx1(signed char value)
{
    m_MeanRssiRx1 = value;
}

signed char CGXDLMSLoRaWanDiagnostic::GetMeanSnrRx1()
{
    return m_MeanSnrRx1;
}

void CGXDLMSLoRaWanDiagnostic::SetMeanSnrRx1(signed char value)
{
    m_MeanSnrRx1 = value;
}

signed char CGXDLMSLoRaWanDiagnostic::GetMeanRssiRx2()
{
    return m_MeanRssiRx2;
}

void CGXDLMSLoRaWanDiagnostic::SetMeanRssiRx2(signed char value)
{
    m_MeanRssiRx2 = value;
}

signed char CGXDLMSLoRaWanDiagnostic::GetMeanSnrRx2()
{
    return m_MeanSnrRx2;
}

void CGXDLMSLoRaWanDiagnostic::SetMeanSnrRx2(signed char value)
{
    m_MeanSnrRx2 = value;
}

int CGXDLMSLoRaWanDiagnostic::Reset(CGXDLMSClient* client, std::vector<CGXByteBuffer>& reply)
{
    CGXDLMSVariant parameters((char)0);
    return CGXDLMSCosemCodec::MethodRequest(client, this, 1, parameters, reply);
}

int CGXDLMSLoRaWanDiagnostic::GetAttributeCount()
{
    return 14;
}

int CGXDLMSLoRaWanDiagnostic::GetMethodCount()
{
    return 1;
}

int CGXDLMSLoRaWanDiagnostic::GetDataType(int index, DLMS_DATA_TYPE& type)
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
        type = DLMS_DATA_TYPE_UINT32;
        return 0;
    case 4:
        type = DLMS_DATA_TYPE_UINT32;
        return 0;
    case 5:
        type = DLMS_DATA_TYPE_UINT32;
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
        type = DLMS_DATA_TYPE_UINT32;
        return 0;
    case 10:
        type = DLMS_DATA_TYPE_INT8;
        return 0;
    case 11:
        type = DLMS_DATA_TYPE_INT8;
        return 0;
    case 12:
        type = DLMS_DATA_TYPE_INT8;
        return 0;
    case 13:
        type = DLMS_DATA_TYPE_INT8;
        return 0;
    case 14:
        type = DLMS_DATA_TYPE_INT8;
        return 0;
    }
    return DLMS_ERROR_CODE_INVALID_PARAMETER;
}

void CGXDLMSLoRaWanDiagnostic::GetAttributeIndexToRead(bool all, std::vector<int>& attributes)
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

int CGXDLMSLoRaWanDiagnostic::GetValue(CGXDLMSSettings& settings, CGXDLMSValueEventArg& e)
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
        value = (unsigned char)m_InternalErrorCode;
        value.vt = DLMS_DATA_TYPE_ENUM;
        break;
    case 3:
        value = m_OutFramesUnconfirmedCounter;
        break;
    case 4:
        value = m_OutFramesConfirmedCounter;
        break;
    case 5:
        value = m_InFramesUnconfirmedCounter;
        break;
    case 6:
        value = m_InFramesConfirmedCounter;
        break;
    case 7:
        value = m_InMacCommandCounter;
        break;
    case 8:
        value = m_InMacAnswerErrorCounter;
        break;
    case 9:
        value = m_InMacIgnoredCounter;
        break;
    case 10:
        value = m_PacketErrorRate;
        break;
    case 11:
        value = m_MeanRssiRx1;
        break;
    case 12:
        value = m_MeanSnrRx1;
        break;
    case 13:
        value = m_MeanRssiRx2;
        break;
    case 14:
        value = m_MeanSnrRx2;
        break;
    }
    if (ret != 0)
    {
        return ret;
    }
    return CGXDLMSCosemCodec::ReturnValue(settings, e, type, value);
}

int CGXDLMSLoRaWanDiagnostic::SetValue(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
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
        m_InternalErrorCode = (unsigned char)value.bVal;
        break;
    case 3:
        m_OutFramesUnconfirmedCounter = (uint32_t)value.ulVal;
        break;
    case 4:
        m_OutFramesConfirmedCounter = (uint32_t)value.ulVal;
        break;
    case 5:
        m_InFramesUnconfirmedCounter = (uint32_t)value.ulVal;
        break;
    case 6:
        m_InFramesConfirmedCounter = (uint32_t)value.ulVal;
        break;
    case 7:
        m_InMacCommandCounter = (uint32_t)value.ulVal;
        break;
    case 8:
        m_InMacAnswerErrorCounter = (uint32_t)value.ulVal;
        break;
    case 9:
        m_InMacIgnoredCounter = (uint32_t)value.ulVal;
        break;
    case 10:
        m_PacketErrorRate = (signed char)value.cVal;
        break;
    case 11:
        m_MeanRssiRx1 = (signed char)value.cVal;
        break;
    case 12:
        m_MeanSnrRx1 = (signed char)value.cVal;
        break;
    case 13:
        m_MeanRssiRx2 = (signed char)value.cVal;
        break;
    case 14:
        m_MeanSnrRx2 = (signed char)value.cVal;
        break;
    }
    return 0;
}

void CGXDLMSLoRaWanDiagnostic::GetValues(std::vector<std::string>& values)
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

int CGXDLMSLoRaWanDiagnostic::Invoke(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
{
    if (e.GetIndex() != 1 || GetMethodCount() == 0)
    {
        e.SetError(DLMS_ERROR_CODE_READ_WRITE_DENIED);
        return 0;
    }
    if (!CGXDLMSCosemCodec::IsResetParameter(e.GetParameters()))
    {
        e.SetError(DLMS_ERROR_CODE_UNMATCH_TYPE);
        return 0;
    }
    m_OutFramesUnconfirmedCounter = (uint32_t)0;
    m_OutFramesConfirmedCounter = (uint32_t)0;
    m_InFramesUnconfirmedCounter = (uint32_t)0;
    m_InFramesConfirmedCounter = (uint32_t)0;
    m_InMacCommandCounter = (uint32_t)0;
    m_InMacAnswerErrorCounter = (uint32_t)0;
    m_InMacIgnoredCounter = (uint32_t)0;
    return 0;
}

#endif //DLMS_IGNORE_LORA_WAN_DIAGNOSTIC
