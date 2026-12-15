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

#include "../include/GXDLMSG3PlcHybridRfMacLayerCounters.h"
#include "../include/GXDLMSCosemCodec.h"
#include "../include/GXDLMSClient.h"

#ifndef DLMS_IGNORE_G3_PLC_HYBRID_RF_MAC_LAYER_COUNTERS

CGXDLMSG3PlcHybridRfMacLayerCounters::CGXDLMSG3PlcHybridRfMacLayerCounters() :
    CGXDLMSObject(DLMS_OBJECT_TYPE_G3_PLC_HYBRID_RF_MAC_LAYER_COUNTERS)
{
    GXHelpers::SetLogicalName("0.0.29.3.0.255", m_LN);
    Initialize();
}

CGXDLMSG3PlcHybridRfMacLayerCounters::CGXDLMSG3PlcHybridRfMacLayerCounters(std::string ln) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_G3_PLC_HYBRID_RF_MAC_LAYER_COUNTERS, ln, 0)
{
    Initialize();
}

CGXDLMSG3PlcHybridRfMacLayerCounters::CGXDLMSG3PlcHybridRfMacLayerCounters(std::string ln, unsigned short sn) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_G3_PLC_HYBRID_RF_MAC_LAYER_COUNTERS, ln, sn)
{
    Initialize();
}

void CGXDLMSG3PlcHybridRfMacLayerCounters::Initialize()
{
    m_Version = 0;
    m_MacRetryCountRf = (uint32_t)0;
    m_MacMultipleRetryCountRf = (uint32_t)0;
    m_MacTxFailCountRf = (uint32_t)0;
    m_MacTxSuccessCountRf = (uint32_t)0;
    m_MacFcsErrorCountRf = (uint32_t)0;
    m_MacSecurityFailureCountRf = (uint32_t)0;
    m_MacDuplicateFrameCountRf = (uint32_t)0;
    m_MacRxSuccessCountRf = (uint32_t)0;
}

uint32_t CGXDLMSG3PlcHybridRfMacLayerCounters::GetMacRetryCountRf()
{
    return m_MacRetryCountRf;
}

void CGXDLMSG3PlcHybridRfMacLayerCounters::SetMacRetryCountRf(uint32_t value)
{
    m_MacRetryCountRf = value;
}

uint32_t CGXDLMSG3PlcHybridRfMacLayerCounters::GetMacMultipleRetryCountRf()
{
    return m_MacMultipleRetryCountRf;
}

void CGXDLMSG3PlcHybridRfMacLayerCounters::SetMacMultipleRetryCountRf(uint32_t value)
{
    m_MacMultipleRetryCountRf = value;
}

uint32_t CGXDLMSG3PlcHybridRfMacLayerCounters::GetMacTxFailCountRf()
{
    return m_MacTxFailCountRf;
}

void CGXDLMSG3PlcHybridRfMacLayerCounters::SetMacTxFailCountRf(uint32_t value)
{
    m_MacTxFailCountRf = value;
}

uint32_t CGXDLMSG3PlcHybridRfMacLayerCounters::GetMacTxSuccessCountRf()
{
    return m_MacTxSuccessCountRf;
}

void CGXDLMSG3PlcHybridRfMacLayerCounters::SetMacTxSuccessCountRf(uint32_t value)
{
    m_MacTxSuccessCountRf = value;
}

uint32_t CGXDLMSG3PlcHybridRfMacLayerCounters::GetMacFcsErrorCountRf()
{
    return m_MacFcsErrorCountRf;
}

void CGXDLMSG3PlcHybridRfMacLayerCounters::SetMacFcsErrorCountRf(uint32_t value)
{
    m_MacFcsErrorCountRf = value;
}

uint32_t CGXDLMSG3PlcHybridRfMacLayerCounters::GetMacSecurityFailureCountRf()
{
    return m_MacSecurityFailureCountRf;
}

void CGXDLMSG3PlcHybridRfMacLayerCounters::SetMacSecurityFailureCountRf(uint32_t value)
{
    m_MacSecurityFailureCountRf = value;
}

uint32_t CGXDLMSG3PlcHybridRfMacLayerCounters::GetMacDuplicateFrameCountRf()
{
    return m_MacDuplicateFrameCountRf;
}

void CGXDLMSG3PlcHybridRfMacLayerCounters::SetMacDuplicateFrameCountRf(uint32_t value)
{
    m_MacDuplicateFrameCountRf = value;
}

uint32_t CGXDLMSG3PlcHybridRfMacLayerCounters::GetMacRxSuccessCountRf()
{
    return m_MacRxSuccessCountRf;
}

void CGXDLMSG3PlcHybridRfMacLayerCounters::SetMacRxSuccessCountRf(uint32_t value)
{
    m_MacRxSuccessCountRf = value;
}

int CGXDLMSG3PlcHybridRfMacLayerCounters::Reset(CGXDLMSClient* client, std::vector<CGXByteBuffer>& reply)
{
    CGXDLMSVariant parameters((char)0);
    return CGXDLMSCosemCodec::MethodRequest(client, this, 1, parameters, reply);
}

int CGXDLMSG3PlcHybridRfMacLayerCounters::GetAttributeCount()
{
    return 9;
}

int CGXDLMSG3PlcHybridRfMacLayerCounters::GetMethodCount()
{
    return 1;
}

int CGXDLMSG3PlcHybridRfMacLayerCounters::GetDataType(int index, DLMS_DATA_TYPE& type)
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
        type = DLMS_DATA_TYPE_UINT32;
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
    }
    return DLMS_ERROR_CODE_INVALID_PARAMETER;
}

void CGXDLMSG3PlcHybridRfMacLayerCounters::GetAttributeIndexToRead(bool all, std::vector<int>& attributes)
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

int CGXDLMSG3PlcHybridRfMacLayerCounters::GetValue(CGXDLMSSettings& settings, CGXDLMSValueEventArg& e)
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
        value = m_MacRetryCountRf;
        break;
    case 3:
        value = m_MacMultipleRetryCountRf;
        break;
    case 4:
        value = m_MacTxFailCountRf;
        break;
    case 5:
        value = m_MacTxSuccessCountRf;
        break;
    case 6:
        value = m_MacFcsErrorCountRf;
        break;
    case 7:
        value = m_MacSecurityFailureCountRf;
        break;
    case 8:
        value = m_MacDuplicateFrameCountRf;
        break;
    case 9:
        value = m_MacRxSuccessCountRf;
        break;
    }
    if (ret != 0)
    {
        return ret;
    }
    return CGXDLMSCosemCodec::ReturnValue(settings, e, type, value);
}

int CGXDLMSG3PlcHybridRfMacLayerCounters::SetValue(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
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
        m_MacRetryCountRf = (uint32_t)value.ulVal;
        break;
    case 3:
        m_MacMultipleRetryCountRf = (uint32_t)value.ulVal;
        break;
    case 4:
        m_MacTxFailCountRf = (uint32_t)value.ulVal;
        break;
    case 5:
        m_MacTxSuccessCountRf = (uint32_t)value.ulVal;
        break;
    case 6:
        m_MacFcsErrorCountRf = (uint32_t)value.ulVal;
        break;
    case 7:
        m_MacSecurityFailureCountRf = (uint32_t)value.ulVal;
        break;
    case 8:
        m_MacDuplicateFrameCountRf = (uint32_t)value.ulVal;
        break;
    case 9:
        m_MacRxSuccessCountRf = (uint32_t)value.ulVal;
        break;
    }
    return 0;
}

void CGXDLMSG3PlcHybridRfMacLayerCounters::GetValues(std::vector<std::string>& values)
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

int CGXDLMSG3PlcHybridRfMacLayerCounters::Invoke(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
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
    m_MacRetryCountRf = (uint32_t)0;
    m_MacMultipleRetryCountRf = (uint32_t)0;
    m_MacTxFailCountRf = (uint32_t)0;
    m_MacTxSuccessCountRf = (uint32_t)0;
    m_MacFcsErrorCountRf = (uint32_t)0;
    m_MacSecurityFailureCountRf = (uint32_t)0;
    m_MacDuplicateFrameCountRf = (uint32_t)0;
    m_MacRxSuccessCountRf = (uint32_t)0;
    return 0;
}

#endif //DLMS_IGNORE_G3_PLC_HYBRID_RF_MAC_LAYER_COUNTERS
