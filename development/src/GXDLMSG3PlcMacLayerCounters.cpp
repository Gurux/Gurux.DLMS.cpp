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

#include "../include/GXDLMSG3PlcMacLayerCounters.h"
#include "../include/GXDLMSCosemCodec.h"
#include "../include/GXDLMSClient.h"

#ifndef DLMS_IGNORE_G3_PLC_MAC_LAYER_COUNTERS

CGXDLMSG3PlcMacLayerCounters::CGXDLMSG3PlcMacLayerCounters() :
    CGXDLMSObject(DLMS_OBJECT_TYPE_G3_PLC_MAC_LAYER_COUNTERS)
{
    GXHelpers::SetLogicalName("0.0.29.0.0.255", m_LN);
    Initialize();
}

CGXDLMSG3PlcMacLayerCounters::CGXDLMSG3PlcMacLayerCounters(std::string ln) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_G3_PLC_MAC_LAYER_COUNTERS, ln, 0)
{
    Initialize();
}

CGXDLMSG3PlcMacLayerCounters::CGXDLMSG3PlcMacLayerCounters(std::string ln, unsigned short sn) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_G3_PLC_MAC_LAYER_COUNTERS, ln, sn)
{
    Initialize();
}

void CGXDLMSG3PlcMacLayerCounters::Initialize()
{
    m_Version = 1;
    m_TxDataPacketCount = (uint32_t)0;
    m_RxDataPacketCount = (uint32_t)0;
    m_TxCmdPacketCount = (uint32_t)0;
    m_RxCmdPacketCount = (uint32_t)0;
    m_CSMAFailCount = (uint32_t)0;
    m_CSMANoAckCount = (uint32_t)0;
    m_BadCrcCount = (uint32_t)0;
    m_TxDataBroadcastCount = (uint32_t)0;
    m_RxDataBroadcastCount = (uint32_t)0;
}

uint32_t CGXDLMSG3PlcMacLayerCounters::GetTxDataPacketCount()
{
    return m_TxDataPacketCount;
}

void CGXDLMSG3PlcMacLayerCounters::SetTxDataPacketCount(uint32_t value)
{
    m_TxDataPacketCount = value;
}

uint32_t CGXDLMSG3PlcMacLayerCounters::GetRxDataPacketCount()
{
    return m_RxDataPacketCount;
}

void CGXDLMSG3PlcMacLayerCounters::SetRxDataPacketCount(uint32_t value)
{
    m_RxDataPacketCount = value;
}

uint32_t CGXDLMSG3PlcMacLayerCounters::GetTxCmdPacketCount()
{
    return m_TxCmdPacketCount;
}

void CGXDLMSG3PlcMacLayerCounters::SetTxCmdPacketCount(uint32_t value)
{
    m_TxCmdPacketCount = value;
}

uint32_t CGXDLMSG3PlcMacLayerCounters::GetRxCmdPacketCount()
{
    return m_RxCmdPacketCount;
}

void CGXDLMSG3PlcMacLayerCounters::SetRxCmdPacketCount(uint32_t value)
{
    m_RxCmdPacketCount = value;
}

uint32_t CGXDLMSG3PlcMacLayerCounters::GetCSMAFailCount()
{
    return m_CSMAFailCount;
}

void CGXDLMSG3PlcMacLayerCounters::SetCSMAFailCount(uint32_t value)
{
    m_CSMAFailCount = value;
}

uint32_t CGXDLMSG3PlcMacLayerCounters::GetCSMANoAckCount()
{
    return m_CSMANoAckCount;
}

void CGXDLMSG3PlcMacLayerCounters::SetCSMANoAckCount(uint32_t value)
{
    m_CSMANoAckCount = value;
}

uint32_t CGXDLMSG3PlcMacLayerCounters::GetBadCrcCount()
{
    return m_BadCrcCount;
}

void CGXDLMSG3PlcMacLayerCounters::SetBadCrcCount(uint32_t value)
{
    m_BadCrcCount = value;
}

uint32_t CGXDLMSG3PlcMacLayerCounters::GetTxDataBroadcastCount()
{
    return m_TxDataBroadcastCount;
}

void CGXDLMSG3PlcMacLayerCounters::SetTxDataBroadcastCount(uint32_t value)
{
    m_TxDataBroadcastCount = value;
}

uint32_t CGXDLMSG3PlcMacLayerCounters::GetRxDataBroadcastCount()
{
    return m_RxDataBroadcastCount;
}

void CGXDLMSG3PlcMacLayerCounters::SetRxDataBroadcastCount(uint32_t value)
{
    m_RxDataBroadcastCount = value;
}

int CGXDLMSG3PlcMacLayerCounters::Reset(CGXDLMSClient* client, std::vector<CGXByteBuffer>& reply)
{
    CGXDLMSVariant parameters((char)0);
    return CGXDLMSCosemCodec::MethodRequest(client, this, 1, parameters, reply);
}

int CGXDLMSG3PlcMacLayerCounters::GetAttributeCount()
{
    return 10;
}

int CGXDLMSG3PlcMacLayerCounters::GetMethodCount()
{
    return 1;
}

int CGXDLMSG3PlcMacLayerCounters::GetDataType(int index, DLMS_DATA_TYPE& type)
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
    case 10:
        type = DLMS_DATA_TYPE_UINT32;
        return 0;
    }
    return DLMS_ERROR_CODE_INVALID_PARAMETER;
}

void CGXDLMSG3PlcMacLayerCounters::GetAttributeIndexToRead(bool all, std::vector<int>& attributes)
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

int CGXDLMSG3PlcMacLayerCounters::GetValue(CGXDLMSSettings& settings, CGXDLMSValueEventArg& e)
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
        value = m_TxDataPacketCount;
        break;
    case 3:
        value = m_RxDataPacketCount;
        break;
    case 4:
        value = m_TxCmdPacketCount;
        break;
    case 5:
        value = m_RxCmdPacketCount;
        break;
    case 6:
        value = m_CSMAFailCount;
        break;
    case 7:
        value = m_CSMANoAckCount;
        break;
    case 8:
        value = m_BadCrcCount;
        break;
    case 9:
        value = m_TxDataBroadcastCount;
        break;
    case 10:
        value = m_RxDataBroadcastCount;
        break;
    }
    if (ret != 0)
    {
        return ret;
    }
    return CGXDLMSCosemCodec::ReturnValue(settings, e, type, value);
}

int CGXDLMSG3PlcMacLayerCounters::SetValue(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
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
        m_TxDataPacketCount = (uint32_t)value.ulVal;
        break;
    case 3:
        m_RxDataPacketCount = (uint32_t)value.ulVal;
        break;
    case 4:
        m_TxCmdPacketCount = (uint32_t)value.ulVal;
        break;
    case 5:
        m_RxCmdPacketCount = (uint32_t)value.ulVal;
        break;
    case 6:
        m_CSMAFailCount = (uint32_t)value.ulVal;
        break;
    case 7:
        m_CSMANoAckCount = (uint32_t)value.ulVal;
        break;
    case 8:
        m_BadCrcCount = (uint32_t)value.ulVal;
        break;
    case 9:
        m_TxDataBroadcastCount = (uint32_t)value.ulVal;
        break;
    case 10:
        m_RxDataBroadcastCount = (uint32_t)value.ulVal;
        break;
    }
    return 0;
}

void CGXDLMSG3PlcMacLayerCounters::GetValues(std::vector<std::string>& values)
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

int CGXDLMSG3PlcMacLayerCounters::Invoke(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
{
    if (e.GetIndex() != 1 || GetMethodCount() == 0)
    {
        e.SetError(DLMS_ERROR_CODE_READ_WRITE_DENIED);
        return 0;
    }
    m_TxDataPacketCount = (uint32_t)0;
    m_RxDataPacketCount = (uint32_t)0;
    m_TxCmdPacketCount = (uint32_t)0;
    m_RxCmdPacketCount = (uint32_t)0;
    m_CSMAFailCount = (uint32_t)0;
    m_CSMANoAckCount = (uint32_t)0;
    m_BadCrcCount = (uint32_t)0;
    m_TxDataBroadcastCount = (uint32_t)0;
    m_RxDataBroadcastCount = (uint32_t)0;
    return 0;
}

#endif //DLMS_IGNORE_G3_PLC_MAC_LAYER_COUNTERS
