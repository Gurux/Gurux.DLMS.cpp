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

#include "../include/GXDLMSSchcLpwanDiagnostic.h"
#include "../include/GXDLMSCosemCodec.h"
#include "../include/GXDLMSClient.h"

#ifndef DLMS_IGNORE_SCHC_LPWAN_DIAGNOSTIC

CGXDLMSSchcLpwanDiagnostic::CGXDLMSSchcLpwanDiagnostic() :
    CGXDLMSObject(DLMS_OBJECT_TYPE_SCHC_LPWAN_DIAGNOSTIC)
{
    GXHelpers::SetLogicalName("0.0.25.13.0.255", m_LN);
    Initialize();
}

CGXDLMSSchcLpwanDiagnostic::CGXDLMSSchcLpwanDiagnostic(std::string ln) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_SCHC_LPWAN_DIAGNOSTIC, ln, 0)
{
    Initialize();
}

CGXDLMSSchcLpwanDiagnostic::CGXDLMSSchcLpwanDiagnostic(std::string ln, unsigned short sn) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_SCHC_LPWAN_DIAGNOSTIC, ln, sn)
{
    Initialize();
}

void CGXDLMSSchcLpwanDiagnostic::Initialize()
{
    m_Version = 0;
    m_PacketsTxCounter = (uint32_t)0;
    m_PacketsRxCounter = (uint32_t)0;
    m_FragmentsTxCounter = (uint32_t)0;
    m_FragmentsRxCounter = (uint32_t)0;
    m_AckTxCounter = (uint32_t)0;
    m_AckRxCounter = (uint32_t)0;
}

uint32_t CGXDLMSSchcLpwanDiagnostic::GetPacketsTxCounter()
{
    return m_PacketsTxCounter;
}

void CGXDLMSSchcLpwanDiagnostic::SetPacketsTxCounter(uint32_t value)
{
    m_PacketsTxCounter = value;
}

uint32_t CGXDLMSSchcLpwanDiagnostic::GetPacketsRxCounter()
{
    return m_PacketsRxCounter;
}

void CGXDLMSSchcLpwanDiagnostic::SetPacketsRxCounter(uint32_t value)
{
    m_PacketsRxCounter = value;
}

uint32_t CGXDLMSSchcLpwanDiagnostic::GetFragmentsTxCounter()
{
    return m_FragmentsTxCounter;
}

void CGXDLMSSchcLpwanDiagnostic::SetFragmentsTxCounter(uint32_t value)
{
    m_FragmentsTxCounter = value;
}

uint32_t CGXDLMSSchcLpwanDiagnostic::GetFragmentsRxCounter()
{
    return m_FragmentsRxCounter;
}

void CGXDLMSSchcLpwanDiagnostic::SetFragmentsRxCounter(uint32_t value)
{
    m_FragmentsRxCounter = value;
}

uint32_t CGXDLMSSchcLpwanDiagnostic::GetAckTxCounter()
{
    return m_AckTxCounter;
}

void CGXDLMSSchcLpwanDiagnostic::SetAckTxCounter(uint32_t value)
{
    m_AckTxCounter = value;
}

uint32_t CGXDLMSSchcLpwanDiagnostic::GetAckRxCounter()
{
    return m_AckRxCounter;
}

void CGXDLMSSchcLpwanDiagnostic::SetAckRxCounter(uint32_t value)
{
    m_AckRxCounter = value;
}

int CGXDLMSSchcLpwanDiagnostic::Reset(CGXDLMSClient* client, std::vector<CGXByteBuffer>& reply)
{
    CGXDLMSVariant parameters((char)0);
    return CGXDLMSCosemCodec::MethodRequest(client, this, 1, parameters, reply);
}

int CGXDLMSSchcLpwanDiagnostic::GetAttributeCount()
{
    return 7;
}

int CGXDLMSSchcLpwanDiagnostic::GetMethodCount()
{
    return 1;
}

int CGXDLMSSchcLpwanDiagnostic::GetDataType(int index, DLMS_DATA_TYPE& type)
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
    }
    return DLMS_ERROR_CODE_INVALID_PARAMETER;
}

void CGXDLMSSchcLpwanDiagnostic::GetAttributeIndexToRead(bool all, std::vector<int>& attributes)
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

int CGXDLMSSchcLpwanDiagnostic::GetValue(CGXDLMSSettings& settings, CGXDLMSValueEventArg& e)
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
        value = m_PacketsTxCounter;
        break;
    case 3:
        value = m_PacketsRxCounter;
        break;
    case 4:
        value = m_FragmentsTxCounter;
        break;
    case 5:
        value = m_FragmentsRxCounter;
        break;
    case 6:
        value = m_AckTxCounter;
        break;
    case 7:
        value = m_AckRxCounter;
        break;
    }
    if (ret != 0)
    {
        return ret;
    }
    return CGXDLMSCosemCodec::ReturnValue(settings, e, type, value);
}

int CGXDLMSSchcLpwanDiagnostic::SetValue(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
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
        m_PacketsTxCounter = (uint32_t)value.ulVal;
        break;
    case 3:
        m_PacketsRxCounter = (uint32_t)value.ulVal;
        break;
    case 4:
        m_FragmentsTxCounter = (uint32_t)value.ulVal;
        break;
    case 5:
        m_FragmentsRxCounter = (uint32_t)value.ulVal;
        break;
    case 6:
        m_AckTxCounter = (uint32_t)value.ulVal;
        break;
    case 7:
        m_AckRxCounter = (uint32_t)value.ulVal;
        break;
    }
    return 0;
}

void CGXDLMSSchcLpwanDiagnostic::GetValues(std::vector<std::string>& values)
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

int CGXDLMSSchcLpwanDiagnostic::Invoke(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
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
    m_PacketsTxCounter = (uint32_t)0;
    m_PacketsRxCounter = (uint32_t)0;
    m_FragmentsTxCounter = (uint32_t)0;
    m_FragmentsRxCounter = (uint32_t)0;
    m_AckTxCounter = (uint32_t)0;
    m_AckRxCounter = (uint32_t)0;
    return 0;
}

#endif //DLMS_IGNORE_SCHC_LPWAN_DIAGNOSTIC
