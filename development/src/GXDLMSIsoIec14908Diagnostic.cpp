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

#include "../include/GXDLMSIsoIec14908Diagnostic.h"
#include "../include/GXDLMSCosemCodec.h"
#include "../include/GXDLMSClient.h"

#ifndef DLMS_IGNORE_ISO_IEC_14908_DIAGNOSTIC

CGXDLMSIsoIec14908Diagnostic::CGXDLMSIsoIec14908Diagnostic() :
    CGXDLMSObject(DLMS_OBJECT_TYPE_ISO_IEC_14908_DIAGNOSTIC)
{
    GXHelpers::SetLogicalName("0.0.32.3.0.255", m_LN);
    Initialize();
}

CGXDLMSIsoIec14908Diagnostic::CGXDLMSIsoIec14908Diagnostic(std::string ln) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_ISO_IEC_14908_DIAGNOSTIC, ln, 0)
{
    Initialize();
}

CGXDLMSIsoIec14908Diagnostic::CGXDLMSIsoIec14908Diagnostic(std::string ln, unsigned short sn) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_ISO_IEC_14908_DIAGNOSTIC, ln, sn)
{
    Initialize();
}

void CGXDLMSIsoIec14908Diagnostic::Initialize()
{
    m_Version = 1;
    m_ResetDefaults.assign(5, 0);
    m_PlcSignalQualityStatus = (DLMS_ISO_IEC_14908_SIGNAL_QUALITY)0;
    m_ComModuleState = (DLMS_ISO_IEC_14908_MODULE_STATE)0;
    m_ReceivedMessageStatus = (unsigned char)0;
    m_NoReceiveBuffer = (unsigned short)0;
    m_TransmitNoData = (unsigned short)0;
    m_BacklogOverflows = (unsigned short)0;
    m_LateAck = (unsigned short)0;
    m_FrequencyInvalid = (unsigned short)0;
}

DLMS_ISO_IEC_14908_SIGNAL_QUALITY CGXDLMSIsoIec14908Diagnostic::GetPlcSignalQualityStatus()
{
    return m_PlcSignalQualityStatus;
}

void CGXDLMSIsoIec14908Diagnostic::SetPlcSignalQualityStatus(DLMS_ISO_IEC_14908_SIGNAL_QUALITY value)
{
    m_PlcSignalQualityStatus = value;
}

DLMS_ISO_IEC_14908_MODULE_STATE CGXDLMSIsoIec14908Diagnostic::GetComModuleState()
{
    return m_ComModuleState;
}

void CGXDLMSIsoIec14908Diagnostic::SetComModuleState(DLMS_ISO_IEC_14908_MODULE_STATE value)
{
    m_ComModuleState = value;
}

unsigned char CGXDLMSIsoIec14908Diagnostic::GetReceivedMessageStatus()
{
    return m_ReceivedMessageStatus;
}

void CGXDLMSIsoIec14908Diagnostic::SetReceivedMessageStatus(unsigned char value)
{
    m_ReceivedMessageStatus = value;
}

unsigned short CGXDLMSIsoIec14908Diagnostic::GetNoReceiveBuffer()
{
    return m_NoReceiveBuffer;
}

void CGXDLMSIsoIec14908Diagnostic::SetNoReceiveBuffer(unsigned short value)
{
    m_NoReceiveBuffer = value;
}

unsigned short CGXDLMSIsoIec14908Diagnostic::GetTransmitNoData()
{
    return m_TransmitNoData;
}

void CGXDLMSIsoIec14908Diagnostic::SetTransmitNoData(unsigned short value)
{
    m_TransmitNoData = value;
}

unsigned short CGXDLMSIsoIec14908Diagnostic::GetBacklogOverflows()
{
    return m_BacklogOverflows;
}

void CGXDLMSIsoIec14908Diagnostic::SetBacklogOverflows(unsigned short value)
{
    m_BacklogOverflows = value;
}

unsigned short CGXDLMSIsoIec14908Diagnostic::GetLateAck()
{
    return m_LateAck;
}

void CGXDLMSIsoIec14908Diagnostic::SetLateAck(unsigned short value)
{
    m_LateAck = value;
}

unsigned short CGXDLMSIsoIec14908Diagnostic::GetFrequencyInvalid()
{
    return m_FrequencyInvalid;
}

void CGXDLMSIsoIec14908Diagnostic::SetFrequencyInvalid(unsigned short value)
{
    m_FrequencyInvalid = value;
}

int CGXDLMSIsoIec14908Diagnostic::Reset(CGXDLMSClient* client, std::vector<CGXByteBuffer>& reply)
{
    CGXDLMSVariant parameters((char)0);
    return CGXDLMSCosemCodec::MethodRequest(client, this, 1, parameters, reply);
}

int CGXDLMSIsoIec14908Diagnostic::GetAttributeCount()
{
    return 9;
}

int CGXDLMSIsoIec14908Diagnostic::GetMethodCount()
{
    switch (m_Version)
    {
    case 0:
    {
        return 0;
    }
    case 1:
    default:
    {
        return 1;
    }
    }
}

int CGXDLMSIsoIec14908Diagnostic::GetDataType(int index, DLMS_DATA_TYPE& type)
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
        type = DLMS_DATA_TYPE_ENUM;
        return 0;
    case 4:
        type = DLMS_DATA_TYPE_UINT8;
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
    }
    return DLMS_ERROR_CODE_INVALID_PARAMETER;
}

void CGXDLMSIsoIec14908Diagnostic::GetAttributeIndexToRead(bool all, std::vector<int>& attributes)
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

int CGXDLMSIsoIec14908Diagnostic::GetValue(CGXDLMSSettings& settings, CGXDLMSValueEventArg& e)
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
        value = (unsigned char)m_PlcSignalQualityStatus;
        value.vt = DLMS_DATA_TYPE_ENUM;
        break;
    case 3:
        value = (unsigned char)m_ComModuleState;
        value.vt = DLMS_DATA_TYPE_ENUM;
        break;
    case 4:
        value = m_ReceivedMessageStatus;
        break;
    case 5:
        value = m_NoReceiveBuffer;
        break;
    case 6:
        value = m_TransmitNoData;
        break;
    case 7:
        value = m_BacklogOverflows;
        break;
    case 8:
        value = m_LateAck;
        break;
    case 9:
        value = m_FrequencyInvalid;
        break;
    }
    if (ret != 0)
    {
        return ret;
    }
    return CGXDLMSCosemCodec::ReturnValue(settings, e, type, value);
}

int CGXDLMSIsoIec14908Diagnostic::SetValue(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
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
        m_PlcSignalQualityStatus = (DLMS_ISO_IEC_14908_SIGNAL_QUALITY)value.bVal;
        break;
    case 3:
        m_ComModuleState = (DLMS_ISO_IEC_14908_MODULE_STATE)value.bVal;
        break;
    case 4:
        m_ReceivedMessageStatus = (unsigned char)value.bVal;
        break;
    case 5:
        m_NoReceiveBuffer = (unsigned short)value.uiVal;
        break;
    case 6:
        m_TransmitNoData = (unsigned short)value.uiVal;
        break;
    case 7:
        m_BacklogOverflows = (unsigned short)value.uiVal;
        break;
    case 8:
        m_LateAck = (unsigned short)value.uiVal;
        break;
    case 9:
        m_FrequencyInvalid = (unsigned short)value.uiVal;
        break;
    }
    return 0;
}

void CGXDLMSIsoIec14908Diagnostic::GetValues(std::vector<std::string>& values)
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

std::vector<uint32_t>& CGXDLMSIsoIec14908Diagnostic::GetResetDefaults()
{
    return m_ResetDefaults;
}

int CGXDLMSIsoIec14908Diagnostic::Invoke(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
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
    if (m_ResetDefaults.size() != 5)
    {
        e.SetError(DLMS_ERROR_CODE_UNMATCH_TYPE);
        return 0;
    }
    for (unsigned int index = 0; index != 5; ++index)
    {
        if (m_ResetDefaults[index] > 65535)
        {
            e.SetError(DLMS_ERROR_CODE_UNMATCH_TYPE);
            return 0;
        }
    }
    m_NoReceiveBuffer = (unsigned short)m_ResetDefaults[0];
    m_TransmitNoData = (unsigned short)m_ResetDefaults[1];
    m_BacklogOverflows = (unsigned short)m_ResetDefaults[2];
    m_LateAck = (unsigned short)m_ResetDefaults[3];
    m_FrequencyInvalid = (unsigned short)m_ResetDefaults[4];
    return 0;
}

#endif //DLMS_IGNORE_ISO_IEC_14908_DIAGNOSTIC
