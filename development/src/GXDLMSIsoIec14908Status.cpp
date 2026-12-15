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

#include "../include/GXDLMSIsoIec14908Status.h"
#include "../include/GXDLMSCosemCodec.h"
#include "../include/GXDLMSClient.h"

#ifndef DLMS_IGNORE_ISO_IEC_14908_STATUS

CGXDLMSIsoIec14908Status::CGXDLMSIsoIec14908Status() :
    CGXDLMSObject(DLMS_OBJECT_TYPE_ISO_IEC_14908_STATUS)
{
    GXHelpers::SetLogicalName("0.0.32.2.0.255", m_LN);
    Initialize();
}

CGXDLMSIsoIec14908Status::CGXDLMSIsoIec14908Status(std::string ln) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_ISO_IEC_14908_STATUS, ln, 0)
{
    Initialize();
}

CGXDLMSIsoIec14908Status::CGXDLMSIsoIec14908Status(std::string ln, unsigned short sn) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_ISO_IEC_14908_STATUS, ln, sn)
{
    Initialize();
}

void CGXDLMSIsoIec14908Status::Initialize()
{
    m_Version = 1;
    m_ResetDefaults.assign(10, 0);
    m_TransmissionErrors = (unsigned short)0;
    m_TransmitTxFailure = (unsigned short)0;
    m_TransmitTxRetries = (unsigned short)0;
    m_ReceiveTxFull = (unsigned short)0;
    m_LostMessages = (unsigned short)0;
    m_MissedMessages = (unsigned short)0;
    m_Layer2Received = (unsigned short)0;
    m_Layer3Received = (unsigned short)0;
    m_MessagesReceived = (uint32_t)0;
    m_MessagesValidated = (uint32_t)0;
}

unsigned short CGXDLMSIsoIec14908Status::GetTransmissionErrors()
{
    return m_TransmissionErrors;
}

void CGXDLMSIsoIec14908Status::SetTransmissionErrors(unsigned short value)
{
    m_TransmissionErrors = value;
}

unsigned short CGXDLMSIsoIec14908Status::GetTransmitTxFailure()
{
    return m_TransmitTxFailure;
}

void CGXDLMSIsoIec14908Status::SetTransmitTxFailure(unsigned short value)
{
    m_TransmitTxFailure = value;
}

unsigned short CGXDLMSIsoIec14908Status::GetTransmitTxRetries()
{
    return m_TransmitTxRetries;
}

void CGXDLMSIsoIec14908Status::SetTransmitTxRetries(unsigned short value)
{
    m_TransmitTxRetries = value;
}

unsigned short CGXDLMSIsoIec14908Status::GetReceiveTxFull()
{
    return m_ReceiveTxFull;
}

void CGXDLMSIsoIec14908Status::SetReceiveTxFull(unsigned short value)
{
    m_ReceiveTxFull = value;
}

unsigned short CGXDLMSIsoIec14908Status::GetLostMessages()
{
    return m_LostMessages;
}

void CGXDLMSIsoIec14908Status::SetLostMessages(unsigned short value)
{
    m_LostMessages = value;
}

unsigned short CGXDLMSIsoIec14908Status::GetMissedMessages()
{
    return m_MissedMessages;
}

void CGXDLMSIsoIec14908Status::SetMissedMessages(unsigned short value)
{
    m_MissedMessages = value;
}

unsigned short CGXDLMSIsoIec14908Status::GetLayer2Received()
{
    return m_Layer2Received;
}

void CGXDLMSIsoIec14908Status::SetLayer2Received(unsigned short value)
{
    m_Layer2Received = value;
}

unsigned short CGXDLMSIsoIec14908Status::GetLayer3Received()
{
    return m_Layer3Received;
}

void CGXDLMSIsoIec14908Status::SetLayer3Received(unsigned short value)
{
    m_Layer3Received = value;
}

uint32_t CGXDLMSIsoIec14908Status::GetMessagesReceived()
{
    return m_MessagesReceived;
}

void CGXDLMSIsoIec14908Status::SetMessagesReceived(uint32_t value)
{
    m_MessagesReceived = value;
}

uint32_t CGXDLMSIsoIec14908Status::GetMessagesValidated()
{
    return m_MessagesValidated;
}

void CGXDLMSIsoIec14908Status::SetMessagesValidated(uint32_t value)
{
    m_MessagesValidated = value;
}

int CGXDLMSIsoIec14908Status::Reset(CGXDLMSClient* client, std::vector<CGXByteBuffer>& reply)
{
    CGXDLMSVariant parameters((char)0);
    return CGXDLMSCosemCodec::MethodRequest(client, this, 1, parameters, reply);
}

int CGXDLMSIsoIec14908Status::GetAttributeCount()
{
    return 11;
}

int CGXDLMSIsoIec14908Status::GetMethodCount()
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

int CGXDLMSIsoIec14908Status::GetDataType(int index, DLMS_DATA_TYPE& type)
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
        type = DLMS_DATA_TYPE_UINT16;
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
        type = DLMS_DATA_TYPE_UINT32;
        return 0;
    case 11:
        type = DLMS_DATA_TYPE_UINT32;
        return 0;
    }
    return DLMS_ERROR_CODE_INVALID_PARAMETER;
}

void CGXDLMSIsoIec14908Status::GetAttributeIndexToRead(bool all, std::vector<int>& attributes)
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

int CGXDLMSIsoIec14908Status::GetValue(CGXDLMSSettings& settings, CGXDLMSValueEventArg& e)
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
        value = m_TransmissionErrors;
        break;
    case 3:
        value = m_TransmitTxFailure;
        break;
    case 4:
        value = m_TransmitTxRetries;
        break;
    case 5:
        value = m_ReceiveTxFull;
        break;
    case 6:
        value = m_LostMessages;
        break;
    case 7:
        value = m_MissedMessages;
        break;
    case 8:
        value = m_Layer2Received;
        break;
    case 9:
        value = m_Layer3Received;
        break;
    case 10:
        value = m_MessagesReceived;
        break;
    case 11:
        value = m_MessagesValidated;
        break;
    }
    if (ret != 0)
    {
        return ret;
    }
    return CGXDLMSCosemCodec::ReturnValue(settings, e, type, value);
}

int CGXDLMSIsoIec14908Status::SetValue(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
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
        m_TransmissionErrors = (unsigned short)value.uiVal;
        break;
    case 3:
        m_TransmitTxFailure = (unsigned short)value.uiVal;
        break;
    case 4:
        m_TransmitTxRetries = (unsigned short)value.uiVal;
        break;
    case 5:
        m_ReceiveTxFull = (unsigned short)value.uiVal;
        break;
    case 6:
        m_LostMessages = (unsigned short)value.uiVal;
        break;
    case 7:
        m_MissedMessages = (unsigned short)value.uiVal;
        break;
    case 8:
        m_Layer2Received = (unsigned short)value.uiVal;
        break;
    case 9:
        m_Layer3Received = (unsigned short)value.uiVal;
        break;
    case 10:
        m_MessagesReceived = (uint32_t)value.ulVal;
        break;
    case 11:
        m_MessagesValidated = (uint32_t)value.ulVal;
        break;
    }
    return 0;
}

void CGXDLMSIsoIec14908Status::GetValues(std::vector<std::string>& values)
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

std::vector<uint32_t>& CGXDLMSIsoIec14908Status::GetResetDefaults()
{
    return m_ResetDefaults;
}

int CGXDLMSIsoIec14908Status::Invoke(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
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
    if (m_ResetDefaults.size() != 10)
    {
        e.SetError(DLMS_ERROR_CODE_UNMATCH_TYPE);
        return 0;
    }
    for (unsigned int index = 0; index != 8; ++index)
    {
        if (m_ResetDefaults[index] > 65535)
        {
            e.SetError(DLMS_ERROR_CODE_UNMATCH_TYPE);
            return 0;
        }
    }
    m_TransmissionErrors = (unsigned short)m_ResetDefaults[0];
    m_TransmitTxFailure = (unsigned short)m_ResetDefaults[1];
    m_TransmitTxRetries = (unsigned short)m_ResetDefaults[2];
    m_ReceiveTxFull = (unsigned short)m_ResetDefaults[3];
    m_LostMessages = (unsigned short)m_ResetDefaults[4];
    m_MissedMessages = (unsigned short)m_ResetDefaults[5];
    m_Layer2Received = (unsigned short)m_ResetDefaults[6];
    m_Layer3Received = (unsigned short)m_ResetDefaults[7];
    m_MessagesReceived = (uint32_t)m_ResetDefaults[8];
    m_MessagesValidated = (uint32_t)m_ResetDefaults[9];
    return 0;
}

#endif //DLMS_IGNORE_ISO_IEC_14908_STATUS
