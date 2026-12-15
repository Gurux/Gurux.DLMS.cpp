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

#include "../include/GXDLMSRplDiagnostic.h"
#include "../include/GXDLMSCosemCodec.h"
#include "../include/GXDLMSClient.h"

#ifndef DLMS_IGNORE_RPL_DIAGNOSTIC

CGXDLMSRplDiagnostic::CGXDLMSRplDiagnostic() :
    CGXDLMSObject(DLMS_OBJECT_TYPE_RPL_DIAGNOSTIC)
{
    GXHelpers::SetLogicalName("0.0.34.2.0.255", m_LN);
    Initialize();
}

CGXDLMSRplDiagnostic::CGXDLMSRplDiagnostic(std::string ln) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_RPL_DIAGNOSTIC, ln, 0)
{
    Initialize();
}

CGXDLMSRplDiagnostic::CGXDLMSRplDiagnostic(std::string ln, unsigned short sn) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_RPL_DIAGNOSTIC, ln, sn)
{
    Initialize();
}

void CGXDLMSRplDiagnostic::Initialize()
{
    m_Version = 0;
    m_RplInstanceId = (unsigned char)191;
    m_DodagVersionNumber = (unsigned char)0;
    m_DodagRank = (short)0;
    m_Grounded = (bool)0;
    m_ModeOfOperation = (DLMS_RPL_MODE_OF_OPERATION)0;
    m_DodagPreference = (unsigned char)0;
    m_DodagDestinationAdvertisementTriggerSequenceNumber = (unsigned char)0;
    m_DodagId.Clear();
}

unsigned char CGXDLMSRplDiagnostic::GetRplInstanceId()
{
    return m_RplInstanceId;
}

void CGXDLMSRplDiagnostic::SetRplInstanceId(unsigned char value)
{
    m_RplInstanceId = value;
}

unsigned char CGXDLMSRplDiagnostic::GetDodagVersionNumber()
{
    return m_DodagVersionNumber;
}

void CGXDLMSRplDiagnostic::SetDodagVersionNumber(unsigned char value)
{
    m_DodagVersionNumber = value;
}

short CGXDLMSRplDiagnostic::GetDodagRank()
{
    return m_DodagRank;
}

void CGXDLMSRplDiagnostic::SetDodagRank(short value)
{
    m_DodagRank = value;
}

bool CGXDLMSRplDiagnostic::GetGrounded()
{
    return m_Grounded;
}

void CGXDLMSRplDiagnostic::SetGrounded(bool value)
{
    m_Grounded = value;
}

DLMS_RPL_MODE_OF_OPERATION CGXDLMSRplDiagnostic::GetModeOfOperation()
{
    return m_ModeOfOperation;
}

void CGXDLMSRplDiagnostic::SetModeOfOperation(DLMS_RPL_MODE_OF_OPERATION value)
{
    m_ModeOfOperation = value;
}

unsigned char CGXDLMSRplDiagnostic::GetDodagPreference()
{
    return m_DodagPreference;
}

void CGXDLMSRplDiagnostic::SetDodagPreference(unsigned char value)
{
    m_DodagPreference = value;
}

unsigned char CGXDLMSRplDiagnostic::GetDodagDestinationAdvertisementTriggerSequenceNumber()
{
    return m_DodagDestinationAdvertisementTriggerSequenceNumber;
}

void CGXDLMSRplDiagnostic::SetDodagDestinationAdvertisementTriggerSequenceNumber(unsigned char value)
{
    m_DodagDestinationAdvertisementTriggerSequenceNumber = value;
}

CGXByteBuffer& CGXDLMSRplDiagnostic::GetDodagId()
{
    return m_DodagId;
}

int CGXDLMSRplDiagnostic::SetDodagId(const CGXByteBuffer& value)
{
    CGXByteBuffer copy;
    int ret = copy.Set(const_cast<CGXByteBuffer&>(value).GetData(), const_cast<CGXByteBuffer&>(value).GetSize());
    if (ret == 0)
    {
        m_DodagId = copy;
    }
    return ret;
}

int CGXDLMSRplDiagnostic::Reset(CGXDLMSClient* client, std::vector<CGXByteBuffer>& reply)
{
    CGXDLMSVariant parameters((char)0);
    return CGXDLMSCosemCodec::MethodRequest(client, this, 1, parameters, reply);
}

int CGXDLMSRplDiagnostic::GetAttributeCount()
{
    return 9;
}

int CGXDLMSRplDiagnostic::GetMethodCount()
{
    return 1;
}

int CGXDLMSRplDiagnostic::GetDataType(int index, DLMS_DATA_TYPE& type)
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
        type = DLMS_DATA_TYPE_INT16;
        return 0;
    case 5:
        type = DLMS_DATA_TYPE_BOOLEAN;
        return 0;
    case 6:
        type = DLMS_DATA_TYPE_ENUM;
        return 0;
    case 7:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 8:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 9:
        type = DLMS_DATA_TYPE_OCTET_STRING;
        return 0;
    }
    return DLMS_ERROR_CODE_INVALID_PARAMETER;
}

void CGXDLMSRplDiagnostic::GetAttributeIndexToRead(bool all, std::vector<int>& attributes)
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

int CGXDLMSRplDiagnostic::GetValue(CGXDLMSSettings& settings, CGXDLMSValueEventArg& e)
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
        value = m_RplInstanceId;
        break;
    case 3:
        value = m_DodagVersionNumber;
        break;
    case 4:
        value = m_DodagRank;
        break;
    case 5:
        value = m_Grounded;
        break;
    case 6:
        value = (unsigned char)m_ModeOfOperation;
        value.vt = DLMS_DATA_TYPE_ENUM;
        break;
    case 7:
        value = m_DodagPreference;
        break;
    case 8:
        value = m_DodagDestinationAdvertisementTriggerSequenceNumber;
        break;
    case 9:
        value = m_DodagId;
        break;
    }
    if (ret != 0)
    {
        return ret;
    }
    return CGXDLMSCosemCodec::ReturnValue(settings, e, type, value);
}

int CGXDLMSRplDiagnostic::SetValue(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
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
        m_RplInstanceId = (unsigned char)value.bVal;
        break;
    case 3:
        m_DodagVersionNumber = (unsigned char)value.bVal;
        break;
    case 4:
        m_DodagRank = (short)value.iVal;
        break;
    case 5:
        m_Grounded = (bool)value.boolVal;
        break;
    case 6:
        m_ModeOfOperation = (DLMS_RPL_MODE_OF_OPERATION)value.bVal;
        break;
    case 7:
        m_DodagPreference = (unsigned char)value.bVal;
        break;
    case 8:
        m_DodagDestinationAdvertisementTriggerSequenceNumber = (unsigned char)value.bVal;
        break;
    case 9:
        m_DodagId.Clear();
        if ((ret = m_DodagId.Set(value.byteArr, value.GetSize())) != 0)
        {
            return ret;
        }
        break;
    }
    return 0;
}

void CGXDLMSRplDiagnostic::GetValues(std::vector<std::string>& values)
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

int CGXDLMSRplDiagnostic::Invoke(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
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
    m_DodagVersionNumber = (unsigned char)0;
    m_DodagRank = (short)0;
    m_Grounded = (bool)0;
    m_ModeOfOperation = (DLMS_RPL_MODE_OF_OPERATION)0;
    m_DodagPreference = (unsigned char)0;
    m_DodagDestinationAdvertisementTriggerSequenceNumber = (unsigned char)0;
    m_RplInstanceId = 191;
    m_DodagId.Clear();
    return 0;
}

#endif //DLMS_IGNORE_RPL_DIAGNOSTIC
