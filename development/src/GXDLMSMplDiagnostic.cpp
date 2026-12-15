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

#include "../include/GXDLMSMplDiagnostic.h"
#include "../include/GXDLMSCosemCodec.h"
#include "../include/GXDLMSClient.h"

#ifndef DLMS_IGNORE_MPL_DIAGNOSTIC

CGXDLMSMplDiagnostic::CGXDLMSMplDiagnostic() :
    CGXDLMSObject(DLMS_OBJECT_TYPE_MPL_DIAGNOSTIC)
{
    GXHelpers::SetLogicalName("0.0.34.3.0.255", m_LN);
    Initialize();
}

CGXDLMSMplDiagnostic::CGXDLMSMplDiagnostic(std::string ln) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_MPL_DIAGNOSTIC, ln, 0)
{
    Initialize();
}

CGXDLMSMplDiagnostic::CGXDLMSMplDiagnostic(std::string ln, unsigned short sn) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_MPL_DIAGNOSTIC, ln, sn)
{
    Initialize();
}

void CGXDLMSMplDiagnostic::Initialize()
{
    m_Version = 0;
    m_ProactiveForwarding = (bool)0;
    m_Z = (unsigned char)0;
    m_TimeUnit = (unsigned char)0;
    m_SeedEntryLifetime = (unsigned short)0;
    m_DataMessageK = (unsigned char)0;
    m_DataMessageMinimumInterval = (unsigned short)0;
    m_DataMessageMaximumInterval = (unsigned char)0;
    m_DataMessageTimerExpirations = (unsigned short)0;
    m_ControlMessageK = (unsigned char)0;
    m_ControlMessageMinimumInterval = (unsigned short)0;
    m_ControlMessageMaximumInterval = (unsigned char)0;
    m_ControlMessageTimerExpirations = (unsigned short)0;
}

bool CGXDLMSMplDiagnostic::GetProactiveForwarding()
{
    return m_ProactiveForwarding;
}

void CGXDLMSMplDiagnostic::SetProactiveForwarding(bool value)
{
    m_ProactiveForwarding = value;
}

unsigned char CGXDLMSMplDiagnostic::GetZ()
{
    return m_Z;
}

void CGXDLMSMplDiagnostic::SetZ(unsigned char value)
{
    m_Z = value;
}

unsigned char CGXDLMSMplDiagnostic::GetTimeUnit()
{
    return m_TimeUnit;
}

void CGXDLMSMplDiagnostic::SetTimeUnit(unsigned char value)
{
    m_TimeUnit = value;
}

unsigned short CGXDLMSMplDiagnostic::GetSeedEntryLifetime()
{
    return m_SeedEntryLifetime;
}

void CGXDLMSMplDiagnostic::SetSeedEntryLifetime(unsigned short value)
{
    m_SeedEntryLifetime = value;
}

unsigned char CGXDLMSMplDiagnostic::GetDataMessageK()
{
    return m_DataMessageK;
}

void CGXDLMSMplDiagnostic::SetDataMessageK(unsigned char value)
{
    m_DataMessageK = value;
}

unsigned short CGXDLMSMplDiagnostic::GetDataMessageMinimumInterval()
{
    return m_DataMessageMinimumInterval;
}

void CGXDLMSMplDiagnostic::SetDataMessageMinimumInterval(unsigned short value)
{
    m_DataMessageMinimumInterval = value;
}

unsigned char CGXDLMSMplDiagnostic::GetDataMessageMaximumInterval()
{
    return m_DataMessageMaximumInterval;
}

void CGXDLMSMplDiagnostic::SetDataMessageMaximumInterval(unsigned char value)
{
    m_DataMessageMaximumInterval = value;
}

unsigned short CGXDLMSMplDiagnostic::GetDataMessageTimerExpirations()
{
    return m_DataMessageTimerExpirations;
}

void CGXDLMSMplDiagnostic::SetDataMessageTimerExpirations(unsigned short value)
{
    m_DataMessageTimerExpirations = value;
}

unsigned char CGXDLMSMplDiagnostic::GetControlMessageK()
{
    return m_ControlMessageK;
}

void CGXDLMSMplDiagnostic::SetControlMessageK(unsigned char value)
{
    m_ControlMessageK = value;
}

unsigned short CGXDLMSMplDiagnostic::GetControlMessageMinimumInterval()
{
    return m_ControlMessageMinimumInterval;
}

void CGXDLMSMplDiagnostic::SetControlMessageMinimumInterval(unsigned short value)
{
    m_ControlMessageMinimumInterval = value;
}

unsigned char CGXDLMSMplDiagnostic::GetControlMessageMaximumInterval()
{
    return m_ControlMessageMaximumInterval;
}

void CGXDLMSMplDiagnostic::SetControlMessageMaximumInterval(unsigned char value)
{
    m_ControlMessageMaximumInterval = value;
}

unsigned short CGXDLMSMplDiagnostic::GetControlMessageTimerExpirations()
{
    return m_ControlMessageTimerExpirations;
}

void CGXDLMSMplDiagnostic::SetControlMessageTimerExpirations(unsigned short value)
{
    m_ControlMessageTimerExpirations = value;
}

int CGXDLMSMplDiagnostic::Reset(CGXDLMSClient* client, std::vector<CGXByteBuffer>& reply)
{
    CGXDLMSVariant parameters((char)0);
    return CGXDLMSCosemCodec::MethodRequest(client, this, 1, parameters, reply);
}

int CGXDLMSMplDiagnostic::GetAttributeCount()
{
    return 13;
}

int CGXDLMSMplDiagnostic::GetMethodCount()
{
    return 1;
}

int CGXDLMSMplDiagnostic::GetDataType(int index, DLMS_DATA_TYPE& type)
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
        type = DLMS_DATA_TYPE_BOOLEAN;
        return 0;
    case 3:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 4:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 5:
        type = DLMS_DATA_TYPE_UINT16;
        return 0;
    case 6:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 7:
        type = DLMS_DATA_TYPE_UINT16;
        return 0;
    case 8:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 9:
        type = DLMS_DATA_TYPE_UINT16;
        return 0;
    case 10:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 11:
        type = DLMS_DATA_TYPE_UINT16;
        return 0;
    case 12:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 13:
        type = DLMS_DATA_TYPE_UINT16;
        return 0;
    }
    return DLMS_ERROR_CODE_INVALID_PARAMETER;
}

void CGXDLMSMplDiagnostic::GetAttributeIndexToRead(bool all, std::vector<int>& attributes)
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

int CGXDLMSMplDiagnostic::GetValue(CGXDLMSSettings& settings, CGXDLMSValueEventArg& e)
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
        value = m_ProactiveForwarding;
        break;
    case 3:
        value = m_Z;
        break;
    case 4:
        value = m_TimeUnit;
        break;
    case 5:
        value = m_SeedEntryLifetime;
        break;
    case 6:
        value = m_DataMessageK;
        break;
    case 7:
        value = m_DataMessageMinimumInterval;
        break;
    case 8:
        value = m_DataMessageMaximumInterval;
        break;
    case 9:
        value = m_DataMessageTimerExpirations;
        break;
    case 10:
        value = m_ControlMessageK;
        break;
    case 11:
        value = m_ControlMessageMinimumInterval;
        break;
    case 12:
        value = m_ControlMessageMaximumInterval;
        break;
    case 13:
        value = m_ControlMessageTimerExpirations;
        break;
    }
    if (ret != 0)
    {
        return ret;
    }
    return CGXDLMSCosemCodec::ReturnValue(settings, e, type, value);
}

int CGXDLMSMplDiagnostic::SetValue(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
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
        m_ProactiveForwarding = (bool)value.boolVal;
        break;
    case 3:
        m_Z = (unsigned char)value.bVal;
        break;
    case 4:
        m_TimeUnit = (unsigned char)value.bVal;
        break;
    case 5:
        m_SeedEntryLifetime = (unsigned short)value.uiVal;
        break;
    case 6:
        m_DataMessageK = (unsigned char)value.bVal;
        break;
    case 7:
        m_DataMessageMinimumInterval = (unsigned short)value.uiVal;
        break;
    case 8:
        m_DataMessageMaximumInterval = (unsigned char)value.bVal;
        break;
    case 9:
        m_DataMessageTimerExpirations = (unsigned short)value.uiVal;
        break;
    case 10:
        m_ControlMessageK = (unsigned char)value.bVal;
        break;
    case 11:
        m_ControlMessageMinimumInterval = (unsigned short)value.uiVal;
        break;
    case 12:
        m_ControlMessageMaximumInterval = (unsigned char)value.bVal;
        break;
    case 13:
        m_ControlMessageTimerExpirations = (unsigned short)value.uiVal;
        break;
    }
    return 0;
}

void CGXDLMSMplDiagnostic::GetValues(std::vector<std::string>& values)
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

int CGXDLMSMplDiagnostic::Invoke(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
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
    m_ProactiveForwarding = (bool)0;
    m_Z = (unsigned char)0;
    m_TimeUnit = (unsigned char)0;
    m_SeedEntryLifetime = (unsigned short)0;
    m_DataMessageK = (unsigned char)0;
    m_DataMessageMinimumInterval = (unsigned short)0;
    m_DataMessageMaximumInterval = (unsigned char)0;
    m_DataMessageTimerExpirations = (unsigned short)0;
    m_ControlMessageK = (unsigned char)0;
    m_ControlMessageMinimumInterval = (unsigned short)0;
    m_ControlMessageMaximumInterval = (unsigned char)0;
    m_ControlMessageTimerExpirations = (unsigned short)0;
    return 0;
}

#endif //DLMS_IGNORE_MPL_DIAGNOSTIC
