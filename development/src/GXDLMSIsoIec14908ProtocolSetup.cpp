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

#include "../include/GXDLMSIsoIec14908ProtocolSetup.h"
#include "../include/GXDLMSCosemCodec.h"
#include "../include/GXDLMSClient.h"

#ifndef DLMS_IGNORE_ISO_IEC_14908_PROTOCOL_SETUP

CGXDLMSIsoIec14908ProtocolSetup::CGXDLMSIsoIec14908ProtocolSetup() :
    CGXDLMSObject(DLMS_OBJECT_TYPE_ISO_IEC_14908_PROTOCOL_SETUP)
{
    GXHelpers::SetLogicalName("0.0.32.1.0.255", m_LN);
    Initialize();
}

CGXDLMSIsoIec14908ProtocolSetup::CGXDLMSIsoIec14908ProtocolSetup(std::string ln) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_ISO_IEC_14908_PROTOCOL_SETUP, ln, 0)
{
    Initialize();
}

CGXDLMSIsoIec14908ProtocolSetup::CGXDLMSIsoIec14908ProtocolSetup(std::string ln, unsigned short sn) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_ISO_IEC_14908_PROTOCOL_SETUP, ln, sn)
{
    Initialize();
}

void CGXDLMSIsoIec14908ProtocolSetup::Initialize()
{
    m_Version = 0;
    m_InactivityTimeout = (unsigned short)0;
}

unsigned short CGXDLMSIsoIec14908ProtocolSetup::GetInactivityTimeout()
{
    return m_InactivityTimeout;
}

void CGXDLMSIsoIec14908ProtocolSetup::SetInactivityTimeout(unsigned short value)
{
    m_InactivityTimeout = value;
}

int CGXDLMSIsoIec14908ProtocolSetup::GetAttributeCount()
{
    return 2;
}

int CGXDLMSIsoIec14908ProtocolSetup::GetMethodCount()
{
    return 0;
}

int CGXDLMSIsoIec14908ProtocolSetup::GetDataType(int index, DLMS_DATA_TYPE& type)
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
    }
    return DLMS_ERROR_CODE_INVALID_PARAMETER;
}

void CGXDLMSIsoIec14908ProtocolSetup::GetAttributeIndexToRead(bool all, std::vector<int>& attributes)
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

int CGXDLMSIsoIec14908ProtocolSetup::GetValue(CGXDLMSSettings& settings, CGXDLMSValueEventArg& e)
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
        value = m_InactivityTimeout;
        break;
    }
    if (ret != 0)
    {
        return ret;
    }
    return CGXDLMSCosemCodec::ReturnValue(settings, e, type, value);
}

int CGXDLMSIsoIec14908ProtocolSetup::SetValue(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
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
        m_InactivityTimeout = (unsigned short)value.uiVal;
        break;
    }
    return 0;
}

void CGXDLMSIsoIec14908ProtocolSetup::GetValues(std::vector<std::string>& values)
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

int CGXDLMSIsoIec14908ProtocolSetup::Invoke(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
{
    e.SetError(DLMS_ERROR_CODE_READ_WRITE_DENIED);
    return 0;
}

#endif //DLMS_IGNORE_ISO_IEC_14908_PROTOCOL_SETUP
