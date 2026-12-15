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

#include "../include/GXDLMSHsplcMacSetup.h"
#include "../include/GXDLMSCosemCodec.h"
#include "../include/GXDLMSClient.h"

#ifndef DLMS_IGNORE_HS_PLC_MAC_SETUP

CGXDLMSHsplcMacSetup::CGXDLMSHsplcMacSetup() :
    CGXDLMSObject(DLMS_OBJECT_TYPE_HS_PLC_MAC_SETUP)
{
    GXHelpers::SetLogicalName("0.0.33.0.0.255", m_LN);
    Initialize();
}

CGXDLMSHsplcMacSetup::CGXDLMSHsplcMacSetup(std::string ln) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_HS_PLC_MAC_SETUP, ln, 0)
{
    Initialize();
}

CGXDLMSHsplcMacSetup::CGXDLMSHsplcMacSetup(std::string ln, unsigned short sn) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_HS_PLC_MAC_SETUP, ln, sn)
{
    Initialize();
}

void CGXDLMSHsplcMacSetup::Initialize()
{
    CGXDLMSVariant value;
    int ret;
    m_Version = 0;
    m_GroupId = (uint64_t)0;
    m_SecondaryGroupId = (uint64_t)0;
    m_StationId = (uint64_t)0;
    m_ParentStationId = (uint64_t)0;
    m_RepeaterStatus = (bool)0;
    m_EncryptionMode = (DLMS_HS_PLC_ENCRYPTION_MODE)0;
    value.Clear();
    ret = CGXDLMSCosemCodec::Decode("091000000000000000000000000000000000", value);
    if (ret == 0)
    {
        m_InitialEncryptionKey.Clear();
        ret = m_InitialEncryptionKey.Set(value.byteArr, value.GetSize());
        if (ret != 0)
        {
            return;
        }
    }
    m_RtsCts = (bool)0;
}

uint64_t CGXDLMSHsplcMacSetup::GetGroupId()
{
    return m_GroupId;
}

void CGXDLMSHsplcMacSetup::SetGroupId(uint64_t value)
{
    m_GroupId = value;
}

uint64_t CGXDLMSHsplcMacSetup::GetSecondaryGroupId()
{
    return m_SecondaryGroupId;
}

void CGXDLMSHsplcMacSetup::SetSecondaryGroupId(uint64_t value)
{
    m_SecondaryGroupId = value;
}

uint64_t CGXDLMSHsplcMacSetup::GetStationId()
{
    return m_StationId;
}

void CGXDLMSHsplcMacSetup::SetStationId(uint64_t value)
{
    m_StationId = value;
}

uint64_t CGXDLMSHsplcMacSetup::GetParentStationId()
{
    return m_ParentStationId;
}

void CGXDLMSHsplcMacSetup::SetParentStationId(uint64_t value)
{
    m_ParentStationId = value;
}

bool CGXDLMSHsplcMacSetup::GetRepeaterStatus()
{
    return m_RepeaterStatus;
}

void CGXDLMSHsplcMacSetup::SetRepeaterStatus(bool value)
{
    m_RepeaterStatus = value;
}

DLMS_HS_PLC_ENCRYPTION_MODE CGXDLMSHsplcMacSetup::GetEncryptionMode()
{
    return m_EncryptionMode;
}

void CGXDLMSHsplcMacSetup::SetEncryptionMode(DLMS_HS_PLC_ENCRYPTION_MODE value)
{
    m_EncryptionMode = value;
}

CGXByteBuffer& CGXDLMSHsplcMacSetup::GetInitialEncryptionKey()
{
    return m_InitialEncryptionKey;
}

int CGXDLMSHsplcMacSetup::SetInitialEncryptionKey(const CGXByteBuffer& value)
{
    CGXByteBuffer copy;
    int ret = copy.Set(const_cast<CGXByteBuffer&>(value).GetData(), const_cast<CGXByteBuffer&>(value).GetSize());
    if (ret == 0)
    {
        m_InitialEncryptionKey = copy;
    }
    return ret;
}

bool CGXDLMSHsplcMacSetup::GetRtsCts()
{
    return m_RtsCts;
}

void CGXDLMSHsplcMacSetup::SetRtsCts(bool value)
{
    m_RtsCts = value;
}

int CGXDLMSHsplcMacSetup::GetAttributeCount()
{
    return 9;
}

int CGXDLMSHsplcMacSetup::GetMethodCount()
{
    return 0;
}

int CGXDLMSHsplcMacSetup::GetDataType(int index, DLMS_DATA_TYPE& type)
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
        type = DLMS_DATA_TYPE_UINT64;
        return 0;
    case 3:
        type = DLMS_DATA_TYPE_UINT64;
        return 0;
    case 4:
        type = DLMS_DATA_TYPE_UINT64;
        return 0;
    case 5:
        type = DLMS_DATA_TYPE_UINT64;
        return 0;
    case 6:
        type = DLMS_DATA_TYPE_BOOLEAN;
        return 0;
    case 7:
        type = DLMS_DATA_TYPE_ENUM;
        return 0;
    case 8:
        type = DLMS_DATA_TYPE_OCTET_STRING;
        return 0;
    case 9:
        type = DLMS_DATA_TYPE_BOOLEAN;
        return 0;
    }
    return DLMS_ERROR_CODE_INVALID_PARAMETER;
}

void CGXDLMSHsplcMacSetup::GetAttributeIndexToRead(bool all, std::vector<int>& attributes)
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

int CGXDLMSHsplcMacSetup::GetValue(CGXDLMSSettings& settings, CGXDLMSValueEventArg& e)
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
        value = m_GroupId;
        break;
    case 3:
        value = m_SecondaryGroupId;
        break;
    case 4:
        value = m_StationId;
        break;
    case 5:
        value = m_ParentStationId;
        break;
    case 6:
        value = m_RepeaterStatus;
        break;
    case 7:
        value = (unsigned char)m_EncryptionMode;
        value.vt = DLMS_DATA_TYPE_ENUM;
        break;
    case 8:
        value = m_InitialEncryptionKey;
        break;
    case 9:
        value = m_RtsCts;
        break;
    }
    if (ret != 0)
    {
        return ret;
    }
    return CGXDLMSCosemCodec::ReturnValue(settings, e, type, value);
}

int CGXDLMSHsplcMacSetup::SetValue(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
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
        m_GroupId = (uint64_t)value.ullVal;
        break;
    case 3:
        m_SecondaryGroupId = (uint64_t)value.ullVal;
        break;
    case 4:
        m_StationId = (uint64_t)value.ullVal;
        break;
    case 5:
        m_ParentStationId = (uint64_t)value.ullVal;
        break;
    case 6:
        m_RepeaterStatus = (bool)value.boolVal;
        break;
    case 7:
        m_EncryptionMode = (DLMS_HS_PLC_ENCRYPTION_MODE)value.bVal;
        break;
    case 8:
        m_InitialEncryptionKey.Clear();
        if ((ret = m_InitialEncryptionKey.Set(value.byteArr, value.GetSize())) != 0)
        {
            return ret;
        }
        break;
    case 9:
        m_RtsCts = (bool)value.boolVal;
        break;
    }
    return 0;
}

void CGXDLMSHsplcMacSetup::GetValues(std::vector<std::string>& values)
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

int CGXDLMSHsplcMacSetup::Invoke(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
{
    e.SetError(DLMS_ERROR_CODE_READ_WRITE_DENIED);
    return 0;
}

#endif //DLMS_IGNORE_HS_PLC_MAC_SETUP
