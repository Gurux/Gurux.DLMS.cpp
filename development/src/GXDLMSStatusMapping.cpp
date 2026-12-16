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

#include "../include/GXDLMSStatusMapping.h"
#include "../include/GXDLMSSettings.h"
#include "../include/GXDLMSClient.h"

#ifndef DLMS_IGNORE_STATUS_MAPPING

CGXMappingTable::CGXMappingTable() :
    m_ReferenceTableId(0)
{
}

unsigned char CGXMappingTable::GetReferenceTableId() const
{
    return m_ReferenceTableId;
}

void CGXMappingTable::SetReferenceTableId(unsigned char value)
{
    m_ReferenceTableId = value;
}

const CGXDLMSVariant& CGXMappingTable::GetReferenceTableMapping() const
{
    return m_ReferenceTableMapping;
}

void CGXMappingTable::SetReferenceTableMapping(const CGXDLMSVariant& value)
{
    m_ReferenceTableMapping = value;
}

static int ToVariant(const CGXMappingTable& data, CGXDLMSVariant& value)
{
    value.Clear();
    value.vt = DLMS_DATA_TYPE_STRUCTURE;
    value.Arr.resize(2);
    value.Arr[0] = data.GetReferenceTableId();
    value.Arr[1] = data.GetReferenceTableMapping();
    return 0;
}

int CGXDLMSStatusMapping::Assign(CGXMappingTable& data, const CGXDLMSVariant& value)
{
    static const DLMS_DATA_TYPE types[] = {
        DLMS_DATA_TYPE_UINT8, DLMS_DATA_TYPE_NONE
    };
    std::vector<CGXDLMSVariant> fields;
    int ret = GetFields(value, types, sizeof(types) / sizeof(types[0]), fields);
    if (ret != 0)
    {
        return ret;
    }
    data.SetReferenceTableId(fields[0].bVal);
    data.SetReferenceTableMapping(fields[1]);
    return 0;
}

CGXDLMSStatusMapping::CGXDLMSStatusMapping() :
    CGXDLMSObject(DLMS_OBJECT_TYPE_STATUS_MAPPING)
{
    GXHelpers::SetLogicalName("0.0.96.5.0.255", m_LN);
    Initialize();
}

CGXDLMSStatusMapping::CGXDLMSStatusMapping(std::string ln) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_STATUS_MAPPING, ln, 0)
{
    Initialize();
}

CGXDLMSStatusMapping::CGXDLMSStatusMapping(std::string ln, unsigned short sn) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_STATUS_MAPPING, ln, sn)
{
    Initialize();
}

void CGXDLMSStatusMapping::Initialize()
{
    m_Version = 0;
    m_StatusWord.Clear();
}

CGXDLMSVariant& CGXDLMSStatusMapping::GetStatusWord()
{
    return m_StatusWord;
}

int CGXDLMSStatusMapping::SetStatusWord(const CGXDLMSVariant& value)
{
    m_StatusWord = value;
    return 0;
}

CGXMappingTable& CGXDLMSStatusMapping::GetMappingTable()
{
    return m_MappingTable;
}

int CGXDLMSStatusMapping::SetMappingTable(const CGXMappingTable& value)
{
    m_MappingTable = value;
    return 0;
}

int CGXDLMSStatusMapping::SetMappingTable(const CGXDLMSVariant& value)
{
    return Assign(m_MappingTable, value);
}

int CGXDLMSStatusMapping::GetAttributeCount()
{
    return 3;
}

int CGXDLMSStatusMapping::GetMethodCount()
{
    return 0;
}

int CGXDLMSStatusMapping::GetDataType(int index, DLMS_DATA_TYPE& type)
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
        type = m_StatusWord.vt;
        return 0;
    case 3:
        type = DLMS_DATA_TYPE_STRUCTURE;
        return 0;
    }
    return DLMS_ERROR_CODE_INVALID_PARAMETER;
}

void CGXDLMSStatusMapping::GetAttributeIndexToRead(bool all, std::vector<int>& attributes)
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

int CGXDLMSStatusMapping::GetValue(CGXDLMSSettings& settings, CGXDLMSValueEventArg& e)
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
        value = m_StatusWord;
        break;
    case 3:
        ret = ToVariant(m_MappingTable, value);
        break;
    }
    if (ret != 0)
    {
        return ret;
    }
    return e.SetTypedValue(settings, type, value);
}

int CGXDLMSStatusMapping::SetValue(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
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
    ret = Normalize(e.GetValue(), type, value);
    if (ret != 0)
    {
        return ret;
    }
    switch (e.GetIndex())
    {
    case 2:
        m_StatusWord = value;
        break;
    case 3:
        return SetMappingTable(value);
    }
    return 0;
}

void CGXDLMSStatusMapping::GetValues(std::vector<std::string>& values)
{
    values.clear();
    std::string logicalName;
    GetLogicalName(logicalName);
    values.push_back(logicalName);
    CGXDLMSSettings settings(false);
    for (int index = 2; index <= GetAttributeCount(); ++index)
    {
        CGXDLMSVariant value;
        if (CGXDLMSObject::ReadAttribute(settings, this, index, value) == 0)
        {
            values.push_back(value.ToString());
        }
        else
        {
            values.push_back(std::string());
        }
    }
}

int CGXDLMSStatusMapping::Invoke(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
{
    e.SetError(DLMS_ERROR_CODE_READ_WRITE_DENIED);
    return 0;
}

#endif //DLMS_IGNORE_STATUS_MAPPING
