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

#include "../include/GXDLMSRegisterTable.h"
#include <cmath>
#include "../include/GXDLMSSettings.h"
#include "../include/GXDLMSClient.h"
#include "../include/GXDLMSObjectCollection.h"

#ifndef DLMS_IGNORE_REGISTER_TABLE

CGXDLMSRegisterTableDefinition::CGXDLMSRegisterTableDefinition() :
    m_ObjectType(DLMS_OBJECT_TYPE_REGISTER),
    m_LogicalName("0.0.0.0.255.255"),
    m_AttributeIndex(2)
{
}

DLMS_OBJECT_TYPE CGXDLMSRegisterTableDefinition::GetObjectType() const
{
    return m_ObjectType;
}

void CGXDLMSRegisterTableDefinition::SetObjectType(DLMS_OBJECT_TYPE value)
{
    m_ObjectType = value;
}

const std::string& CGXDLMSRegisterTableDefinition::GetLogicalName() const
{
    return m_LogicalName;
}

std::string& CGXDLMSRegisterTableDefinition::GetLogicalName()
{
    return m_LogicalName;
}

void CGXDLMSRegisterTableDefinition::SetLogicalName(const std::string& value)
{
    m_LogicalName = value;
}

const std::vector<unsigned char>& CGXDLMSRegisterTableDefinition::GetGroupEValues() const
{
    return m_GroupEValues;
}

std::vector<unsigned char>& CGXDLMSRegisterTableDefinition::GetGroupEValues()
{
    return m_GroupEValues;
}

void CGXDLMSRegisterTableDefinition::SetGroupEValues(const std::vector<unsigned char>& value)
{
    m_GroupEValues = value;
}

signed char CGXDLMSRegisterTableDefinition::GetAttributeIndex() const
{
    return m_AttributeIndex;
}

void CGXDLMSRegisterTableDefinition::SetAttributeIndex(signed char value)
{
    m_AttributeIndex = value;
}

CGXDLMSRegisterTable::CGXDLMSRegisterTable() :
    CGXDLMSObject(DLMS_OBJECT_TYPE_REGISTER_TABLE)
{
    GXHelpers::SetLogicalName("0.0.0.0.0.0", m_LN);
    Initialize();
}

CGXDLMSRegisterTable::CGXDLMSRegisterTable(std::string ln) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_REGISTER_TABLE, ln, 0)
{
    Initialize();
}

CGXDLMSRegisterTable::CGXDLMSRegisterTable(std::string ln, unsigned short sn) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_REGISTER_TABLE, ln, sn)
{
    Initialize();
}

void CGXDLMSRegisterTable::Initialize()
{
    m_Scaler = 0;
    m_Unit = 0;
    m_Version = 0;
    m_TableCellValues.clear();
}

std::vector<CGXDLMSVariant>& CGXDLMSRegisterTable::GetTableCellValues()
{
    return m_TableCellValues;
}

int CGXDLMSRegisterTable::SetTableCellValues(const std::vector<CGXDLMSVariant>& value)
{
    m_TableCellValues = value;
    return 0;
}

CGXDLMSRegisterTableDefinition& CGXDLMSRegisterTable::GetTableCellDefinition()
{
    return m_TableCellDefinition;
}

int CGXDLMSRegisterTable::SetTableCellDefinition(const CGXDLMSRegisterTableDefinition& value)
{
    unsigned char ln[6];
    if (value.GetObjectType() == DLMS_OBJECT_TYPE_NONE || value.GetAttributeIndex() < 0 ||
        GXHelpers::SetLogicalName(value.GetLogicalName().c_str(), ln) != 0 || ln[4] != 255)
    {
        return DLMS_ERROR_CODE_UNMATCH_TYPE;
    }
    m_TableCellDefinition = value;
    Reset();
    return 0;
}

int CGXDLMSRegisterTable::SetTableCellDefinition(const CGXDLMSVariant& value)
{
    static const DLMS_DATA_TYPE types[] = {
        DLMS_DATA_TYPE_UINT16, DLMS_DATA_TYPE_OCTET_STRING, DLMS_DATA_TYPE_ARRAY, DLMS_DATA_TYPE_INT8
    };
    std::vector<CGXDLMSVariant> fields;
    int ret = GetFields(value, types, 4, fields);
    if (ret != 0 || fields[0].uiVal == 0 || fields[1].GetSize() != 6 ||
        fields[1].byteArr[4] != 255 || fields[3].ToInteger() < 0)
    {
        return DLMS_ERROR_CODE_UNMATCH_TYPE;
    }
    CGXDLMSRegisterTableDefinition definition;
    definition.SetObjectType((DLMS_OBJECT_TYPE)fields[0].uiVal);
    GXHelpers::GetLogicalName(fields[1].byteArr, definition.GetLogicalName());
    definition.SetAttributeIndex(fields[3].cVal);
    for (size_t pos = 0; pos != fields[2].Arr.size(); ++pos)
    {
        CGXDLMSVariant group;
        if ((ret = Normalize(fields[2].Arr[pos], DLMS_DATA_TYPE_UINT8, group)) != 0)
        {
            return ret;
        }
        definition.GetGroupEValues().push_back(group.bVal);
    }
    return SetTableCellDefinition(definition);
}

double CGXDLMSRegisterTable::GetScaler()
{
    return std::pow(10.0, m_Scaler);
}

void CGXDLMSRegisterTable::SetScaler(double value)
{
    m_Scaler = (signed char)std::log10(value);
}

int CGXDLMSRegisterTable::GetUnit()
{
    return m_Unit;
}

void CGXDLMSRegisterTable::SetUnit(unsigned char value)
{
    m_Unit = value;
}

int CGXDLMSRegisterTable::SetScalerUnit(const CGXDLMSVariant& value)
{
    static const DLMS_DATA_TYPE types[] = { DLMS_DATA_TYPE_INT8, DLMS_DATA_TYPE_ENUM };
    std::vector<CGXDLMSVariant> fields;
    int ret = GetFields(value, types, 2, fields);
    if (ret == 0)
    {
        m_Scaler = fields[0].cVal;
        m_Unit = fields[1].bVal;
    }
    return ret;
}

int CGXDLMSRegisterTable::Reset(CGXDLMSClient* client, std::vector<CGXByteBuffer>& reply)
{
    CGXDLMSVariant parameters((char)0);
    return MethodRequest(client, 1, parameters, reply);
}

int CGXDLMSRegisterTable::Capture(CGXDLMSClient* client, std::vector<CGXByteBuffer>& reply)
{
    CGXDLMSVariant parameters((char)0);
    return MethodRequest(client, 2, parameters, reply);
}

int CGXDLMSRegisterTable::GetAttributeCount()
{
    return 4;
}

int CGXDLMSRegisterTable::GetMethodCount()
{
    return 2;
}

int CGXDLMSRegisterTable::GetDataType(int index, DLMS_DATA_TYPE& type)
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
        type = DLMS_DATA_TYPE_ARRAY;
        return 0;
    case 3:
        type = DLMS_DATA_TYPE_STRUCTURE;
        return 0;
    case 4:
        type = DLMS_DATA_TYPE_STRUCTURE;
        return 0;
    }
    return DLMS_ERROR_CODE_INVALID_PARAMETER;
}

void CGXDLMSRegisterTable::GetAttributeIndexToRead(bool all, std::vector<int>& attributes)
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

int CGXDLMSRegisterTable::GetValue(CGXDLMSSettings& settings, CGXDLMSValueEventArg& e)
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
        value.vt = DLMS_DATA_TYPE_ARRAY;
        value.Arr = m_TableCellValues;
        break;
    case 3:
        value.vt = DLMS_DATA_TYPE_STRUCTURE;
        value.Arr.resize(4);
        value.Arr[0] = (unsigned short)m_TableCellDefinition.GetObjectType();
        ret = GXHelpers::SetLogicalName(m_TableCellDefinition.GetLogicalName().c_str(), value.Arr[1]);
        value.Arr[2].vt = DLMS_DATA_TYPE_ARRAY;
        for (size_t pos = 0; pos != m_TableCellDefinition.GetGroupEValues().size(); ++pos)
        {
            value.Arr[2].Arr.push_back(m_TableCellDefinition.GetGroupEValues()[pos]);
        }
        value.Arr[3] = (char)m_TableCellDefinition.GetAttributeIndex();
        break;
    case 4:
        value.vt = DLMS_DATA_TYPE_STRUCTURE;
        value.Arr.resize(2);
        value.Arr[0] = (char)m_Scaler;
        value.Arr[1].vt = DLMS_DATA_TYPE_ENUM;
        value.Arr[1].bVal = m_Unit;
        break;
    }
    if (ret != 0)
    {
        return ret;
    }
    return e.SetTypedValue(settings, type, value);
}

int CGXDLMSRegisterTable::SetValue(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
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
        m_TableCellValues = value.Arr;
        break;
    case 3:
        return SetTableCellDefinition(value);
    case 4:
        return SetScalerUnit(value);
    }
    return 0;
}

void CGXDLMSRegisterTable::GetValues(std::vector<std::string>& values)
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

void CGXDLMSRegisterTable::Reset()
{
    m_TableCellValues.clear();
}

int CGXDLMSRegisterTable::ReadCell(CGXDLMSSettings& settings, CGXDLMSObject* target,
    int index, CGXDLMSVariant& value)
{
    return CGXDLMSObject::ReadAttribute(settings, target, index, value);
}

int CGXDLMSRegisterTable::Capture(CGXDLMSSettings& settings)
{
    unsigned char logicalName[6];
    if (m_TableCellDefinition.GetObjectType() == DLMS_OBJECT_TYPE_NONE ||
        GXHelpers::SetLogicalName(m_TableCellDefinition.GetLogicalName().c_str(), logicalName) != 0 ||
        logicalName[4] != 255 || m_TableCellDefinition.GetAttributeIndex() < 0)
    {
        return DLMS_ERROR_CODE_UNMATCH_TYPE;
    }
    int attribute = m_TableCellDefinition.GetAttributeIndex();
    std::vector<CGXDLMSVariant> values;
    for (size_t index = 0; index != m_TableCellDefinition.GetGroupEValues().size(); ++index)
    {
        logicalName[4] = m_TableCellDefinition.GetGroupEValues()[index];
        CGXDLMSObject* target = settings.GetObjects().FindByLN(
            m_TableCellDefinition.GetObjectType(), logicalName);
        if (target == NULL || target == this)
        {
            return DLMS_ERROR_CODE_UNDEFINED_OBJECT;
        }
        if (attribute > target->GetAttributeCount())
        {
            return DLMS_ERROR_CODE_READ_WRITE_DENIED;
        }
        CGXDLMSVariant value;
        if (attribute == 0)
        {
            value.vt = DLMS_DATA_TYPE_STRUCTURE;
        }
        for (int pos = attribute == 0 ? 1 : attribute;
            pos <= (attribute == 0 ? target->GetAttributeCount() : attribute); ++pos)
        {
            DLMS_ACCESS_MODE access = target->GetAccess(pos);
            if (access == DLMS_ACCESS_MODE_NONE || access == DLMS_ACCESS_MODE_WRITE)
            {
                return DLMS_ERROR_CODE_READ_WRITE_DENIED;
            }
            CGXDLMSVariant cell;
            int ret = ReadCell(settings, target, pos, cell);
            if (ret != 0)
            {
                return ret;
            }
            if (attribute == 0)
            {
                value.Arr.push_back(cell);
            }
            else
            {
                value = cell;
            }
        }
        values.push_back(value);
    }
    m_TableCellValues.swap(values);
    return 0;
}

int CGXDLMSRegisterTable::Invoke(CGXDLMSSettings& settings, CGXDLMSValueEventArg& e)
{
    if (e.GetIndex() == 1)
    {
        Reset();
    }
    else if (e.GetIndex() == 2)
    {
        e.SetError((DLMS_ERROR_CODE)Capture(settings));
    }
    else
    {
        e.SetError(DLMS_ERROR_CODE_READ_WRITE_DENIED);
    }
    return 0;
}

#endif //DLMS_IGNORE_REGISTER_TABLE
