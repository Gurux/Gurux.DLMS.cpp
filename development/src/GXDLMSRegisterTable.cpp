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
#include "../include/GXDLMSCosemCodec.h"
#include "../include/GXDLMSClient.h"
#include "../include/GXDLMSObjectCollection.h"

#ifndef DLMS_IGNORE_REGISTER_TABLE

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
    CGXDLMSVariant value;
    int ret;
    m_Version = 0;
    m_TableCellValues.clear();
    value.Clear();
    ret = CGXDLMSCosemCodec::Decode("0204120003090600000000FFFF01000F02", value);
    if (ret == 0)
    {
        m_TableCellDefinition = value;
    }
    value.Clear();
    ret = CGXDLMSCosemCodec::Decode("02020F001600", value);
    if (ret == 0)
    {
        m_ScalerUnit = value;
    }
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

CGXDLMSVariant& CGXDLMSRegisterTable::GetTableCellDefinition()
{
    return m_TableCellDefinition;
}

int CGXDLMSRegisterTable::SetTableCellDefinition(const CGXDLMSVariant& value)
{
    CGXDLMSSettings settings(false);
    CGXDLMSValueEventArg e(this, 3);
    CGXDLMSVariant copy(value);
    e.SetValue(copy);
    return SetValue(settings, e);
}

CGXDLMSVariant& CGXDLMSRegisterTable::GetScalerUnit()
{
    return m_ScalerUnit;
}

int CGXDLMSRegisterTable::SetScalerUnit(const CGXDLMSVariant& value)
{
    CGXDLMSVariant normalized;
    int ret = CGXDLMSCosemCodec::NormalizeStructure(value, m_ScalerUnit, normalized);
    if (ret == 0)
    {
        m_ScalerUnit = normalized;
    }
    return ret;
}

int CGXDLMSRegisterTable::Reset(CGXDLMSClient* client, std::vector<CGXByteBuffer>& reply)
{
    CGXDLMSVariant parameters((char)0);
    return CGXDLMSCosemCodec::MethodRequest(client, this, 1, parameters, reply);
}

int CGXDLMSRegisterTable::Capture(CGXDLMSClient* client, std::vector<CGXByteBuffer>& reply)
{
    CGXDLMSVariant parameters((char)0);
    return CGXDLMSCosemCodec::MethodRequest(client, this, 2, parameters, reply);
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
        value = m_TableCellDefinition;
        break;
    case 4:
        value = m_ScalerUnit;
        break;
    }
    if (ret != 0)
    {
        return ret;
    }
    return CGXDLMSCosemCodec::ReturnValue(settings, e, type, value);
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
    ret = CGXDLMSCosemCodec::Normalize(e.GetValue(), type, value);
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
        if ((ret = CGXDLMSCosemCodec::NormalizeStructure(value, m_TableCellDefinition, value)) != 0)
        {
            return ret;
        }
        if (value.Arr[0].ToInteger() <= 0 || value.Arr[1].GetSize() != 6 ||
            value.Arr[1].byteArr[4] != 255 || value.Arr[3].ToInteger() < 0)
        {
            return DLMS_ERROR_CODE_UNMATCH_TYPE;
        }
        for (unsigned int pos = 0; pos != value.Arr[2].Arr.size(); ++pos)
        {
            CGXDLMSVariant group;
            if ((ret = CGXDLMSCosemCodec::Normalize(value.Arr[2].Arr[pos], DLMS_DATA_TYPE_UINT8, group)) != 0)
            {
                return ret;
            }
            value.Arr[2].Arr[pos] = group;
        }
        m_TableCellDefinition = value;
        Reset();
        break;
    case 4:
        if ((ret = CGXDLMSCosemCodec::NormalizeStructure(value, m_ScalerUnit, value)) != 0)
        {
            return ret;
        }
        m_ScalerUnit = value;
        break;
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

void CGXDLMSRegisterTable::Reset()
{
    m_TableCellValues.clear();
}

int CGXDLMSRegisterTable::ReadCell(CGXDLMSSettings& settings, CGXDLMSObject* target,
    int index, CGXDLMSVariant& value)
{
    return CGXDLMSCosemCodec::ReadAttribute(settings, target, index, value);
}

int CGXDLMSRegisterTable::Capture(CGXDLMSSettings& settings)
{
    if (m_TableCellDefinition.vt != DLMS_DATA_TYPE_STRUCTURE || m_TableCellDefinition.Arr.size() != 4 ||
        m_TableCellDefinition.Arr[0].vt != DLMS_DATA_TYPE_UINT16 || m_TableCellDefinition.Arr[0].uiVal == 0 ||
        m_TableCellDefinition.Arr[1].vt != DLMS_DATA_TYPE_OCTET_STRING || m_TableCellDefinition.Arr[1].GetSize() != 6 ||
        m_TableCellDefinition.Arr[1].byteArr[4] != 255 || m_TableCellDefinition.Arr[2].vt != DLMS_DATA_TYPE_ARRAY ||
        m_TableCellDefinition.Arr[3].ToInteger() < 0)
    {
        return DLMS_ERROR_CODE_UNMATCH_TYPE;
    }
    unsigned char logicalName[6];
    memcpy(logicalName, m_TableCellDefinition.Arr[1].byteArr, 6);
    int attribute = m_TableCellDefinition.Arr[3].ToInteger();
    std::vector<CGXDLMSVariant> values;
    for (unsigned int index = 0; index != m_TableCellDefinition.Arr[2].Arr.size(); ++index)
    {
        CGXDLMSVariant& group = m_TableCellDefinition.Arr[2].Arr[index];
        if (group.vt != DLMS_DATA_TYPE_UINT8)
        {
            return DLMS_ERROR_CODE_UNMATCH_TYPE;
        }
        logicalName[4] = group.bVal;
        CGXDLMSObject* target = settings.GetObjects().FindByLN(
            (DLMS_OBJECT_TYPE)m_TableCellDefinition.Arr[0].uiVal, logicalName);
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
