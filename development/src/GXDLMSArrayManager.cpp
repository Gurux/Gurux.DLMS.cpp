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

#include "../include/GXDLMSArrayManager.h"
#include "../include/GXDLMSCosemCodec.h"
#include "../include/GXDLMSClient.h"
#include "../include/GXDLMSObjectCollection.h"
#ifndef DLMS_IGNORE_PROFILE_GENERIC
#include "../include/GXDLMSProfileGeneric.h"
#endif

#ifndef DLMS_IGNORE_ARRAY_MANAGER

CGXDLMSArrayManager::CGXDLMSArrayManager() :
    CGXDLMSObject(DLMS_OBJECT_TYPE_ARRAY_MANAGER)
{
    GXHelpers::SetLogicalName("0.0.18.0.0.255", m_LN);
    Initialize();
}

CGXDLMSArrayManager::CGXDLMSArrayManager(std::string ln) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_ARRAY_MANAGER, ln, 0)
{
    Initialize();
}

CGXDLMSArrayManager::CGXDLMSArrayManager(std::string ln, unsigned short sn) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_ARRAY_MANAGER, ln, sn)
{
    Initialize();
}

void CGXDLMSArrayManager::Initialize()
{
    m_Version = 0;
    m_Elements.clear();
}

std::vector<CGXDLMSVariant>& CGXDLMSArrayManager::GetElements()
{
    return m_Elements;
}

int CGXDLMSArrayManager::SetElements(const std::vector<CGXDLMSVariant>& value)
{
    m_Elements = value;
    return 0;
}

int CGXDLMSArrayManager::NumberOfEntries(CGXDLMSClient* client, unsigned char id, std::vector<CGXByteBuffer>& reply)
{
    CGXDLMSVariant argument0(id);
    CGXDLMSVariant parameters(argument0);
    return CGXDLMSCosemCodec::MethodRequest(client, this, 1, parameters, reply);
}

int CGXDLMSArrayManager::RetrieveEntries(CGXDLMSClient* client, unsigned char id, unsigned short from, unsigned short to, std::vector<CGXByteBuffer>& reply)
{
    CGXDLMSVariant argument0(id);
    CGXDLMSVariant argument1(from);
    CGXDLMSVariant argument2(to);
    CGXDLMSVariant range;
    range.vt = DLMS_DATA_TYPE_STRUCTURE;
    range.Arr.push_back(argument1);
    range.Arr.push_back(argument2);
    CGXDLMSVariant parameters;
    parameters.vt = DLMS_DATA_TYPE_STRUCTURE;
    parameters.Arr.push_back(argument0);
    parameters.Arr.push_back(range);
    return CGXDLMSCosemCodec::MethodRequest(client, this, 2, parameters, reply);
}

int CGXDLMSArrayManager::InsertEntry(CGXDLMSClient* client, unsigned char id, unsigned short index, CGXDLMSVariant& entry, std::vector<CGXByteBuffer>& reply)
{
    CGXDLMSVariant argument0(id);
    CGXDLMSVariant argument1(index);
    CGXDLMSVariant argument2(entry);
    CGXDLMSVariant range;
    range.vt = DLMS_DATA_TYPE_STRUCTURE;
    range.Arr.push_back(argument1);
    range.Arr.push_back(argument2);
    CGXDLMSVariant parameters;
    parameters.vt = DLMS_DATA_TYPE_STRUCTURE;
    parameters.Arr.push_back(argument0);
    parameters.Arr.push_back(range);
    return CGXDLMSCosemCodec::MethodRequest(client, this, 3, parameters, reply);
}

int CGXDLMSArrayManager::UpdateEntry(CGXDLMSClient* client, unsigned char id, unsigned short index, CGXDLMSVariant& entry, std::vector<CGXByteBuffer>& reply)
{
    CGXDLMSVariant argument0(id);
    CGXDLMSVariant argument1(index);
    CGXDLMSVariant argument2(entry);
    CGXDLMSVariant range;
    range.vt = DLMS_DATA_TYPE_STRUCTURE;
    range.Arr.push_back(argument1);
    range.Arr.push_back(argument2);
    CGXDLMSVariant parameters;
    parameters.vt = DLMS_DATA_TYPE_STRUCTURE;
    parameters.Arr.push_back(argument0);
    parameters.Arr.push_back(range);
    return CGXDLMSCosemCodec::MethodRequest(client, this, 4, parameters, reply);
}

int CGXDLMSArrayManager::RemoveEntries(CGXDLMSClient* client, unsigned char id, unsigned short from, unsigned short to, std::vector<CGXByteBuffer>& reply)
{
    CGXDLMSVariant argument0(id);
    CGXDLMSVariant argument1(from);
    CGXDLMSVariant argument2(to);
    CGXDLMSVariant range;
    range.vt = DLMS_DATA_TYPE_STRUCTURE;
    range.Arr.push_back(argument1);
    range.Arr.push_back(argument2);
    CGXDLMSVariant parameters;
    parameters.vt = DLMS_DATA_TYPE_STRUCTURE;
    parameters.Arr.push_back(argument0);
    parameters.Arr.push_back(range);
    return CGXDLMSCosemCodec::MethodRequest(client, this, 5, parameters, reply);
}

int CGXDLMSArrayManager::GetAttributeCount()
{
    return 2;
}

int CGXDLMSArrayManager::GetMethodCount()
{
    return 5;
}

int CGXDLMSArrayManager::GetDataType(int index, DLMS_DATA_TYPE& type)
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
    }
    return DLMS_ERROR_CODE_INVALID_PARAMETER;
}

void CGXDLMSArrayManager::GetAttributeIndexToRead(bool all, std::vector<int>& attributes)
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

int CGXDLMSArrayManager::GetValue(CGXDLMSSettings& settings, CGXDLMSValueEventArg& e)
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
        value.Arr = m_Elements;
        break;
    }
    if (ret != 0)
    {
        return ret;
    }
    return CGXDLMSCosemCodec::ReturnValue(settings, e, type, value);
}

int CGXDLMSArrayManager::SetValue(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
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
        m_Elements = value.Arr;
        break;
    }
    return 0;
}

void CGXDLMSArrayManager::GetValues(std::vector<std::string>& values)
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

int CGXDLMSArrayManager::Invoke(CGXDLMSSettings& settings, CGXDLMSValueEventArg& e)
{
    if (e.GetIndex() < 1 || e.GetIndex() > 5)
    {
        e.SetError(DLMS_ERROR_CODE_READ_WRITE_DENIED);
        return 0;
    }
    CGXDLMSVariant& parameters = e.GetParameters();
    CGXDLMSVariant identifier;
    CGXDLMSVariant* range = NULL;
    if (e.GetIndex() == 1)
    {
        identifier = parameters;
    }
    else
    {
        if (parameters.vt != DLMS_DATA_TYPE_STRUCTURE || parameters.Arr.size() != 2 ||
            parameters.Arr[1].vt != DLMS_DATA_TYPE_STRUCTURE || parameters.Arr[1].Arr.size() != 2)
        {
            e.SetError(DLMS_ERROR_CODE_UNMATCH_TYPE);
            return 0;
        }
        identifier = parameters.Arr[0];
        range = &parameters.Arr[1];
    }
    if (identifier.vt != DLMS_DATA_TYPE_UINT8)
    {
        e.SetError(DLMS_ERROR_CODE_UNMATCH_TYPE);
        return 0;
    }
    CGXDLMSObject* target = NULL;
    int attribute = 0;
    for (unsigned int index = 0; index != m_Elements.size(); ++index)
    {
        CGXDLMSVariant& row = m_Elements[index];
        if (row.vt != DLMS_DATA_TYPE_STRUCTURE || row.Arr.size() != 2 ||
            row.Arr[0].vt != DLMS_DATA_TYPE_UINT8 || row.Arr[1].vt != DLMS_DATA_TYPE_STRUCTURE ||
            row.Arr[1].Arr.size() != 3)
        {
            e.SetError(DLMS_ERROR_CODE_UNMATCH_TYPE);
            return 0;
        }
        if (row.Arr[0].bVal == identifier.bVal)
        {
            CGXDLMSVariant& reference = row.Arr[1];
            if (reference.Arr[0].vt != DLMS_DATA_TYPE_UINT16 ||
                reference.Arr[1].vt != DLMS_DATA_TYPE_OCTET_STRING || reference.Arr[1].GetSize() != 6)
            {
                e.SetError(DLMS_ERROR_CODE_UNMATCH_TYPE);
                return 0;
            }
            target = settings.GetObjects().FindByLN((DLMS_OBJECT_TYPE)reference.Arr[0].uiVal,
                reference.Arr[1].byteArr);
            attribute = reference.Arr[2].ToInteger();
            break;
        }
    }
    if (target == NULL || target == this || attribute < 1 || attribute > target->GetAttributeCount())
    {
        e.SetError(DLMS_ERROR_CODE_READ_WRITE_DENIED);
        return 0;
    }
#ifndef DLMS_IGNORE_PROFILE_GENERIC
    if (e.GetIndex() == 1 && target->GetObjectType() == DLMS_OBJECT_TYPE_PROFILE_GENERIC && attribute == 2)
    {
        CGXDLMSVariant count((uint32_t)((CGXDLMSProfileGeneric*)target)->GetEntriesInUse());
        return CGXDLMSCosemCodec::ReturnValue(settings, e, DLMS_DATA_TYPE_UINT32, count);
    }
#endif
    CGXDLMSVariant array;
    int ret = CGXDLMSCosemCodec::ReadAttribute(settings, target, attribute, array);
    if (ret != 0 || array.vt != DLMS_DATA_TYPE_ARRAY)
    {
        e.SetError(ret == 0 ? DLMS_ERROR_CODE_UNMATCH_TYPE : (DLMS_ERROR_CODE)ret);
        return 0;
    }
    if (e.GetIndex() == 1)
    {
        CGXDLMSVariant count;
        if (array.Arr.size() <= 255)
        {
            count = (unsigned char)array.Arr.size();
        }
        else if (array.Arr.size() <= 65535)
        {
            count = (unsigned short)array.Arr.size();
        }
        else
        {
            count = (uint32_t)array.Arr.size();
        }
        return CGXDLMSCosemCodec::ReturnValue(settings, e, count.vt, count);
    }
    if (range->Arr[0].vt != DLMS_DATA_TYPE_UINT16)
    {
        e.SetError(DLMS_ERROR_CODE_UNMATCH_TYPE);
        return 0;
    }
    unsigned int first = range->Arr[0].uiVal;
    if (e.GetIndex() == 2 || e.GetIndex() == 5)
    {
        if (range->Arr[1].vt != DLMS_DATA_TYPE_UINT16 || first == 0 ||
            first > range->Arr[1].uiVal || first > array.Arr.size())
        {
            e.SetError(DLMS_ERROR_CODE_READ_WRITE_DENIED);
            return 0;
        }
        unsigned int last = range->Arr[1].uiVal;
        if (last > array.Arr.size())
        {
            if (e.GetIndex() == 5)
            {
                e.SetError(DLMS_ERROR_CODE_READ_WRITE_DENIED);
                return 0;
            }
            last = (unsigned int)array.Arr.size();
        }
        if (e.GetIndex() == 2)
        {
            CGXDLMSVariant selected;
            selected.vt = DLMS_DATA_TYPE_ARRAY;
            selected.Arr.assign(array.Arr.begin() + first - 1, array.Arr.begin() + last);
            return CGXDLMSCosemCodec::ReturnValue(settings, e, DLMS_DATA_TYPE_ARRAY, selected);
        }
        array.Arr.erase(array.Arr.begin() + first - 1, array.Arr.begin() + last);
    }
    else if (e.GetIndex() == 3)
    {
        unsigned int position = first > array.Arr.size() ? (unsigned int)array.Arr.size() : first;
        array.Arr.insert(array.Arr.begin() + position, range->Arr[1]);
    }
    else
    {
        if (first == 0 || first > array.Arr.size())
        {
            e.SetError(DLMS_ERROR_CODE_READ_WRITE_DENIED);
            return 0;
        }
        array.Arr[first - 1] = range->Arr[1];
    }
    CGXDLMSValueEventArg write(target, attribute);
    write.SetValue(array);
    ret = target->SetValue(settings, write);
    e.SetError(ret == 0 ? write.GetError() : (DLMS_ERROR_CODE)ret);
    return 0;
}

#endif //DLMS_IGNORE_ARRAY_MANAGER
