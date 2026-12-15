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

#include "../include/GXDLMSFunctionControl.h"
#include "../include/GXDLMSCosemCodec.h"
#include "../include/GXDLMSClient.h"

#ifndef DLMS_IGNORE_FUNCTION_CONTROL

/** Compare function identifiers by their octets, independently of allocation. */
static bool SameFunctionName(CGXDLMSVariant& left, CGXDLMSVariant& right)
{
    return left.vt == DLMS_DATA_TYPE_OCTET_STRING && right.vt == DLMS_DATA_TYPE_OCTET_STRING &&
        left.GetSize() == right.GetSize() &&
        (left.GetSize() == 0 || memcmp(left.byteArr, right.byteArr, left.GetSize()) == 0);
}

CGXDLMSFunctionControl::CGXDLMSFunctionControl() :
    CGXDLMSObject(DLMS_OBJECT_TYPE_FUNCTION_CONTROL)
{
    GXHelpers::SetLogicalName("0.0.44.1.0.255", m_LN);
    Initialize();
}

CGXDLMSFunctionControl::CGXDLMSFunctionControl(std::string ln) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_FUNCTION_CONTROL, ln, 0)
{
    Initialize();
}

CGXDLMSFunctionControl::CGXDLMSFunctionControl(std::string ln, unsigned short sn) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_FUNCTION_CONTROL, ln, sn)
{
    Initialize();
}

void CGXDLMSFunctionControl::Initialize()
{
    m_Version = 0;
    m_ActivationStatus.clear();
    m_FunctionList.clear();
}

std::vector<CGXDLMSVariant>& CGXDLMSFunctionControl::GetActivationStatus()
{
    return m_ActivationStatus;
}

int CGXDLMSFunctionControl::SetActivationStatus(const std::vector<CGXDLMSVariant>& value)
{
    m_ActivationStatus = value;
    return 0;
}

std::vector<CGXDLMSVariant>& CGXDLMSFunctionControl::GetFunctionList()
{
    return m_FunctionList;
}

int CGXDLMSFunctionControl::SetFunctionList(const std::vector<CGXDLMSVariant>& value)
{
    m_FunctionList = value;
    return 0;
}

int CGXDLMSFunctionControl::SetFunctionStatus(CGXDLMSClient* client, const std::vector<CGXDLMSVariant>& functions, std::vector<CGXByteBuffer>& reply)
{
    CGXDLMSVariant argument0;
    argument0.vt = DLMS_DATA_TYPE_ARRAY;
    argument0.Arr = functions;
    CGXDLMSVariant parameters(argument0);
    return CGXDLMSCosemCodec::MethodRequest(client, this, 1, parameters, reply);
}

int CGXDLMSFunctionControl::AddFunction(CGXDLMSClient* client, const std::string& name, const std::vector<CGXDLMSVariant>& functions, std::vector<CGXByteBuffer>& reply)
{
    CGXDLMSVariant argument0;
    argument0.Add((const unsigned char*)name.c_str(), (int)name.size());
    CGXDLMSVariant argument1;
    argument1.vt = DLMS_DATA_TYPE_ARRAY;
    argument1.Arr = functions;
    CGXDLMSVariant parameters;
    parameters.vt = DLMS_DATA_TYPE_STRUCTURE;
    parameters.Arr.push_back(argument0);
    parameters.Arr.push_back(argument1);
    return CGXDLMSCosemCodec::MethodRequest(client, this, 2, parameters, reply);
}

int CGXDLMSFunctionControl::RemoveFunction(CGXDLMSClient* client, const std::string& name, std::vector<CGXByteBuffer>& reply)
{
    CGXDLMSVariant argument0;
    argument0.Add((const unsigned char*)name.c_str(), (int)name.size());
    CGXDLMSVariant parameters(argument0);
    return CGXDLMSCosemCodec::MethodRequest(client, this, 3, parameters, reply);
}

int CGXDLMSFunctionControl::GetAttributeCount()
{
    return 3;
}

int CGXDLMSFunctionControl::GetMethodCount()
{
    return 3;
}

int CGXDLMSFunctionControl::GetDataType(int index, DLMS_DATA_TYPE& type)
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
        type = DLMS_DATA_TYPE_ARRAY;
        return 0;
    }
    return DLMS_ERROR_CODE_INVALID_PARAMETER;
}

void CGXDLMSFunctionControl::GetAttributeIndexToRead(bool all, std::vector<int>& attributes)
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

int CGXDLMSFunctionControl::GetValue(CGXDLMSSettings& settings, CGXDLMSValueEventArg& e)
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
        value.Arr = m_ActivationStatus;
        break;
    case 3:
        value.vt = DLMS_DATA_TYPE_ARRAY;
        value.Arr = m_FunctionList;
        break;
    }
    if (ret != 0)
    {
        return ret;
    }
    return CGXDLMSCosemCodec::ReturnValue(settings, e, type, value);
}

int CGXDLMSFunctionControl::SetValue(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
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
        m_ActivationStatus = value.Arr;
        break;
    case 3:
        m_FunctionList = value.Arr;
        break;
    }
    return 0;
}

void CGXDLMSFunctionControl::GetValues(std::vector<std::string>& values)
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

int CGXDLMSFunctionControl::Invoke(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
{
    CGXDLMSVariant& parameters = e.GetParameters();
    if (e.GetIndex() == 1)
    {
        if (parameters.vt != DLMS_DATA_TYPE_ARRAY)
        {
            e.SetError(DLMS_ERROR_CODE_UNMATCH_TYPE);
            return 0;
        }
        for (unsigned int index = 0; index != parameters.Arr.size(); ++index)
        {
            CGXDLMSVariant& row = parameters.Arr[index];
            if (row.vt != DLMS_DATA_TYPE_STRUCTURE || row.Arr.size() != 2 ||
                row.Arr[0].vt != DLMS_DATA_TYPE_OCTET_STRING || row.Arr[1].vt != DLMS_DATA_TYPE_BOOLEAN)
            {
                e.SetError(DLMS_ERROR_CODE_UNMATCH_TYPE);
                return 0;
            }
        }
        for (unsigned int index = 0; index != parameters.Arr.size(); ++index)
        {
            for (unsigned int pos = 0; pos != m_ActivationStatus.size(); ++pos)
            {
                if (m_ActivationStatus[pos].Arr.size() == 2 &&
                    SameFunctionName(m_ActivationStatus[pos].Arr[0], parameters.Arr[index].Arr[0]))
                {
                    m_ActivationStatus[pos].Arr[1] = parameters.Arr[index].Arr[1];
                }
            }
        }
        return 0;
    }
    if (e.GetIndex() != 2 && e.GetIndex() != 3)
    {
        e.SetError(DLMS_ERROR_CODE_READ_WRITE_DENIED);
        return 0;
    }
    CGXDLMSVariant name;
    if (e.GetIndex() == 2)
    {
        if (parameters.vt != DLMS_DATA_TYPE_STRUCTURE || parameters.Arr.size() != 2 ||
            parameters.Arr[0].vt != DLMS_DATA_TYPE_OCTET_STRING || parameters.Arr[1].vt != DLMS_DATA_TYPE_ARRAY)
        {
            e.SetError(DLMS_ERROR_CODE_UNMATCH_TYPE);
            return 0;
        }
        for (unsigned int index = 0; index != parameters.Arr[1].Arr.size(); ++index)
        {
            CGXDLMSVariant& object = parameters.Arr[1].Arr[index];
            if (object.vt != DLMS_DATA_TYPE_STRUCTURE || object.Arr.size() != 2 ||
                object.Arr[0].vt != DLMS_DATA_TYPE_UINT16 || object.Arr[0].uiVal == 0 ||
                object.Arr[1].vt != DLMS_DATA_TYPE_OCTET_STRING || object.Arr[1].GetSize() != 6)
            {
                e.SetError(DLMS_ERROR_CODE_UNMATCH_TYPE);
                return 0;
            }
        }
        name = parameters.Arr[0];
    }
    else
    {
        if (parameters.vt != DLMS_DATA_TYPE_OCTET_STRING)
        {
            e.SetError(DLMS_ERROR_CODE_UNMATCH_TYPE);
            return 0;
        }
        name = parameters;
    }
    for (unsigned int index = 0; index < m_FunctionList.size();)
    {
        if (m_FunctionList[index].Arr.size() == 2 && SameFunctionName(m_FunctionList[index].Arr[0], name))
        {
            m_FunctionList.erase(m_FunctionList.begin() + index);
        }
        else
        {
            ++index;
        }
    }
    if (e.GetIndex() == 2)
    {
        m_FunctionList.push_back(parameters);
        CGXDLMSVariant status;
        status.vt = DLMS_DATA_TYPE_STRUCTURE;
        status.Arr.push_back(name);
        status.Arr.push_back(CGXDLMSVariant(true));
        m_ActivationStatus.push_back(status);
    }
    else
    {
        for (unsigned int index = 0; index < m_ActivationStatus.size();)
        {
            if (m_ActivationStatus[index].Arr.size() == 2 && SameFunctionName(m_ActivationStatus[index].Arr[0], name))
            {
                m_ActivationStatus.erase(m_ActivationStatus.begin() + index);
            }
            else
            {
                ++index;
            }
        }
    }
    return 0;
}

#endif //DLMS_IGNORE_FUNCTION_CONTROL
