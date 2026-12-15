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

#include "../include/GXDLMSCosemCodec.h"
#include "../include/GXDLMSClient.h"

int CGXDLMSCosemCodec::MethodRequest(CGXDLMSClient* client, CGXDLMSObject* object,
    int index, CGXDLMSVariant& parameters, std::vector<CGXByteBuffer>& reply)
{
    if (client == NULL || object == NULL || index < 1 || index > object->GetMethodCount())
    {
        return DLMS_ERROR_CODE_INVALID_PARAMETER;
    }
    return client->Method(object, index, parameters, parameters.vt, reply);
}

bool CGXDLMSCosemCodec::IsResetParameter(const CGXDLMSVariant& value)
{
    switch (value.vt)
    {
    case DLMS_DATA_TYPE_INT8:
        return value.cVal == 0;
    case DLMS_DATA_TYPE_UINT8:
        return value.bVal == 0;
    case DLMS_DATA_TYPE_INT16:
        return value.iVal == 0;
    case DLMS_DATA_TYPE_UINT16:
        return value.uiVal == 0;
    case DLMS_DATA_TYPE_INT32:
        return value.lVal == 0;
    default:
        return false;
    }
}

int CGXDLMSCosemCodec::Decode(const char* hex, CGXDLMSVariant& value)
{
    if (hex == NULL)
    {
        return DLMS_ERROR_CODE_INVALID_PARAMETER;
    }
    CGXByteBuffer data;
    data.SetHexString2(hex);
    CGXDataInfo info;
    int ret = GXHelpers::GetData(NULL, data, info, value);
    if (ret == 0 && (!info.IsComplete() || data.Available() != 0))
    {
        return DLMS_ERROR_CODE_INVALID_PARAMETER;
    }
    return ret;
}

int CGXDLMSCosemCodec::Normalize(const CGXDLMSVariant& input,
    DLMS_DATA_TYPE type, CGXDLMSVariant& value)
{
    value = input;
    // Validate integer widths before the legacy variant conversion can narrow.
    if (type == DLMS_DATA_TYPE_INT8 || type == DLMS_DATA_TYPE_INT16 ||
        type == DLMS_DATA_TYPE_INT32 || type == DLMS_DATA_TYPE_UINT8 ||
        type == DLMS_DATA_TYPE_UINT16 || type == DLMS_DATA_TYPE_UINT32 ||
        type == DLMS_DATA_TYPE_ENUM)
    {
        if (value.IsNumber())
        {
            double number = value.ToDouble();
            double minimum = 0;
            double maximum = 0;
            switch (type)
            {
            case DLMS_DATA_TYPE_INT8: minimum = -128; maximum = 127; break;
            case DLMS_DATA_TYPE_INT16: minimum = -32768; maximum = 32767; break;
            case DLMS_DATA_TYPE_INT32: minimum = -2147483648.0; maximum = 2147483647.0; break;
            case DLMS_DATA_TYPE_UINT16: maximum = 65535; break;
            case DLMS_DATA_TYPE_UINT32: maximum = 4294967295.0; break;
            default: maximum = 255; break;
            }
            if (number != number || number < minimum || number > maximum)
            {
                return DLMS_ERROR_CODE_UNMATCH_TYPE;
            }
        }
    }
    if (type == DLMS_DATA_TYPE_NONE || value.vt == type)
    {
        return 0;
    }
    if (value.vt == DLMS_DATA_TYPE_NONE && type == DLMS_DATA_TYPE_ARRAY)
    {
        value.vt = type;
        return 0;
    }
    if (type == DLMS_DATA_TYPE_ARRAY || type == DLMS_DATA_TYPE_STRUCTURE ||
        type == DLMS_DATA_TYPE_OCTET_STRING || type == DLMS_DATA_TYPE_BIT_STRING)
    {
        return DLMS_ERROR_CODE_UNMATCH_TYPE;
    }
    return value.ChangeType(type);
}

int CGXDLMSCosemCodec::NormalizeStructure(const CGXDLMSVariant& input,
    const CGXDLMSVariant& schema, CGXDLMSVariant& value)
{
    if (schema.vt != DLMS_DATA_TYPE_STRUCTURE)
    {
        return Normalize(input, schema.vt, value);
    }
    if (input.vt != DLMS_DATA_TYPE_STRUCTURE || input.Arr.size() != schema.Arr.size())
    {
        return DLMS_ERROR_CODE_UNMATCH_TYPE;
    }
    CGXDLMSVariant normalized(input);
    for (unsigned int index = 0; index != normalized.Arr.size(); ++index)
    {
        CGXDLMSVariant field;
        int ret = NormalizeStructure(input.Arr[index], schema.Arr[index], field);
        if (ret != 0)
        {
            return ret;
        }
        normalized.Arr[index] = field;
    }
    value = normalized;
    return 0;
}

int CGXDLMSCosemCodec::NormalizeArray(const CGXDLMSVariant& input,
    const char* schemaHex, std::vector<CGXDLMSVariant>& value)
{
    if (input.vt != DLMS_DATA_TYPE_ARRAY)
    {
        return DLMS_ERROR_CODE_UNMATCH_TYPE;
    }
    CGXDLMSVariant schema;
    int ret = Decode(schemaHex, schema);
    if (ret != 0)
    {
        return ret;
    }
    std::vector<CGXDLMSVariant> records;
    for (unsigned int index = 0; index != input.Arr.size(); ++index)
    {
        CGXDLMSVariant record;
        if ((ret = NormalizeStructure(input.Arr[index], schema, record)) != 0)
        {
            return ret;
        }
        records.push_back(record);
    }
    value.swap(records);
    return 0;
}

int CGXDLMSCosemCodec::ReturnValue(CGXDLMSSettings& settings,
    CGXDLMSValueEventArg& e, DLMS_DATA_TYPE type, CGXDLMSVariant& value)
{
    if (type == DLMS_DATA_TYPE_ARRAY || type == DLMS_DATA_TYPE_STRUCTURE)
    {
        CGXByteBuffer data;
        int ret = GXHelpers::SetData(&settings, data, type, value);
        if (ret != 0)
        {
            return ret;
        }
        if (data.GetSize() > 65535)
        {
            return DLMS_ERROR_CODE_OUTOFMEMORY;
        }
        e.SetValue(data);
        e.SetByteArray(true);
    }
    else
    {
        e.SetByteArray(false);
        e.SetValue(value);
    }
    return 0;
}

int CGXDLMSCosemCodec::ReadAttribute(CGXDLMSSettings& settings,
    CGXDLMSObject* target, int index, CGXDLMSVariant& value)
{
    if (target == NULL)
    {
        return DLMS_ERROR_CODE_INVALID_PARAMETER;
    }
    CGXDLMSValueEventArg e(target, index);
    int ret = target->GetValue(settings, e);
    if (ret != 0)
    {
        return ret;
    }
    if (e.GetError() != 0)
    {
        return e.GetError();
    }
    if (!e.IsByteArray())
    {
        value = e.GetValue();
        return 0;
    }
    CGXByteBuffer data;
    ret = data.Set(e.GetValue().byteArr, e.GetValue().GetSize());
    if (ret != 0)
    {
        return ret;
    }
    CGXDataInfo info;
    ret = GXHelpers::GetData(&settings, data, info, value);
    if (ret == 0 && (!info.IsComplete() || data.Available() != 0))
    {
        return DLMS_ERROR_CODE_INVALID_PARAMETER;
    }
    return ret;
}
