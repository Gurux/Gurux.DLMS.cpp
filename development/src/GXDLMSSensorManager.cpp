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

#include "../include/GXDLMSSensorManager.h"
#include "../include/GXDLMSCosemCodec.h"
#include "../include/GXDLMSClient.h"

#ifndef DLMS_IGNORE_SENSOR_MANAGER

CGXDLMSSensorManager::CGXDLMSSensorManager() :
    CGXDLMSObject(DLMS_OBJECT_TYPE_SENSOR_MANAGER)
{
    GXHelpers::SetLogicalName("0.0.0.0.0.0", m_LN);
    Initialize();
}

CGXDLMSSensorManager::CGXDLMSSensorManager(std::string ln) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_SENSOR_MANAGER, ln, 0)
{
    Initialize();
}

CGXDLMSSensorManager::CGXDLMSSensorManager(std::string ln, unsigned short sn) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_SENSOR_MANAGER, ln, sn)
{
    Initialize();
}

void CGXDLMSSensorManager::Initialize()
{
    CGXDLMSVariant value;
    int ret;
    m_Version = 0;
    m_SerialNumber.Clear();
    m_MetrologicalIdentification.Clear();
    m_OutputType = (DLMS_SENSOR_OUTPUT_TYPE)0;
    m_AdjustmentMethod.Clear();
    m_SealingMethod = (DLMS_SENSOR_SEALING_METHOD)0;
    m_RawValue.Clear();
    value.Clear();
    ret = CGXDLMSCosemCodec::Decode("02020F001600", value);
    if (ret == 0)
    {
        m_ScalerUnit = value;
    }
    m_Status.Clear();
    value.Clear();
    ret = CGXDLMSCosemCodec::Decode("1907D00101FF00000000000000", value);
    if (ret == 0)
    {
        m_CaptureTime = value;
    }
    m_RawValueThresholds.clear();
    m_RawValueActions.clear();
    value.Clear();
    ret = CGXDLMSCosemCodec::Decode("020312000009060000000000000F00", value);
    if (ret == 0)
    {
        m_ProcessedValue = value;
    }
    m_ProcessedValueThresholds.clear();
    m_ProcessedValueActions.clear();
}

CGXByteBuffer& CGXDLMSSensorManager::GetSerialNumber()
{
    return m_SerialNumber;
}

int CGXDLMSSensorManager::SetSerialNumber(const CGXByteBuffer& value)
{
    CGXByteBuffer copy;
    int ret = copy.Set(const_cast<CGXByteBuffer&>(value).GetData(), const_cast<CGXByteBuffer&>(value).GetSize());
    if (ret == 0)
    {
        m_SerialNumber = copy;
    }
    return ret;
}

CGXByteBuffer& CGXDLMSSensorManager::GetMetrologicalIdentification()
{
    return m_MetrologicalIdentification;
}

int CGXDLMSSensorManager::SetMetrologicalIdentification(const CGXByteBuffer& value)
{
    CGXByteBuffer copy;
    int ret = copy.Set(const_cast<CGXByteBuffer&>(value).GetData(), const_cast<CGXByteBuffer&>(value).GetSize());
    if (ret == 0)
    {
        m_MetrologicalIdentification = copy;
    }
    return ret;
}

DLMS_SENSOR_OUTPUT_TYPE CGXDLMSSensorManager::GetOutputType()
{
    return m_OutputType;
}

void CGXDLMSSensorManager::SetOutputType(DLMS_SENSOR_OUTPUT_TYPE value)
{
    m_OutputType = value;
}

CGXByteBuffer& CGXDLMSSensorManager::GetAdjustmentMethod()
{
    return m_AdjustmentMethod;
}

int CGXDLMSSensorManager::SetAdjustmentMethod(const CGXByteBuffer& value)
{
    CGXByteBuffer copy;
    int ret = copy.Set(const_cast<CGXByteBuffer&>(value).GetData(), const_cast<CGXByteBuffer&>(value).GetSize());
    if (ret == 0)
    {
        m_AdjustmentMethod = copy;
    }
    return ret;
}

DLMS_SENSOR_SEALING_METHOD CGXDLMSSensorManager::GetSealingMethod()
{
    return m_SealingMethod;
}

void CGXDLMSSensorManager::SetSealingMethod(DLMS_SENSOR_SEALING_METHOD value)
{
    m_SealingMethod = value;
}

CGXDLMSVariant& CGXDLMSSensorManager::GetRawValue()
{
    return m_RawValue;
}

int CGXDLMSSensorManager::SetRawValue(const CGXDLMSVariant& value)
{
    m_RawValue = value;
    return 0;
}

CGXDLMSVariant& CGXDLMSSensorManager::GetScalerUnit()
{
    return m_ScalerUnit;
}

int CGXDLMSSensorManager::SetScalerUnit(const CGXDLMSVariant& value)
{
    CGXDLMSVariant normalized;
    int ret = CGXDLMSCosemCodec::NormalizeStructure(value, m_ScalerUnit, normalized);
    if (ret == 0)
    {
        m_ScalerUnit = normalized;
    }
    return ret;
}

CGXDLMSVariant& CGXDLMSSensorManager::GetStatus()
{
    return m_Status;
}

int CGXDLMSSensorManager::SetStatus(const CGXDLMSVariant& value)
{
    m_Status = value;
    return 0;
}

CGXDLMSVariant& CGXDLMSSensorManager::GetCaptureTime()
{
    return m_CaptureTime;
}

int CGXDLMSSensorManager::SetCaptureTime(const CGXDLMSVariant& value)
{
    m_CaptureTime = value;
    return 0;
}

std::vector<CGXDLMSVariant>& CGXDLMSSensorManager::GetRawValueThresholds()
{
    return m_RawValueThresholds;
}

int CGXDLMSSensorManager::SetRawValueThresholds(const std::vector<CGXDLMSVariant>& value)
{
    m_RawValueThresholds = value;
    return 0;
}

std::vector<CGXDLMSVariant>& CGXDLMSSensorManager::GetRawValueActions()
{
    return m_RawValueActions;
}

int CGXDLMSSensorManager::SetRawValueActions(const std::vector<CGXDLMSVariant>& value)
{
    m_RawValueActions = value;
    return 0;
}

CGXDLMSVariant& CGXDLMSSensorManager::GetProcessedValue()
{
    return m_ProcessedValue;
}

int CGXDLMSSensorManager::SetProcessedValue(const CGXDLMSVariant& value)
{
    CGXDLMSVariant normalized;
    int ret = CGXDLMSCosemCodec::NormalizeStructure(value, m_ProcessedValue, normalized);
    if (ret == 0)
    {
        m_ProcessedValue = normalized;
    }
    return ret;
}

std::vector<CGXDLMSVariant>& CGXDLMSSensorManager::GetProcessedValueThresholds()
{
    return m_ProcessedValueThresholds;
}

int CGXDLMSSensorManager::SetProcessedValueThresholds(const std::vector<CGXDLMSVariant>& value)
{
    m_ProcessedValueThresholds = value;
    return 0;
}

std::vector<CGXDLMSVariant>& CGXDLMSSensorManager::GetProcessedValueActions()
{
    return m_ProcessedValueActions;
}

int CGXDLMSSensorManager::SetProcessedValueActions(const std::vector<CGXDLMSVariant>& value)
{
    m_ProcessedValueActions = value;
    return 0;
}

int CGXDLMSSensorManager::Reset(CGXDLMSClient* client, std::vector<CGXByteBuffer>& reply)
{
    CGXDLMSVariant parameters((char)0);
    return CGXDLMSCosemCodec::MethodRequest(client, this, 1, parameters, reply);
}

int CGXDLMSSensorManager::GetAttributeCount()
{
    return 15;
}

int CGXDLMSSensorManager::GetMethodCount()
{
    return 1;
}

int CGXDLMSSensorManager::GetDataType(int index, DLMS_DATA_TYPE& type)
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
        type = DLMS_DATA_TYPE_OCTET_STRING;
        return 0;
    case 3:
        type = DLMS_DATA_TYPE_OCTET_STRING;
        return 0;
    case 4:
        type = DLMS_DATA_TYPE_ENUM;
        return 0;
    case 5:
        type = DLMS_DATA_TYPE_OCTET_STRING;
        return 0;
    case 6:
        type = DLMS_DATA_TYPE_ENUM;
        return 0;
    case 7:
        type = m_RawValue.vt;
        return 0;
    case 8:
        type = DLMS_DATA_TYPE_STRUCTURE;
        return 0;
    case 9:
        type = m_Status.vt;
        return 0;
    case 10:
        type = DLMS_DATA_TYPE_DATETIME;
        return 0;
    case 11:
        type = DLMS_DATA_TYPE_ARRAY;
        return 0;
    case 12:
        type = DLMS_DATA_TYPE_ARRAY;
        return 0;
    case 13:
        type = DLMS_DATA_TYPE_STRUCTURE;
        return 0;
    case 14:
        type = DLMS_DATA_TYPE_ARRAY;
        return 0;
    case 15:
        type = DLMS_DATA_TYPE_ARRAY;
        return 0;
    }
    return DLMS_ERROR_CODE_INVALID_PARAMETER;
}

void CGXDLMSSensorManager::GetAttributeIndexToRead(bool all, std::vector<int>& attributes)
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

int CGXDLMSSensorManager::GetValue(CGXDLMSSettings& settings, CGXDLMSValueEventArg& e)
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
        value = m_SerialNumber;
        break;
    case 3:
        value = m_MetrologicalIdentification;
        break;
    case 4:
        value = (unsigned char)m_OutputType;
        value.vt = DLMS_DATA_TYPE_ENUM;
        break;
    case 5:
        value = m_AdjustmentMethod;
        break;
    case 6:
        value = (unsigned char)m_SealingMethod;
        value.vt = DLMS_DATA_TYPE_ENUM;
        break;
    case 7:
        value = m_RawValue;
        break;
    case 8:
        value = m_ScalerUnit;
        break;
    case 9:
        value = m_Status;
        break;
    case 10:
        value = m_CaptureTime;
        break;
    case 11:
        value.vt = DLMS_DATA_TYPE_ARRAY;
        value.Arr = m_RawValueThresholds;
        break;
    case 12:
        value.vt = DLMS_DATA_TYPE_ARRAY;
        value.Arr = m_RawValueActions;
        break;
    case 13:
        value = m_ProcessedValue;
        break;
    case 14:
        value.vt = DLMS_DATA_TYPE_ARRAY;
        value.Arr = m_ProcessedValueThresholds;
        break;
    case 15:
        value.vt = DLMS_DATA_TYPE_ARRAY;
        value.Arr = m_ProcessedValueActions;
        break;
    }
    if (ret != 0)
    {
        return ret;
    }
    return CGXDLMSCosemCodec::ReturnValue(settings, e, type, value);
}

int CGXDLMSSensorManager::SetValue(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
{
    if (e.GetIndex() == 7)
    {
        m_RawValue = e.GetValue();
        return 0;
    }
    if (e.GetIndex() == 9)
    {
        m_Status = e.GetValue();
        return 0;
    }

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
        m_SerialNumber.Clear();
        if ((ret = m_SerialNumber.Set(value.byteArr, value.GetSize())) != 0)
        {
            return ret;
        }
        break;
    case 3:
        m_MetrologicalIdentification.Clear();
        if ((ret = m_MetrologicalIdentification.Set(value.byteArr, value.GetSize())) != 0)
        {
            return ret;
        }
        break;
    case 4:
        m_OutputType = (DLMS_SENSOR_OUTPUT_TYPE)value.bVal;
        break;
    case 5:
        m_AdjustmentMethod.Clear();
        if ((ret = m_AdjustmentMethod.Set(value.byteArr, value.GetSize())) != 0)
        {
            return ret;
        }
        break;
    case 6:
        m_SealingMethod = (DLMS_SENSOR_SEALING_METHOD)value.bVal;
        break;
    case 7:
        m_RawValue = value;
        break;
    case 8:
        if ((ret = CGXDLMSCosemCodec::NormalizeStructure(value, m_ScalerUnit, value)) != 0)
        {
            return ret;
        }
        m_ScalerUnit = value;
        break;
    case 9:
        m_Status = value;
        break;
    case 10:
        m_CaptureTime = value;
        break;
    case 11:
        m_RawValueThresholds = value.Arr;
        break;
    case 12:
        m_RawValueActions = value.Arr;
        break;
    case 13:
        if ((ret = CGXDLMSCosemCodec::NormalizeStructure(value, m_ProcessedValue, value)) != 0)
        {
            return ret;
        }
        m_ProcessedValue = value;
        break;
    case 14:
        m_ProcessedValueThresholds = value.Arr;
        break;
    case 15:
        m_ProcessedValueActions = value.Arr;
        break;
    }
    return 0;
}

void CGXDLMSSensorManager::GetValues(std::vector<std::string>& values)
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

CGXDLMSVariant& CGXDLMSSensorManager::GetDefaultRawValue()
{
    return m_DefaultRawValue;
}

void CGXDLMSSensorManager::SetDefaultRawValue(const CGXDLMSVariant& value)
{
    m_DefaultRawValue = value;
}

int CGXDLMSSensorManager::Invoke(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
{
    if (e.GetIndex() != 1 || GetMethodCount() == 0)
    {
        e.SetError(DLMS_ERROR_CODE_READ_WRITE_DENIED);
        return 0;
    }
    m_RawValue = m_DefaultRawValue;
    CGXDateTime timestamp = CGXDateTime::Now();
    m_CaptureTime = timestamp;
    return 0;
}

#endif //DLMS_IGNORE_SENSOR_MANAGER
