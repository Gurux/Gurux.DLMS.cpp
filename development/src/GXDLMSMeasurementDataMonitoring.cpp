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

#include "../include/GXDLMSMeasurementDataMonitoring.h"
#include <cmath>
#include "../include/GXDLMSSettings.h"
#include "../include/GXDLMSClient.h"

#ifndef DLMS_IGNORE_MEASUREMENT_DATA_MONITORING

CGXDLMSMeasurementTriggerSource::CGXDLMSMeasurementTriggerSource() :
    m_Origin(0),
    m_Cause(0)
{
}

unsigned char CGXDLMSMeasurementTriggerSource::GetOrigin() const
{
    return m_Origin;
}

void CGXDLMSMeasurementTriggerSource::SetOrigin(unsigned char value)
{
    m_Origin = value;
}

unsigned short CGXDLMSMeasurementTriggerSource::GetCause() const
{
    return m_Cause;
}

void CGXDLMSMeasurementTriggerSource::SetCause(unsigned short value)
{
    m_Cause = value;
}

static int ToVariant(const CGXDLMSMeasurementTriggerSource& data, CGXDLMSVariant& value)
{
    value.Clear();
    value.vt = DLMS_DATA_TYPE_STRUCTURE;
    value.Arr.resize(2);
    value.Arr[0].vt = DLMS_DATA_TYPE_ENUM;
    value.Arr[0].bVal = data.GetOrigin();
    value.Arr[1] = data.GetCause();
    return 0;
}

int CGXDLMSMeasurementDataMonitoring::Assign(CGXDLMSMeasurementTriggerSource& data, const CGXDLMSVariant& value)
{
    static const DLMS_DATA_TYPE types[] = {
        DLMS_DATA_TYPE_ENUM, DLMS_DATA_TYPE_UINT16
    };
    std::vector<CGXDLMSVariant> fields;
    int ret = GetFields(value, types, sizeof(types) / sizeof(types[0]), fields);
    if (ret != 0)
    {
        return ret;
    }
    data.SetOrigin(fields[0].bVal);
    data.SetCause(fields[1].uiVal);
    return 0;
}

CGXDLMSMeasurementDataMonitoring::CGXDLMSMeasurementDataMonitoring() :
    CGXDLMSObject(DLMS_OBJECT_TYPE_MEASUREMENT_DATA_MONITORING)
{
    GXHelpers::SetLogicalName("0.0.0.0.0.0", m_LN);
    Initialize();
}

CGXDLMSMeasurementDataMonitoring::CGXDLMSMeasurementDataMonitoring(std::string ln) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_MEASUREMENT_DATA_MONITORING, ln, 0)
{
    Initialize();
}

CGXDLMSMeasurementDataMonitoring::CGXDLMSMeasurementDataMonitoring(std::string ln, unsigned short sn) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_MEASUREMENT_DATA_MONITORING, ln, sn)
{
    Initialize();
}

void CGXDLMSMeasurementDataMonitoring::Initialize()
{
    m_Scaler = 0;
    m_Unit = 0;
    m_Version = 0;
    m_WaveformDataType = DLMS_DATA_TYPE_INT16;
    m_WaveformData.Clear();
    m_WaveformData.vt = DLMS_DATA_TYPE_ARRAY;
    m_TriggerTime = (uint64_t)0;
    m_Status = (unsigned char)0;
    m_SamplingRate = (uint32_t)0;
    m_NumberOfSamplesBeforeTrigger = (uint32_t)0;
    m_NumberOfSamplesAfterTrigger = (uint32_t)0;
}

CGXDLMSVariant& CGXDLMSMeasurementDataMonitoring::GetWaveformData()
{
    return m_WaveformData;
}

int CGXDLMSMeasurementDataMonitoring::SetWaveformData(const CGXDLMSVariant& value)
{
    m_WaveformData = value;
    return 0;
}

uint64_t CGXDLMSMeasurementDataMonitoring::GetTriggerTime()
{
    return m_TriggerTime;
}

void CGXDLMSMeasurementDataMonitoring::SetTriggerTime(uint64_t value)
{
    m_TriggerTime = value;
}

CGXDLMSMeasurementTriggerSource& CGXDLMSMeasurementDataMonitoring::GetTriggerSource()
{
    return m_TriggerSource;
}

int CGXDLMSMeasurementDataMonitoring::SetTriggerSource(const CGXDLMSMeasurementTriggerSource& value)
{
    m_TriggerSource = value;
    return 0;
}

int CGXDLMSMeasurementDataMonitoring::SetTriggerSource(const CGXDLMSVariant& value)
{
    return Assign(m_TriggerSource, value);
}

unsigned char CGXDLMSMeasurementDataMonitoring::GetStatus()
{
    return m_Status;
}

void CGXDLMSMeasurementDataMonitoring::SetStatus(unsigned char value)
{
    m_Status = value;
}

uint32_t CGXDLMSMeasurementDataMonitoring::GetSamplingRate()
{
    return m_SamplingRate;
}

void CGXDLMSMeasurementDataMonitoring::SetSamplingRate(uint32_t value)
{
    m_SamplingRate = value;
}

uint32_t CGXDLMSMeasurementDataMonitoring::GetNumberOfSamplesBeforeTrigger()
{
    return m_NumberOfSamplesBeforeTrigger;
}

void CGXDLMSMeasurementDataMonitoring::SetNumberOfSamplesBeforeTrigger(uint32_t value)
{
    m_NumberOfSamplesBeforeTrigger = value;
}

uint32_t CGXDLMSMeasurementDataMonitoring::GetNumberOfSamplesAfterTrigger()
{
    return m_NumberOfSamplesAfterTrigger;
}

void CGXDLMSMeasurementDataMonitoring::SetNumberOfSamplesAfterTrigger(uint32_t value)
{
    m_NumberOfSamplesAfterTrigger = value;
}

double CGXDLMSMeasurementDataMonitoring::GetScaler()
{
    return std::pow(10.0, m_Scaler);
}

void CGXDLMSMeasurementDataMonitoring::SetScaler(double value)
{
    m_Scaler = (signed char)std::log10(value);
}

int CGXDLMSMeasurementDataMonitoring::GetUnit()
{
    return m_Unit;
}

void CGXDLMSMeasurementDataMonitoring::SetUnit(unsigned char value)
{
    m_Unit = value;
}

int CGXDLMSMeasurementDataMonitoring::SetScalerUnit(const CGXDLMSVariant& value)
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

int CGXDLMSMeasurementDataMonitoring::Reset(CGXDLMSClient* client, std::vector<CGXByteBuffer>& reply)
{
    CGXDLMSVariant parameters((char)0);
    return MethodRequest(client, 1, parameters, reply);
}

int CGXDLMSMeasurementDataMonitoring::Trigger(CGXDLMSClient* client, std::vector<CGXByteBuffer>& reply)
{
    CGXDLMSVariant parameters((char)0);
    return MethodRequest(client, 2, parameters, reply);
}

int CGXDLMSMeasurementDataMonitoring::GetAttributeCount()
{
    return 9;
}

int CGXDLMSMeasurementDataMonitoring::GetMethodCount()
{
    return 2;
}

int CGXDLMSMeasurementDataMonitoring::GetDataType(int index, DLMS_DATA_TYPE& type)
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
        type = DLMS_DATA_TYPE_COMPACT_ARRAY;
        return 0;
    case 3:
        type = DLMS_DATA_TYPE_UINT64;
        return 0;
    case 4:
        type = DLMS_DATA_TYPE_STRUCTURE;
        return 0;
    case 5:
        type = DLMS_DATA_TYPE_ENUM;
        return 0;
    case 6:
        type = DLMS_DATA_TYPE_UINT32;
        return 0;
    case 7:
        type = DLMS_DATA_TYPE_UINT32;
        return 0;
    case 8:
        type = DLMS_DATA_TYPE_UINT32;
        return 0;
    case 9:
        type = DLMS_DATA_TYPE_STRUCTURE;
        return 0;
    }
    return DLMS_ERROR_CODE_INVALID_PARAMETER;
}

void CGXDLMSMeasurementDataMonitoring::GetAttributeIndexToRead(bool all, std::vector<int>& attributes)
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

int CGXDLMSMeasurementDataMonitoring::GetValue(CGXDLMSSettings& settings, CGXDLMSValueEventArg& e)
{
    if (e.GetIndex() == 2)
    {
        CGXByteBuffer contents, data;
        int ret;
        for (std::vector<CGXDLMSVariant>::iterator it = m_WaveformData.Arr.begin();
            it != m_WaveformData.Arr.end(); ++it)
        {
            if (it->vt != m_WaveformDataType)
            {
                return DLMS_ERROR_CODE_UNMATCH_TYPE;
            }
            CGXByteBuffer sample;
            if ((ret = GXHelpers::SetData(&settings, sample, m_WaveformDataType, *it)) != 0)
            {
                return ret;
            }
            if (contents.GetSize() > 65530 - (sample.GetSize() - 1))
            {
                return DLMS_ERROR_CODE_OUTOFMEMORY;
            }
            if ((ret = contents.Set(sample.GetData() + 1, sample.GetSize() - 1)) != 0)
            {
                return ret;
            }
        }
        if ((ret = data.SetUInt8(DLMS_DATA_TYPE_COMPACT_ARRAY)) != 0 ||
            (ret = data.SetUInt8(m_WaveformDataType)) != 0 ||
            (ret = GXHelpers::SetObjectCount(contents.GetSize(), data)) != 0 ||
            (ret = data.Set(contents.GetData(), contents.GetSize())) != 0)
        {
            return ret;
        }
        e.SetValue(data);
        e.SetByteArray(true);
        return 0;
    }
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
        value = m_WaveformData;
        break;
    case 3:
        value = m_TriggerTime;
        break;
    case 4:
        ret = ToVariant(m_TriggerSource, value);
        break;
    case 5:
        value = (unsigned char)m_Status;
        value.vt = DLMS_DATA_TYPE_ENUM;
        break;
    case 6:
        value = m_SamplingRate;
        break;
    case 7:
        value = m_NumberOfSamplesBeforeTrigger;
        break;
    case 8:
        value = m_NumberOfSamplesAfterTrigger;
        break;
    case 9:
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

int CGXDLMSMeasurementDataMonitoring::SetValue(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
{
    if (e.GetIndex() == 2)
    {
        // A compact array with no samples is returned as an empty variant.
        if (e.GetValue().vt == DLMS_DATA_TYPE_NONE)
        {
            m_WaveformData.Clear();
            m_WaveformData.vt = DLMS_DATA_TYPE_ARRAY;
            return 0;
        }
        if (e.GetValue().vt != DLMS_DATA_TYPE_ARRAY)
        {
            return DLMS_ERROR_CODE_UNMATCH_TYPE;
        }
        DLMS_DATA_TYPE sampleType = e.GetValue().Arr.empty() ? m_WaveformDataType : e.GetValue().Arr[0].vt;
        for (std::vector<CGXDLMSVariant>::iterator it = e.GetValue().Arr.begin();
            it != e.GetValue().Arr.end(); ++it)
        {
            if (it->vt != sampleType)
            {
                return DLMS_ERROR_CODE_UNMATCH_TYPE;
            }
        }
        int ret = SetWaveformDataType(sampleType);
        if (ret == 0)
        {
            m_WaveformData = e.GetValue();
        }
        return ret;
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
    ret = Normalize(e.GetValue(), type, value);
    if (ret != 0)
    {
        return ret;
    }
    switch (e.GetIndex())
    {
    case 2:
        m_WaveformData = value;
        break;
    case 3:
        m_TriggerTime = (uint64_t)value.ullVal;
        break;
    case 4:
        return SetTriggerSource(value);
    case 5:
        m_Status = (unsigned char)value.bVal;
        break;
    case 6:
        m_SamplingRate = (uint32_t)value.ulVal;
        break;
    case 7:
        m_NumberOfSamplesBeforeTrigger = (uint32_t)value.ulVal;
        break;
    case 8:
        m_NumberOfSamplesAfterTrigger = (uint32_t)value.ulVal;
        break;
    case 9:
        return SetScalerUnit(value);
    }
    return 0;
}

void CGXDLMSMeasurementDataMonitoring::GetValues(std::vector<std::string>& values)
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

DLMS_DATA_TYPE CGXDLMSMeasurementDataMonitoring::GetWaveformDataType()
{
    return m_WaveformDataType;
}

int CGXDLMSMeasurementDataMonitoring::SetWaveformDataType(DLMS_DATA_TYPE value)
{
    switch (value)
    {
    case DLMS_DATA_TYPE_INT8:
    case DLMS_DATA_TYPE_UINT8:
    case DLMS_DATA_TYPE_INT16:
    case DLMS_DATA_TYPE_UINT16:
    case DLMS_DATA_TYPE_INT32:
    case DLMS_DATA_TYPE_UINT32:
    case DLMS_DATA_TYPE_INT64:
    case DLMS_DATA_TYPE_UINT64:
    case DLMS_DATA_TYPE_FLOAT32:
    case DLMS_DATA_TYPE_FLOAT64:
        m_WaveformDataType = value;
        return 0;
    default:
        return DLMS_ERROR_CODE_INVALID_PARAMETER;
    }
}

bool CGXDLMSMeasurementDataMonitoring::ResetCapture()
{
    return false;
}

bool CGXDLMSMeasurementDataMonitoring::TriggerCapture()
{
    return false;
}

int CGXDLMSMeasurementDataMonitoring::Invoke(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
{
    if ((e.GetIndex() == 1 && ResetCapture()) ||
        (e.GetIndex() == 2 && m_NumberOfSamplesBeforeTrigger != 0 &&
            m_NumberOfSamplesAfterTrigger != 0 && TriggerCapture()))
    {
        return 0;
    }
    e.SetError(DLMS_ERROR_CODE_READ_WRITE_DENIED);
    return 0;
}

#endif //DLMS_IGNORE_MEASUREMENT_DATA_MONITORING
