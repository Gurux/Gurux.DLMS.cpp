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

#include "../include/GXDLMSG3PlcHybrid6LoWPANAdaptationLayerSetup.h"
#include "../include/GXDLMSSettings.h"
#include "../include/GXDLMSClient.h"

#ifndef DLMS_IGNORE_G3_PLC_HYBRID_6LOWPAN_ADAPTATION_LAYER_SETUP

static const DLMS_DATA_TYPE RoutingFields[] = {
    DLMS_DATA_TYPE_UINT16, DLMS_DATA_TYPE_UINT16, DLMS_DATA_TYPE_UINT16,
    DLMS_DATA_TYPE_UINT8, DLMS_DATA_TYPE_UINT8, DLMS_DATA_TYPE_UINT16,
    DLMS_DATA_TYPE_ENUM, DLMS_DATA_TYPE_BOOLEAN
};

static const DLMS_DATA_TYPE BlacklistFields[] = {
    DLMS_DATA_TYPE_UINT16, DLMS_DATA_TYPE_UINT16, DLMS_DATA_TYPE_ENUM
};

static const DLMS_DATA_TYPE ConfigurationFields[] = {
    DLMS_DATA_TYPE_UINT8, DLMS_DATA_TYPE_UINT8, DLMS_DATA_TYPE_UINT8,
    DLMS_DATA_TYPE_UINT8
};

CGXDLMSG3PlcHybrid6LoWPANAdaptationLayerSetup::CGXDLMSG3PlcHybrid6LoWPANAdaptationLayerSetup() :
    CGXDLMSObject(DLMS_OBJECT_TYPE_G3_PLC_HYBRID_6LOWPAN_ADAPTATION_LAYER_SETUP)
{
    GXHelpers::SetLogicalName("0.0.29.5.0.255", m_LN);
    Initialize();
}

CGXDLMSG3PlcHybrid6LoWPANAdaptationLayerSetup::CGXDLMSG3PlcHybrid6LoWPANAdaptationLayerSetup(std::string ln) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_G3_PLC_HYBRID_6LOWPAN_ADAPTATION_LAYER_SETUP, ln, 0)
{
    Initialize();
}

CGXDLMSG3PlcHybrid6LoWPANAdaptationLayerSetup::CGXDLMSG3PlcHybrid6LoWPANAdaptationLayerSetup(std::string ln, unsigned short sn) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_G3_PLC_HYBRID_6LOWPAN_ADAPTATION_LAYER_SETUP, ln, sn)
{
    Initialize();
}

void CGXDLMSG3PlcHybrid6LoWPANAdaptationLayerSetup::Initialize()
{
    m_Version = 1;
    m_AdpRoutingTable.clear();
    m_AdpBlacklistTable.clear();
    m_AdpLowLqiValueRf = (unsigned char)75;
    m_AdpHighLqiValueRf = (unsigned char)150;
    m_AdpRoutingConfigurationRf.clear();
    m_AdpUseBackupMedia = (bool)1;
    m_AdpWeakLqiValueRf = (unsigned char)85;
    m_AdpTrickleLqiThresholdLowRf = (unsigned char)85;
    m_AdpDelayLowLqiRf = (unsigned short)1500;
    m_AdpDelayHighLqiRf = (unsigned short)300;
    m_AdpRreqJitterLowLqiRf = (unsigned char)60;
    m_AdpRreqJitterHighLqiRf = (unsigned char)180;
    m_AdpClusterTrickleIRf = (unsigned short)0;
    m_AdpClusterTrickleKRf = (unsigned char)3;
    m_AdpClusterMinLqiRf = (unsigned char)90;
    m_AdpLastGasp = (bool)0;
    m_AdpProbingInterval = (unsigned char)0;
    m_AdpTrickleLqiThresholdHighRf = (unsigned char)95;
}

std::vector<CGXDLMSVariant>& CGXDLMSG3PlcHybrid6LoWPANAdaptationLayerSetup::GetAdpRoutingTable()
{
    return m_AdpRoutingTable;
}

int CGXDLMSG3PlcHybrid6LoWPANAdaptationLayerSetup::SetAdpRoutingTable(const std::vector<CGXDLMSVariant>& value)
{
    CGXDLMSVariant records;
    records.vt = DLMS_DATA_TYPE_ARRAY;
    records.Arr = value;
    return GetRows(records, RoutingFields, m_Version == 0 ? 7 : 8, m_AdpRoutingTable);
}

std::vector<CGXDLMSVariant>& CGXDLMSG3PlcHybrid6LoWPANAdaptationLayerSetup::GetAdpBlacklistTable()
{
    return m_AdpBlacklistTable;
}

int CGXDLMSG3PlcHybrid6LoWPANAdaptationLayerSetup::SetAdpBlacklistTable(const std::vector<CGXDLMSVariant>& value)
{
    CGXDLMSVariant records;
    records.vt = DLMS_DATA_TYPE_ARRAY;
    records.Arr = value;
    return GetRows(records, BlacklistFields, 3, m_AdpBlacklistTable);
}

unsigned char CGXDLMSG3PlcHybrid6LoWPANAdaptationLayerSetup::GetAdpLowLqiValueRf()
{
    return m_AdpLowLqiValueRf;
}

void CGXDLMSG3PlcHybrid6LoWPANAdaptationLayerSetup::SetAdpLowLqiValueRf(unsigned char value)
{
    m_AdpLowLqiValueRf = value;
}

unsigned char CGXDLMSG3PlcHybrid6LoWPANAdaptationLayerSetup::GetAdpHighLqiValueRf()
{
    return m_AdpHighLqiValueRf;
}

void CGXDLMSG3PlcHybrid6LoWPANAdaptationLayerSetup::SetAdpHighLqiValueRf(unsigned char value)
{
    m_AdpHighLqiValueRf = value;
}

std::vector<CGXDLMSVariant>& CGXDLMSG3PlcHybrid6LoWPANAdaptationLayerSetup::GetAdpRoutingConfigurationRf()
{
    return m_AdpRoutingConfigurationRf;
}

int CGXDLMSG3PlcHybrid6LoWPANAdaptationLayerSetup::SetAdpRoutingConfigurationRf(const std::vector<CGXDLMSVariant>& value)
{
    CGXDLMSVariant records;
    records.vt = DLMS_DATA_TYPE_ARRAY;
    records.Arr = value;
    return GetRows(records, ConfigurationFields, 4, m_AdpRoutingConfigurationRf);
}

bool CGXDLMSG3PlcHybrid6LoWPANAdaptationLayerSetup::GetAdpUseBackupMedia()
{
    return m_AdpUseBackupMedia;
}

void CGXDLMSG3PlcHybrid6LoWPANAdaptationLayerSetup::SetAdpUseBackupMedia(bool value)
{
    m_AdpUseBackupMedia = value;
}

unsigned char CGXDLMSG3PlcHybrid6LoWPANAdaptationLayerSetup::GetAdpWeakLqiValueRf()
{
    return m_AdpWeakLqiValueRf;
}

void CGXDLMSG3PlcHybrid6LoWPANAdaptationLayerSetup::SetAdpWeakLqiValueRf(unsigned char value)
{
    m_AdpWeakLqiValueRf = value;
}

unsigned char CGXDLMSG3PlcHybrid6LoWPANAdaptationLayerSetup::GetAdpTrickleLqiThresholdLowRf()
{
    return m_AdpTrickleLqiThresholdLowRf;
}

void CGXDLMSG3PlcHybrid6LoWPANAdaptationLayerSetup::SetAdpTrickleLqiThresholdLowRf(unsigned char value)
{
    m_AdpTrickleLqiThresholdLowRf = value;
}

unsigned short CGXDLMSG3PlcHybrid6LoWPANAdaptationLayerSetup::GetAdpDelayLowLqiRf()
{
    return m_AdpDelayLowLqiRf;
}

void CGXDLMSG3PlcHybrid6LoWPANAdaptationLayerSetup::SetAdpDelayLowLqiRf(unsigned short value)
{
    m_AdpDelayLowLqiRf = value;
}

unsigned short CGXDLMSG3PlcHybrid6LoWPANAdaptationLayerSetup::GetAdpDelayHighLqiRf()
{
    return m_AdpDelayHighLqiRf;
}

void CGXDLMSG3PlcHybrid6LoWPANAdaptationLayerSetup::SetAdpDelayHighLqiRf(unsigned short value)
{
    m_AdpDelayHighLqiRf = value;
}

unsigned char CGXDLMSG3PlcHybrid6LoWPANAdaptationLayerSetup::GetAdpRreqJitterLowLqiRf()
{
    return m_AdpRreqJitterLowLqiRf;
}

void CGXDLMSG3PlcHybrid6LoWPANAdaptationLayerSetup::SetAdpRreqJitterLowLqiRf(unsigned char value)
{
    m_AdpRreqJitterLowLqiRf = value;
}

unsigned char CGXDLMSG3PlcHybrid6LoWPANAdaptationLayerSetup::GetAdpRreqJitterHighLqiRf()
{
    return m_AdpRreqJitterHighLqiRf;
}

void CGXDLMSG3PlcHybrid6LoWPANAdaptationLayerSetup::SetAdpRreqJitterHighLqiRf(unsigned char value)
{
    m_AdpRreqJitterHighLqiRf = value;
}

unsigned short CGXDLMSG3PlcHybrid6LoWPANAdaptationLayerSetup::GetAdpClusterTrickleIRf()
{
    return m_AdpClusterTrickleIRf;
}

void CGXDLMSG3PlcHybrid6LoWPANAdaptationLayerSetup::SetAdpClusterTrickleIRf(unsigned short value)
{
    m_AdpClusterTrickleIRf = value;
}

unsigned char CGXDLMSG3PlcHybrid6LoWPANAdaptationLayerSetup::GetAdpClusterTrickleKRf()
{
    return m_AdpClusterTrickleKRf;
}

void CGXDLMSG3PlcHybrid6LoWPANAdaptationLayerSetup::SetAdpClusterTrickleKRf(unsigned char value)
{
    m_AdpClusterTrickleKRf = value;
}

unsigned char CGXDLMSG3PlcHybrid6LoWPANAdaptationLayerSetup::GetAdpClusterMinLqiRf()
{
    return m_AdpClusterMinLqiRf;
}

void CGXDLMSG3PlcHybrid6LoWPANAdaptationLayerSetup::SetAdpClusterMinLqiRf(unsigned char value)
{
    m_AdpClusterMinLqiRf = value;
}

bool CGXDLMSG3PlcHybrid6LoWPANAdaptationLayerSetup::GetAdpLastGasp()
{
    return m_AdpLastGasp;
}

void CGXDLMSG3PlcHybrid6LoWPANAdaptationLayerSetup::SetAdpLastGasp(bool value)
{
    m_AdpLastGasp = value;
}

unsigned char CGXDLMSG3PlcHybrid6LoWPANAdaptationLayerSetup::GetAdpProbingInterval()
{
    return m_AdpProbingInterval;
}

void CGXDLMSG3PlcHybrid6LoWPANAdaptationLayerSetup::SetAdpProbingInterval(unsigned char value)
{
    m_AdpProbingInterval = value;
}

unsigned char CGXDLMSG3PlcHybrid6LoWPANAdaptationLayerSetup::GetAdpTrickleLqiThresholdHighRf()
{
    return m_AdpTrickleLqiThresholdHighRf;
}

void CGXDLMSG3PlcHybrid6LoWPANAdaptationLayerSetup::SetAdpTrickleLqiThresholdHighRf(unsigned char value)
{
    m_AdpTrickleLqiThresholdHighRf = value;
}

int CGXDLMSG3PlcHybrid6LoWPANAdaptationLayerSetup::GetAttributeCount()
{
    switch (m_Version)
    {
    case 0:
    {
        return 7;
    }
    case 1:
    default:
    {
        return 19;
    }
    }
}

int CGXDLMSG3PlcHybrid6LoWPANAdaptationLayerSetup::GetMethodCount()
{
    return 0;
}

int CGXDLMSG3PlcHybrid6LoWPANAdaptationLayerSetup::GetDataType(int index, DLMS_DATA_TYPE& type)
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
    case 4:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 5:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 6:
        type = DLMS_DATA_TYPE_ARRAY;
        return 0;
    case 7:
        type = DLMS_DATA_TYPE_BOOLEAN;
        return 0;
    case 8:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 9:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 10:
        type = DLMS_DATA_TYPE_UINT16;
        return 0;
    case 11:
        type = DLMS_DATA_TYPE_UINT16;
        return 0;
    case 12:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 13:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 14:
        type = DLMS_DATA_TYPE_UINT16;
        return 0;
    case 15:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 16:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 17:
        type = DLMS_DATA_TYPE_BOOLEAN;
        return 0;
    case 18:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 19:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    }
    return DLMS_ERROR_CODE_INVALID_PARAMETER;
}

void CGXDLMSG3PlcHybrid6LoWPANAdaptationLayerSetup::GetAttributeIndexToRead(bool all, std::vector<int>& attributes)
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

int CGXDLMSG3PlcHybrid6LoWPANAdaptationLayerSetup::GetValue(CGXDLMSSettings& settings, CGXDLMSValueEventArg& e)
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
        value.Arr = m_AdpRoutingTable;
        // Project stored records to the selected interface-class version.
        for (unsigned int index = 0; index != value.Arr.size(); ++index)
        {
            CGXDLMSVariant& row = value.Arr[index];
            if (row.vt == DLMS_DATA_TYPE_STRUCTURE && row.Arr.size() == 8 && m_Version == 0)
            {
                row.Arr.resize(7);
            }
            else if (row.vt == DLMS_DATA_TYPE_STRUCTURE && row.Arr.size() == 7 && m_Version != 0)
            {
                row.Arr.push_back(CGXDLMSVariant((bool)0));
            }
        }
        ret = GetRows(value, RoutingFields, m_Version == 0 ? 7 : 8, value.Arr);
        break;
    case 3:
        value.vt = DLMS_DATA_TYPE_ARRAY;
        value.Arr = m_AdpBlacklistTable;
        ret = GetRows(value, BlacklistFields, 3, value.Arr);
        break;
    case 4:
        value = m_AdpLowLqiValueRf;
        break;
    case 5:
        value = m_AdpHighLqiValueRf;
        break;
    case 6:
        value.vt = DLMS_DATA_TYPE_ARRAY;
        value.Arr = m_AdpRoutingConfigurationRf;
        ret = GetRows(value, ConfigurationFields, 4, value.Arr);
        break;
    case 7:
        value = m_AdpUseBackupMedia;
        break;
    case 8:
        value = m_AdpWeakLqiValueRf;
        break;
    case 9:
        value = m_AdpTrickleLqiThresholdLowRf;
        break;
    case 10:
        value = m_AdpDelayLowLqiRf;
        break;
    case 11:
        value = m_AdpDelayHighLqiRf;
        break;
    case 12:
        value = m_AdpRreqJitterLowLqiRf;
        break;
    case 13:
        value = m_AdpRreqJitterHighLqiRf;
        break;
    case 14:
        value = m_AdpClusterTrickleIRf;
        break;
    case 15:
        value = m_AdpClusterTrickleKRf;
        break;
    case 16:
        value = m_AdpClusterMinLqiRf;
        break;
    case 17:
        value = m_AdpLastGasp;
        break;
    case 18:
        value = m_AdpProbingInterval;
        break;
    case 19:
        value = m_AdpTrickleLqiThresholdHighRf;
        break;
    }
    if (ret != 0)
    {
        return ret;
    }
    return e.SetTypedValue(settings, type, value);
}

int CGXDLMSG3PlcHybrid6LoWPANAdaptationLayerSetup::SetValue(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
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
        return SetAdpRoutingTable(value.Arr);
    case 3:
        return SetAdpBlacklistTable(value.Arr);
    case 4:
        m_AdpLowLqiValueRf = (unsigned char)value.bVal;
        break;
    case 5:
        m_AdpHighLqiValueRf = (unsigned char)value.bVal;
        break;
    case 6:
        return SetAdpRoutingConfigurationRf(value.Arr);
    case 7:
        m_AdpUseBackupMedia = (bool)value.boolVal;
        break;
    case 8:
        m_AdpWeakLqiValueRf = (unsigned char)value.bVal;
        break;
    case 9:
        m_AdpTrickleLqiThresholdLowRf = (unsigned char)value.bVal;
        break;
    case 10:
        m_AdpDelayLowLqiRf = (unsigned short)value.uiVal;
        break;
    case 11:
        m_AdpDelayHighLqiRf = (unsigned short)value.uiVal;
        break;
    case 12:
        m_AdpRreqJitterLowLqiRf = (unsigned char)value.bVal;
        break;
    case 13:
        m_AdpRreqJitterHighLqiRf = (unsigned char)value.bVal;
        break;
    case 14:
        m_AdpClusterTrickleIRf = (unsigned short)value.uiVal;
        break;
    case 15:
        m_AdpClusterTrickleKRf = (unsigned char)value.bVal;
        break;
    case 16:
        m_AdpClusterMinLqiRf = (unsigned char)value.bVal;
        break;
    case 17:
        m_AdpLastGasp = (bool)value.boolVal;
        break;
    case 18:
        m_AdpProbingInterval = (unsigned char)value.bVal;
        break;
    case 19:
        m_AdpTrickleLqiThresholdHighRf = (unsigned char)value.bVal;
        break;
    }
    return 0;
}

void CGXDLMSG3PlcHybrid6LoWPANAdaptationLayerSetup::GetValues(std::vector<std::string>& values)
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

int CGXDLMSG3PlcHybrid6LoWPANAdaptationLayerSetup::Invoke(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
{
    e.SetError(DLMS_ERROR_CODE_READ_WRITE_DENIED);
    return 0;
}

#endif //DLMS_IGNORE_G3_PLC_HYBRID_6LOWPAN_ADAPTATION_LAYER_SETUP
