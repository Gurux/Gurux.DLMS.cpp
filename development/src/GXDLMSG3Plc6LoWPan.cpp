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

#include "../include/GXDLMSG3Plc6LoWPan.h"
#include "../include/GXDLMSSettings.h"
#include "../include/GXDLMSClient.h"

#ifndef DLMS_IGNORE_G3_PLC_6LO_WPAN

void CGXDLMSG3Plc6LoWPan::InitVersion4()
{
    m_DelayLowLqi = CGXDLMSVariant((unsigned short)0);
    m_DelayLowLqi.vt = DLMS_DATA_TYPE_UINT16;
    m_DelayHighLqi = CGXDLMSVariant((unsigned short)0);
    m_DelayHighLqi.vt = DLMS_DATA_TYPE_UINT16;
    m_RreqJitterLowLqi = CGXDLMSVariant((unsigned char)52);
    m_RreqJitterLowLqi.vt = DLMS_DATA_TYPE_UINT8;
    m_RreqJitterHighLqi = CGXDLMSVariant((unsigned char)120);
    m_RreqJitterHighLqi.vt = DLMS_DATA_TYPE_UINT8;
    m_TrickleDataEnabled = CGXDLMSVariant((bool)0);
    m_TrickleDataEnabled.vt = DLMS_DATA_TYPE_BOOLEAN;
    m_TrickleLqiThresholdLow = CGXDLMSVariant((unsigned char)80);
    m_TrickleLqiThresholdLow.vt = DLMS_DATA_TYPE_UINT8;
    m_TrickleStep = CGXDLMSVariant((unsigned char)1);
    m_TrickleStep.vt = DLMS_DATA_TYPE_UINT8;
    m_TrickleImin = CGXDLMSVariant((unsigned short)1200);
    m_TrickleImin.vt = DLMS_DATA_TYPE_UINT16;
    m_TrickleMaxKi = CGXDLMSVariant((unsigned char)3);
    m_TrickleMaxKi.vt = DLMS_DATA_TYPE_UINT8;
    m_TrickleAdaptiveImin = CGXDLMSVariant((bool)1);
    m_TrickleAdaptiveImin.vt = DLMS_DATA_TYPE_BOOLEAN;
    m_TrickleAdaptiveKi = CGXDLMSVariant((bool)0);
    m_TrickleAdaptiveKi.vt = DLMS_DATA_TYPE_BOOLEAN;
    m_ClusterTrickleEnabled = CGXDLMSVariant((bool)0);
    m_ClusterTrickleEnabled.vt = DLMS_DATA_TYPE_BOOLEAN;
    m_ClusterMinLqi = CGXDLMSVariant((unsigned char)90);
    m_ClusterMinLqi.vt = DLMS_DATA_TYPE_UINT8;
    m_ClusterTrickleK = CGXDLMSVariant((unsigned char)3);
    m_ClusterTrickleK.vt = DLMS_DATA_TYPE_UINT8;
    m_ClusterRreqRouteCostDeviation = CGXDLMSVariant((unsigned char)4);
    m_ClusterRreqRouteCostDeviation.vt = DLMS_DATA_TYPE_UINT8;
    m_ClusterTrickleI = CGXDLMSVariant((unsigned short)0);
    m_ClusterTrickleI.vt = DLMS_DATA_TYPE_UINT16;
    m_TrickleLqiThresholdHigh = CGXDLMSVariant((unsigned char)90);
    m_TrickleLqiThresholdHigh.vt = DLMS_DATA_TYPE_UINT8;
}

CGXDLMSG3Plc6LoWPan::CGXDLMSG3Plc6LoWPan() :
    CGXDLMSObject(DLMS_OBJECT_TYPE_G3_PLC_6LO_WPAN)
{
    InitVersion4();
    GXHelpers::SetLogicalName("0.0.29.2.0.255", m_LN);
    Initialize();
}

CGXDLMSG3Plc6LoWPan::CGXDLMSG3Plc6LoWPan(std::string ln) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_G3_PLC_6LO_WPAN, ln, 0)
{
    InitVersion4();
    Initialize();
}

CGXDLMSG3Plc6LoWPan::CGXDLMSG3Plc6LoWPan(std::string ln, unsigned short sn) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_G3_PLC_6LO_WPAN, ln, sn)
{
    InitVersion4();
    Initialize();
}

void CGXDLMSG3Plc6LoWPan::Initialize()
{
    m_Version = 3;
    m_MaxHops = (unsigned char)8;
    m_WeakLqiValue = (unsigned char)52;
    m_SecurityLevel = (unsigned char)5;
    m_PrefixTable.clear();
    m_RoutingConfiguration.clear();
    m_BroadcastLogTableEntryTtl = (unsigned short)2;
    m_RoutingTable.clear();
    m_ContextInformationTable.clear();
    m_BlacklistTable.clear();
    m_BroadcastLogTable.clear();
    m_GroupTable.clear();
    m_MaxJoinWaitTime = (unsigned short)20;
    m_PathDiscoveryTime = (unsigned char)40;
    m_ActiveKeyIndex = (unsigned char)0;
    m_MetricType = (unsigned char)15;
    m_CoordShortAddress = (unsigned short)0;
    m_DisableDefaultRouting = (bool)0;
    m_DeviceType = (DLMS_DEVICE_TYPE)2;
    m_DefaultCoordRouteEnabled = (bool)0;
    m_DestinationAddress.clear();
    m_LowLQI = (unsigned char)0;
    m_HighLQI = (unsigned char)0;
}

unsigned char CGXDLMSG3Plc6LoWPan::GetMaxHops()
{
    return m_MaxHops;
}

void CGXDLMSG3Plc6LoWPan::SetMaxHops(unsigned char value)
{
    m_MaxHops = value;
}

unsigned char CGXDLMSG3Plc6LoWPan::GetWeakLqiValue()
{
    return m_WeakLqiValue;
}

void CGXDLMSG3Plc6LoWPan::SetWeakLqiValue(unsigned char value)
{
    m_WeakLqiValue = value;
}

unsigned char CGXDLMSG3Plc6LoWPan::GetSecurityLevel()
{
    return m_SecurityLevel;
}

void CGXDLMSG3Plc6LoWPan::SetSecurityLevel(unsigned char value)
{
    m_SecurityLevel = value;
}

std::vector<CGXDLMSVariant>& CGXDLMSG3Plc6LoWPan::GetPrefixTable()
{
    return m_PrefixTable;
}

int CGXDLMSG3Plc6LoWPan::SetPrefixTable(const std::vector<CGXDLMSVariant>& value)
{
    m_PrefixTable = value;
    return 0;
}

std::vector<CGXDLMSVariant>& CGXDLMSG3Plc6LoWPan::GetRoutingConfiguration()
{
    return m_RoutingConfiguration;
}

int CGXDLMSG3Plc6LoWPan::SetRoutingConfiguration(const std::vector<CGXDLMSVariant>& value)
{
    m_RoutingConfiguration = value;
    return 0;
}

unsigned short CGXDLMSG3Plc6LoWPan::GetBroadcastLogTableEntryTtl()
{
    return m_BroadcastLogTableEntryTtl;
}

void CGXDLMSG3Plc6LoWPan::SetBroadcastLogTableEntryTtl(unsigned short value)
{
    m_BroadcastLogTableEntryTtl = value;
}

std::vector<CGXDLMSVariant>& CGXDLMSG3Plc6LoWPan::GetRoutingTable()
{
    return m_RoutingTable;
}

int CGXDLMSG3Plc6LoWPan::SetRoutingTable(const std::vector<CGXDLMSVariant>& value)
{
    m_RoutingTable = value;
    return 0;
}

std::vector<CGXDLMSVariant>& CGXDLMSG3Plc6LoWPan::GetContextInformationTable()
{
    return m_ContextInformationTable;
}

int CGXDLMSG3Plc6LoWPan::SetContextInformationTable(const std::vector<CGXDLMSVariant>& value)
{
    m_ContextInformationTable = value;
    return 0;
}

std::vector<CGXDLMSVariant>& CGXDLMSG3Plc6LoWPan::GetBlacklistTable()
{
    return m_BlacklistTable;
}

int CGXDLMSG3Plc6LoWPan::SetBlacklistTable(const std::vector<CGXDLMSVariant>& value)
{
    m_BlacklistTable = value;
    return 0;
}

std::vector<CGXDLMSVariant>& CGXDLMSG3Plc6LoWPan::GetBroadcastLogTable()
{
    return m_BroadcastLogTable;
}

int CGXDLMSG3Plc6LoWPan::SetBroadcastLogTable(const std::vector<CGXDLMSVariant>& value)
{
    m_BroadcastLogTable = value;
    return 0;
}

std::vector<CGXDLMSVariant>& CGXDLMSG3Plc6LoWPan::GetGroupTable()
{
    return m_GroupTable;
}

int CGXDLMSG3Plc6LoWPan::SetGroupTable(const std::vector<CGXDLMSVariant>& value)
{
    m_GroupTable = value;
    return 0;
}

unsigned short CGXDLMSG3Plc6LoWPan::GetMaxJoinWaitTime()
{
    return m_MaxJoinWaitTime;
}

void CGXDLMSG3Plc6LoWPan::SetMaxJoinWaitTime(unsigned short value)
{
    m_MaxJoinWaitTime = value;
}

unsigned char CGXDLMSG3Plc6LoWPan::GetPathDiscoveryTime()
{
    return m_PathDiscoveryTime;
}

void CGXDLMSG3Plc6LoWPan::SetPathDiscoveryTime(unsigned char value)
{
    m_PathDiscoveryTime = value;
}

unsigned char CGXDLMSG3Plc6LoWPan::GetActiveKeyIndex()
{
    return m_ActiveKeyIndex;
}

void CGXDLMSG3Plc6LoWPan::SetActiveKeyIndex(unsigned char value)
{
    m_ActiveKeyIndex = value;
}

unsigned char CGXDLMSG3Plc6LoWPan::GetMetricType()
{
    return m_MetricType;
}

void CGXDLMSG3Plc6LoWPan::SetMetricType(unsigned char value)
{
    m_MetricType = value;
}

unsigned short CGXDLMSG3Plc6LoWPan::GetCoordShortAddress()
{
    return m_CoordShortAddress;
}

void CGXDLMSG3Plc6LoWPan::SetCoordShortAddress(unsigned short value)
{
    m_CoordShortAddress = value;
}

bool CGXDLMSG3Plc6LoWPan::GetDisableDefaultRouting()
{
    return m_DisableDefaultRouting;
}

void CGXDLMSG3Plc6LoWPan::SetDisableDefaultRouting(bool value)
{
    m_DisableDefaultRouting = value;
}

DLMS_DEVICE_TYPE CGXDLMSG3Plc6LoWPan::GetDeviceType()
{
    return m_DeviceType;
}

void CGXDLMSG3Plc6LoWPan::SetDeviceType(DLMS_DEVICE_TYPE value)
{
    m_DeviceType = value;
}

bool CGXDLMSG3Plc6LoWPan::GetDefaultCoordRouteEnabled()
{
    return m_DefaultCoordRouteEnabled;
}

void CGXDLMSG3Plc6LoWPan::SetDefaultCoordRouteEnabled(bool value)
{
    m_DefaultCoordRouteEnabled = value;
}

std::vector<CGXDLMSVariant>& CGXDLMSG3Plc6LoWPan::GetDestinationAddress()
{
    return m_DestinationAddress;
}

int CGXDLMSG3Plc6LoWPan::SetDestinationAddress(const std::vector<CGXDLMSVariant>& value)
{
    m_DestinationAddress = value;
    return 0;
}

unsigned char CGXDLMSG3Plc6LoWPan::GetLowLQI()
{
    return m_LowLQI;
}

void CGXDLMSG3Plc6LoWPan::SetLowLQI(unsigned char value)
{
    m_LowLQI = value;
}

unsigned char CGXDLMSG3Plc6LoWPan::GetHighLQI()
{
    return m_HighLQI;
}

void CGXDLMSG3Plc6LoWPan::SetHighLQI(unsigned char value)
{
    m_HighLQI = value;
}

int CGXDLMSG3Plc6LoWPan::GetAttributeCount()
{
    if (m_Version >= 4) return 40;
    switch (m_Version)
    {
    case 0:
    {
        return 16;
    }
    case 1:
    {
        return 19;
    }
    case 2:
    {
        return 21;
    }
    case 3:
    default:
    {
        return 23;
    }
    }
}

int CGXDLMSG3Plc6LoWPan::GetMethodCount()
{
    return 0;
}

int CGXDLMSG3Plc6LoWPan::GetDataType(int index, DLMS_DATA_TYPE& type)
{
    if (m_Version >= 4)
    {
        switch (index)
        {
        case 24: type = DLMS_DATA_TYPE_UINT16; return 0;
        case 25: type = DLMS_DATA_TYPE_UINT16; return 0;
        case 26: type = DLMS_DATA_TYPE_UINT8; return 0;
        case 27: type = DLMS_DATA_TYPE_UINT8; return 0;
        case 28: type = DLMS_DATA_TYPE_BOOLEAN; return 0;
        case 29: type = DLMS_DATA_TYPE_UINT8; return 0;
        case 30: type = DLMS_DATA_TYPE_UINT8; return 0;
        case 31: type = DLMS_DATA_TYPE_UINT16; return 0;
        case 32: type = DLMS_DATA_TYPE_UINT8; return 0;
        case 33: type = DLMS_DATA_TYPE_BOOLEAN; return 0;
        case 34: type = DLMS_DATA_TYPE_BOOLEAN; return 0;
        case 35: type = DLMS_DATA_TYPE_BOOLEAN; return 0;
        case 36: type = DLMS_DATA_TYPE_UINT8; return 0;
        case 37: type = DLMS_DATA_TYPE_UINT8; return 0;
        case 38: type = DLMS_DATA_TYPE_UINT8; return 0;
        case 39: type = DLMS_DATA_TYPE_UINT16; return 0;
        case 40: type = DLMS_DATA_TYPE_UINT8; return 0;
        }
    }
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
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 3:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 4:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 5:
        type = DLMS_DATA_TYPE_ARRAY;
        return 0;
    case 6:
        type = DLMS_DATA_TYPE_ARRAY;
        return 0;
    case 7:
        type = DLMS_DATA_TYPE_UINT16;
        return 0;
    case 8:
        type = DLMS_DATA_TYPE_ARRAY;
        return 0;
    case 9:
        type = DLMS_DATA_TYPE_ARRAY;
        return 0;
    case 10:
        type = DLMS_DATA_TYPE_ARRAY;
        return 0;
    case 11:
        type = DLMS_DATA_TYPE_ARRAY;
        return 0;
    case 12:
        type = DLMS_DATA_TYPE_ARRAY;
        return 0;
    case 13:
        type = DLMS_DATA_TYPE_UINT16;
        return 0;
    case 14:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 15:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 16:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 17:
        type = DLMS_DATA_TYPE_UINT16;
        return 0;
    case 18:
        type = DLMS_DATA_TYPE_BOOLEAN;
        return 0;
    case 19:
        type = DLMS_DATA_TYPE_ENUM;
        return 0;
    case 20:
        type = DLMS_DATA_TYPE_BOOLEAN;
        return 0;
    case 21:
        type = DLMS_DATA_TYPE_ARRAY;
        return 0;
    case 22:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 23:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    }
    return DLMS_ERROR_CODE_INVALID_PARAMETER;
}

void CGXDLMSG3Plc6LoWPan::GetAttributeIndexToRead(bool all, std::vector<int>& attributes)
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

int CGXDLMSG3Plc6LoWPan::GetValue(CGXDLMSSettings& settings, CGXDLMSValueEventArg& e)
{
    if (m_Version >= 4)
    {
        switch (e.GetIndex())
        {
        case 24: e.SetValue(m_DelayLowLqi); return 0;
        case 25: e.SetValue(m_DelayHighLqi); return 0;
        case 26: e.SetValue(m_RreqJitterLowLqi); return 0;
        case 27: e.SetValue(m_RreqJitterHighLqi); return 0;
        case 28: e.SetValue(m_TrickleDataEnabled); return 0;
        case 29: e.SetValue(m_TrickleLqiThresholdLow); return 0;
        case 30: e.SetValue(m_TrickleStep); return 0;
        case 31: e.SetValue(m_TrickleImin); return 0;
        case 32: e.SetValue(m_TrickleMaxKi); return 0;
        case 33: e.SetValue(m_TrickleAdaptiveImin); return 0;
        case 34: e.SetValue(m_TrickleAdaptiveKi); return 0;
        case 35: e.SetValue(m_ClusterTrickleEnabled); return 0;
        case 36: e.SetValue(m_ClusterMinLqi); return 0;
        case 37: e.SetValue(m_ClusterTrickleK); return 0;
        case 38: e.SetValue(m_ClusterRreqRouteCostDeviation); return 0;
        case 39: e.SetValue(m_ClusterTrickleI); return 0;
        case 40: e.SetValue(m_TrickleLqiThresholdHigh); return 0;
        }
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
        value = m_MaxHops;
        break;
    case 3:
        value = m_WeakLqiValue;
        break;
    case 4:
        value = m_SecurityLevel;
        break;
    case 5:
        value.vt = DLMS_DATA_TYPE_ARRAY;
        value.Arr = m_PrefixTable;
        break;
    case 6:
        value.vt = DLMS_DATA_TYPE_ARRAY;
        value.Arr = m_RoutingConfiguration;
        break;
    case 7:
        value = m_BroadcastLogTableEntryTtl;
        break;
    case 8:
        value.vt = DLMS_DATA_TYPE_ARRAY;
        value.Arr = m_RoutingTable;
        break;
    case 9:
        value.vt = DLMS_DATA_TYPE_ARRAY;
        value.Arr = m_ContextInformationTable;
        break;
    case 10:
        value.vt = DLMS_DATA_TYPE_ARRAY;
        value.Arr = m_BlacklistTable;
        break;
    case 11:
        value.vt = DLMS_DATA_TYPE_ARRAY;
        value.Arr = m_BroadcastLogTable;
        break;
    case 12:
        value.vt = DLMS_DATA_TYPE_ARRAY;
        value.Arr = m_GroupTable;
        break;
    case 13:
        value = m_MaxJoinWaitTime;
        break;
    case 14:
        value = m_PathDiscoveryTime;
        break;
    case 15:
        value = m_ActiveKeyIndex;
        break;
    case 16:
        value = m_MetricType;
        break;
    case 17:
        value = m_CoordShortAddress;
        break;
    case 18:
        value = m_DisableDefaultRouting;
        break;
    case 19:
        value = (unsigned char)m_DeviceType;
        value.vt = DLMS_DATA_TYPE_ENUM;
        break;
    case 20:
        value = m_DefaultCoordRouteEnabled;
        break;
    case 21:
        value.vt = DLMS_DATA_TYPE_ARRAY;
        value.Arr = m_DestinationAddress;
        break;
    case 22:
        value = m_LowLQI;
        break;
    case 23:
        value = m_HighLQI;
        break;
    }
    if (ret != 0)
    {
        return ret;
    }
    return e.SetTypedValue(settings, type, value);
}

int CGXDLMSG3Plc6LoWPan::SetValue(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
{
    if (m_Version >= 4)
    {
        switch (e.GetIndex())
        {
        case 24:
            if (e.GetValue().vt != DLMS_DATA_TYPE_UINT16) return DLMS_ERROR_CODE_UNMATCH_TYPE;
            m_DelayLowLqi = e.GetValue();
            return 0;
        case 25:
            if (e.GetValue().vt != DLMS_DATA_TYPE_UINT16) return DLMS_ERROR_CODE_UNMATCH_TYPE;
            m_DelayHighLqi = e.GetValue();
            return 0;
        case 26:
            if (e.GetValue().vt != DLMS_DATA_TYPE_UINT8) return DLMS_ERROR_CODE_UNMATCH_TYPE;
            m_RreqJitterLowLqi = e.GetValue();
            return 0;
        case 27:
            if (e.GetValue().vt != DLMS_DATA_TYPE_UINT8) return DLMS_ERROR_CODE_UNMATCH_TYPE;
            m_RreqJitterHighLqi = e.GetValue();
            return 0;
        case 28:
            if (e.GetValue().vt != DLMS_DATA_TYPE_BOOLEAN) return DLMS_ERROR_CODE_UNMATCH_TYPE;
            m_TrickleDataEnabled = e.GetValue();
            return 0;
        case 29:
            if (e.GetValue().vt != DLMS_DATA_TYPE_UINT8) return DLMS_ERROR_CODE_UNMATCH_TYPE;
            m_TrickleLqiThresholdLow = e.GetValue();
            return 0;
        case 30:
            if (e.GetValue().vt != DLMS_DATA_TYPE_UINT8) return DLMS_ERROR_CODE_UNMATCH_TYPE;
            m_TrickleStep = e.GetValue();
            return 0;
        case 31:
            if (e.GetValue().vt != DLMS_DATA_TYPE_UINT16) return DLMS_ERROR_CODE_UNMATCH_TYPE;
            m_TrickleImin = e.GetValue();
            return 0;
        case 32:
            if (e.GetValue().vt != DLMS_DATA_TYPE_UINT8) return DLMS_ERROR_CODE_UNMATCH_TYPE;
            m_TrickleMaxKi = e.GetValue();
            return 0;
        case 33:
            if (e.GetValue().vt != DLMS_DATA_TYPE_BOOLEAN) return DLMS_ERROR_CODE_UNMATCH_TYPE;
            m_TrickleAdaptiveImin = e.GetValue();
            return 0;
        case 34:
            if (e.GetValue().vt != DLMS_DATA_TYPE_BOOLEAN) return DLMS_ERROR_CODE_UNMATCH_TYPE;
            m_TrickleAdaptiveKi = e.GetValue();
            return 0;
        case 35:
            if (e.GetValue().vt != DLMS_DATA_TYPE_BOOLEAN) return DLMS_ERROR_CODE_UNMATCH_TYPE;
            m_ClusterTrickleEnabled = e.GetValue();
            return 0;
        case 36:
            if (e.GetValue().vt != DLMS_DATA_TYPE_UINT8) return DLMS_ERROR_CODE_UNMATCH_TYPE;
            m_ClusterMinLqi = e.GetValue();
            return 0;
        case 37:
            if (e.GetValue().vt != DLMS_DATA_TYPE_UINT8) return DLMS_ERROR_CODE_UNMATCH_TYPE;
            m_ClusterTrickleK = e.GetValue();
            return 0;
        case 38:
            if (e.GetValue().vt != DLMS_DATA_TYPE_UINT8) return DLMS_ERROR_CODE_UNMATCH_TYPE;
            m_ClusterRreqRouteCostDeviation = e.GetValue();
            return 0;
        case 39:
            if (e.GetValue().vt != DLMS_DATA_TYPE_UINT16) return DLMS_ERROR_CODE_UNMATCH_TYPE;
            m_ClusterTrickleI = e.GetValue();
            return 0;
        case 40:
            if (e.GetValue().vt != DLMS_DATA_TYPE_UINT8) return DLMS_ERROR_CODE_UNMATCH_TYPE;
            m_TrickleLqiThresholdHigh = e.GetValue();
            return 0;
        }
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
        m_MaxHops = (unsigned char)value.bVal;
        break;
    case 3:
        m_WeakLqiValue = (unsigned char)value.bVal;
        break;
    case 4:
        m_SecurityLevel = (unsigned char)value.bVal;
        break;
    case 5:
        m_PrefixTable = value.Arr;
        break;
    case 6:
        m_RoutingConfiguration = value.Arr;
        break;
    case 7:
        m_BroadcastLogTableEntryTtl = (unsigned short)value.uiVal;
        break;
    case 8:
        m_RoutingTable = value.Arr;
        break;
    case 9:
        m_ContextInformationTable = value.Arr;
        break;
    case 10:
        m_BlacklistTable = value.Arr;
        break;
    case 11:
        m_BroadcastLogTable = value.Arr;
        break;
    case 12:
        m_GroupTable = value.Arr;
        break;
    case 13:
        m_MaxJoinWaitTime = (unsigned short)value.uiVal;
        break;
    case 14:
        m_PathDiscoveryTime = (unsigned char)value.bVal;
        break;
    case 15:
        m_ActiveKeyIndex = (unsigned char)value.bVal;
        break;
    case 16:
        m_MetricType = (unsigned char)value.bVal;
        break;
    case 17:
        m_CoordShortAddress = (unsigned short)value.uiVal;
        break;
    case 18:
        m_DisableDefaultRouting = (bool)value.boolVal;
        break;
    case 19:
        m_DeviceType = (DLMS_DEVICE_TYPE)value.bVal;
        break;
    case 20:
        m_DefaultCoordRouteEnabled = (bool)value.boolVal;
        break;
    case 21:
        m_DestinationAddress = value.Arr;
        break;
    case 22:
        m_LowLQI = (unsigned char)value.bVal;
        break;
    case 23:
        m_HighLQI = (unsigned char)value.bVal;
        break;
    }
    return 0;
}

void CGXDLMSG3Plc6LoWPan::GetValues(std::vector<std::string>& values)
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

int CGXDLMSG3Plc6LoWPan::Invoke(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
{
    e.SetError(DLMS_ERROR_CODE_READ_WRITE_DENIED);
    return 0;
}

#endif //DLMS_IGNORE_G3_PLC_6LO_WPAN
