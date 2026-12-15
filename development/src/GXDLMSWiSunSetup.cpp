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

#include "../include/GXDLMSWiSunSetup.h"
#include "../include/GXDLMSCosemCodec.h"
#include "../include/GXDLMSClient.h"

#ifndef DLMS_IGNORE_WI_SUN_SETUP

CGXDLMSWiSunSetup::CGXDLMSWiSunSetup() :
    CGXDLMSObject(DLMS_OBJECT_TYPE_WI_SUN_SETUP)
{
    GXHelpers::SetLogicalName("0.0.34.0.0.255", m_LN);
    Initialize();
}

CGXDLMSWiSunSetup::CGXDLMSWiSunSetup(std::string ln) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_WI_SUN_SETUP, ln, 0)
{
    Initialize();
}

CGXDLMSWiSunSetup::CGXDLMSWiSunSetup(std::string ln, unsigned short sn) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_WI_SUN_SETUP, ln, sn)
{
    Initialize();
}

void CGXDLMSWiSunSetup::Initialize()
{
    CGXDLMSVariant value;
    int ret;
    m_Version = 0;
    m_NetworkName.Clear();
    m_RoutingMethod = (DLMS_WI_SUN_ROUTING_METHOD)1;
    m_PanId = (unsigned short)0;
    m_DiscoveryMinimumInterval = (unsigned char)0;
    m_DiscoveryMaximumInterval = (unsigned char)0;
    m_DataMessageMinimumInterval = (unsigned char)10;
    m_DataMessageMaximumInterval = (unsigned char)3;
    m_DefaultDioIntervalMinimum = (unsigned char)0;
    m_DefaultDioIntervalDoublings = (unsigned char)0;
    value.Clear();
    ret = CGXDLMSCosemCodec::Decode("020211001100", value);
    if (ret == 0)
    {
        m_ChannelPlan = value;
    }
    m_ChannelFunction = (DLMS_WI_SUN_CHANNEL_FUNCTION)0;
    m_ExcludedChannels.Clear();
    m_JoinState = (DLMS_WI_SUN_JOIN_STATE)0;
    value.Clear();
    ret = CGXDLMSCosemCodec::Decode("02021200000400", value);
    if (ret == 0)
    {
        m_RegulatoryChannelExclusions = value;
    }
}

CGXByteBuffer& CGXDLMSWiSunSetup::GetNetworkName()
{
    return m_NetworkName;
}

int CGXDLMSWiSunSetup::SetNetworkName(const CGXByteBuffer& value)
{
    CGXByteBuffer copy;
    int ret = copy.Set(const_cast<CGXByteBuffer&>(value).GetData(), const_cast<CGXByteBuffer&>(value).GetSize());
    if (ret == 0)
    {
        m_NetworkName = copy;
    }
    return ret;
}

DLMS_WI_SUN_ROUTING_METHOD CGXDLMSWiSunSetup::GetRoutingMethod()
{
    return m_RoutingMethod;
}

void CGXDLMSWiSunSetup::SetRoutingMethod(DLMS_WI_SUN_ROUTING_METHOD value)
{
    m_RoutingMethod = value;
}

unsigned short CGXDLMSWiSunSetup::GetPanId()
{
    return m_PanId;
}

void CGXDLMSWiSunSetup::SetPanId(unsigned short value)
{
    m_PanId = value;
}

unsigned char CGXDLMSWiSunSetup::GetDiscoveryMinimumInterval()
{
    return m_DiscoveryMinimumInterval;
}

void CGXDLMSWiSunSetup::SetDiscoveryMinimumInterval(unsigned char value)
{
    m_DiscoveryMinimumInterval = value;
}

unsigned char CGXDLMSWiSunSetup::GetDiscoveryMaximumInterval()
{
    return m_DiscoveryMaximumInterval;
}

void CGXDLMSWiSunSetup::SetDiscoveryMaximumInterval(unsigned char value)
{
    m_DiscoveryMaximumInterval = value;
}

unsigned char CGXDLMSWiSunSetup::GetDataMessageMinimumInterval()
{
    return m_DataMessageMinimumInterval;
}

void CGXDLMSWiSunSetup::SetDataMessageMinimumInterval(unsigned char value)
{
    m_DataMessageMinimumInterval = value;
}

unsigned char CGXDLMSWiSunSetup::GetDataMessageMaximumInterval()
{
    return m_DataMessageMaximumInterval;
}

void CGXDLMSWiSunSetup::SetDataMessageMaximumInterval(unsigned char value)
{
    m_DataMessageMaximumInterval = value;
}

unsigned char CGXDLMSWiSunSetup::GetDefaultDioIntervalMinimum()
{
    return m_DefaultDioIntervalMinimum;
}

void CGXDLMSWiSunSetup::SetDefaultDioIntervalMinimum(unsigned char value)
{
    m_DefaultDioIntervalMinimum = value;
}

unsigned char CGXDLMSWiSunSetup::GetDefaultDioIntervalDoublings()
{
    return m_DefaultDioIntervalDoublings;
}

void CGXDLMSWiSunSetup::SetDefaultDioIntervalDoublings(unsigned char value)
{
    m_DefaultDioIntervalDoublings = value;
}

CGXDLMSVariant& CGXDLMSWiSunSetup::GetChannelPlan()
{
    return m_ChannelPlan;
}

int CGXDLMSWiSunSetup::SetChannelPlan(const CGXDLMSVariant& value)
{
    CGXDLMSVariant normalized;
    int ret = CGXDLMSCosemCodec::NormalizeStructure(value, m_ChannelPlan, normalized);
    if (ret == 0)
    {
        m_ChannelPlan = normalized;
    }
    return ret;
}

DLMS_WI_SUN_CHANNEL_FUNCTION CGXDLMSWiSunSetup::GetChannelFunction()
{
    return m_ChannelFunction;
}

void CGXDLMSWiSunSetup::SetChannelFunction(DLMS_WI_SUN_CHANNEL_FUNCTION value)
{
    m_ChannelFunction = value;
}

CGXDLMSVariant& CGXDLMSWiSunSetup::GetExcludedChannels()
{
    return m_ExcludedChannels;
}

int CGXDLMSWiSunSetup::SetExcludedChannels(const CGXDLMSVariant& value)
{
    m_ExcludedChannels = value;
    return 0;
}

DLMS_WI_SUN_JOIN_STATE CGXDLMSWiSunSetup::GetJoinState()
{
    return m_JoinState;
}

void CGXDLMSWiSunSetup::SetJoinState(DLMS_WI_SUN_JOIN_STATE value)
{
    m_JoinState = value;
}

CGXDLMSVariant& CGXDLMSWiSunSetup::GetRegulatoryChannelExclusions()
{
    return m_RegulatoryChannelExclusions;
}

int CGXDLMSWiSunSetup::SetRegulatoryChannelExclusions(const CGXDLMSVariant& value)
{
    CGXDLMSVariant normalized;
    int ret = CGXDLMSCosemCodec::NormalizeStructure(value, m_RegulatoryChannelExclusions, normalized);
    if (ret == 0)
    {
        m_RegulatoryChannelExclusions = normalized;
    }
    return ret;
}

int CGXDLMSWiSunSetup::ResetJoinState(CGXDLMSClient* client, std::vector<CGXByteBuffer>& reply)
{
    CGXDLMSVariant parameters((char)0);
    return CGXDLMSCosemCodec::MethodRequest(client, this, 1, parameters, reply);
}

int CGXDLMSWiSunSetup::GetAttributeCount()
{
    return 15;
}

int CGXDLMSWiSunSetup::GetMethodCount()
{
    return 1;
}

int CGXDLMSWiSunSetup::GetDataType(int index, DLMS_DATA_TYPE& type)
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
        type = DLMS_DATA_TYPE_ENUM;
        return 0;
    case 4:
        type = DLMS_DATA_TYPE_UINT16;
        return 0;
    case 5:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 6:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 7:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 8:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 9:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 10:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 11:
        type = DLMS_DATA_TYPE_STRUCTURE;
        return 0;
    case 12:
        type = DLMS_DATA_TYPE_ENUM;
        return 0;
    case 13:
        type = m_ExcludedChannels.vt;
        return 0;
    case 14:
        type = DLMS_DATA_TYPE_ENUM;
        return 0;
    case 15:
        type = DLMS_DATA_TYPE_STRUCTURE;
        return 0;
    }
    return DLMS_ERROR_CODE_INVALID_PARAMETER;
}

void CGXDLMSWiSunSetup::GetAttributeIndexToRead(bool all, std::vector<int>& attributes)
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

int CGXDLMSWiSunSetup::GetValue(CGXDLMSSettings& settings, CGXDLMSValueEventArg& e)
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
        value = m_NetworkName;
        break;
    case 3:
        value = (unsigned char)m_RoutingMethod;
        value.vt = DLMS_DATA_TYPE_ENUM;
        break;
    case 4:
        value = m_PanId;
        break;
    case 5:
        value = m_DiscoveryMinimumInterval;
        break;
    case 6:
        value = m_DiscoveryMaximumInterval;
        break;
    case 7:
        value = m_DataMessageMinimumInterval;
        break;
    case 8:
        value = m_DataMessageMaximumInterval;
        break;
    case 9:
        value = m_DefaultDioIntervalMinimum;
        break;
    case 10:
        value = m_DefaultDioIntervalDoublings;
        break;
    case 11:
        value = m_ChannelPlan;
        break;
    case 12:
        value = (unsigned char)m_ChannelFunction;
        value.vt = DLMS_DATA_TYPE_ENUM;
        break;
    case 13:
        value = m_ExcludedChannels;
        break;
    case 14:
        value = (unsigned char)m_JoinState;
        value.vt = DLMS_DATA_TYPE_ENUM;
        break;
    case 15:
        value = m_RegulatoryChannelExclusions;
        break;
    }
    if (ret != 0)
    {
        return ret;
    }
    return CGXDLMSCosemCodec::ReturnValue(settings, e, type, value);
}

int CGXDLMSWiSunSetup::SetValue(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
{
    if (e.GetIndex() == 13)
    {
        CGXDLMSVariant& choice = e.GetValue();
        if (choice.vt != DLMS_DATA_TYPE_NONE && choice.vt != DLMS_DATA_TYPE_BIT_STRING)
        {
            if (choice.vt != DLMS_DATA_TYPE_STRUCTURE || choice.Arr.size() != 2 ||
                choice.Arr[0].vt != DLMS_DATA_TYPE_INT8 || choice.Arr[0].cVal < 0 ||
                choice.Arr[1].vt != DLMS_DATA_TYPE_ARRAY ||
                (unsigned int)choice.Arr[0].cVal != choice.Arr[1].Arr.size())
            {
                return DLMS_ERROR_CODE_UNMATCH_TYPE;
            }
            for (unsigned int pos = 0; pos != choice.Arr[1].Arr.size(); ++pos)
            {
                CGXDLMSVariant& range = choice.Arr[1].Arr[pos];
                if (range.vt != DLMS_DATA_TYPE_STRUCTURE || range.Arr.size() != 2 ||
                    range.Arr[0].vt != DLMS_DATA_TYPE_UINT16 || range.Arr[1].vt != DLMS_DATA_TYPE_UINT16)
                {
                    return DLMS_ERROR_CODE_UNMATCH_TYPE;
                }
            }
        }
        m_ExcludedChannels = choice;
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
        m_NetworkName.Clear();
        if ((ret = m_NetworkName.Set(value.byteArr, value.GetSize())) != 0)
        {
            return ret;
        }
        break;
    case 3:
        m_RoutingMethod = (DLMS_WI_SUN_ROUTING_METHOD)value.bVal;
        break;
    case 4:
        m_PanId = (unsigned short)value.uiVal;
        break;
    case 5:
        m_DiscoveryMinimumInterval = (unsigned char)value.bVal;
        break;
    case 6:
        m_DiscoveryMaximumInterval = (unsigned char)value.bVal;
        break;
    case 7:
        m_DataMessageMinimumInterval = (unsigned char)value.bVal;
        break;
    case 8:
        m_DataMessageMaximumInterval = (unsigned char)value.bVal;
        break;
    case 9:
        m_DefaultDioIntervalMinimum = (unsigned char)value.bVal;
        break;
    case 10:
        m_DefaultDioIntervalDoublings = (unsigned char)value.bVal;
        break;
    case 11:
        if ((ret = CGXDLMSCosemCodec::NormalizeStructure(value, m_ChannelPlan, value)) != 0)
        {
            return ret;
        }
        m_ChannelPlan = value;
        break;
    case 12:
        m_ChannelFunction = (DLMS_WI_SUN_CHANNEL_FUNCTION)value.bVal;
        break;
    case 13:
        m_ExcludedChannels = value;
        break;
    case 14:
        m_JoinState = (DLMS_WI_SUN_JOIN_STATE)value.bVal;
        break;
    case 15:
        if ((ret = CGXDLMSCosemCodec::NormalizeStructure(value, m_RegulatoryChannelExclusions, value)) != 0)
        {
            return ret;
        }
        m_RegulatoryChannelExclusions = value;
        break;
    }
    return 0;
}

void CGXDLMSWiSunSetup::GetValues(std::vector<std::string>& values)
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

int CGXDLMSWiSunSetup::Invoke(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
{
    if (e.GetIndex() != 1 || GetMethodCount() == 0)
    {
        e.SetError(DLMS_ERROR_CODE_READ_WRITE_DENIED);
        return 0;
    }
    if (!CGXDLMSCosemCodec::IsResetParameter(e.GetParameters()))
    {
        e.SetError(DLMS_ERROR_CODE_UNMATCH_TYPE);
        return 0;
    }
    m_JoinState = (DLMS_WI_SUN_JOIN_STATE)0;
    return 0;
}

#endif //DLMS_IGNORE_WI_SUN_SETUP
