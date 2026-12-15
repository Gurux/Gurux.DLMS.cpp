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

#include "../include/GXDLMSG3PlcHybridRfMacSetup.h"
#include "../include/GXDLMSCosemCodec.h"
#include "../include/GXDLMSClient.h"

#ifndef DLMS_IGNORE_G3_PLC_HYBRID_RF_MAC_SETUP

CGXDLMSG3PlcHybridRfMacSetup::CGXDLMSG3PlcHybridRfMacSetup() :
    CGXDLMSObject(DLMS_OBJECT_TYPE_G3_PLC_HYBRID_RF_MAC_SETUP)
{
    GXHelpers::SetLogicalName("0.0.29.4.0.255", m_LN);
    Initialize();
}

CGXDLMSG3PlcHybridRfMacSetup::CGXDLMSG3PlcHybridRfMacSetup(std::string ln) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_G3_PLC_HYBRID_RF_MAC_SETUP, ln, 0)
{
    Initialize();
}

CGXDLMSG3PlcHybridRfMacSetup::CGXDLMSG3PlcHybridRfMacSetup(std::string ln, unsigned short sn) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_G3_PLC_HYBRID_RF_MAC_SETUP, ln, sn)
{
    Initialize();
}

void CGXDLMSG3PlcHybridRfMacSetup::Initialize()
{
    CGXDLMSVariant value;
    int ret;
    m_Version = 1;
    m_MacMaxBeRf = (unsigned char)8;
    m_MacMaxCsmaBackoffsRf = (unsigned char)4;
    m_MacMaxFrameRetriesRf = (unsigned char)3;
    m_MacMinBeRf = (unsigned char)3;
    m_MacFrameCounterRf = (uint32_t)0;
    m_MacDuplicateDetectionTtlRf = (unsigned char)3;
    m_MacPosTableRf.clear();
    m_MacOperatingModeRf = (unsigned char)1;
    m_MacChannelNumberRf = (unsigned short)29;
    m_MacDutyCycleUsageRf = (unsigned char)0;
    m_MacDutyCyclePeriodRf = (unsigned short)3600;
    m_MacDutyCycleLimitRf = (unsigned short)90;
    m_MacDutyCycleThresholdRf = (unsigned char)90;
    m_MacDisablePhyRf = (bool)0;
    m_MacFrequencyBandRf = (unsigned char)4;
    m_MacTransmitAttenRf = (unsigned char)0;
    m_MacAdaptivePowerStepRf = (unsigned char)3;
    m_MacAdaptivePowerHighBoundRf = (unsigned char)104;
    m_MacAdaptivePowerLowBoundRf = (unsigned char)0;
    m_MacPosRecentEntriesRf = (unsigned short)0;
    m_MacHoppingEnabledRf = (bool)0;
    m_MacBroadcastIntervalDurationRf = (unsigned short)400;
    m_MacBroadcastSlotDurationRf = (unsigned char)100;
    m_MacUnicastSlotDurationRf = (unsigned char)100;
    value.Clear();
    ret = CGXDLMSCosemCodec::Decode("048181FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF80", value);
    if (ret == 0)
    {
        m_MacExtendedBitmapRf = value.strVal;
    }
    m_MacBeaconRandomizationWindowLengthRf = (unsigned short)12000;
    m_MacAdditionalChannelScanTimeRf = (unsigned char)50;
    m_MacMaxCcaAttemptsRetriesRf = (unsigned char)15;
    m_MacMinInterTxIntervalRf = (unsigned short)0;
    m_MacInitialRetryTimeRf = (unsigned short)50;
    m_MacMaximumRetryTimeRf = (unsigned short)1000;
    m_MacMaxClockDriftRf = (unsigned char)20;
    m_MacFhUnicastScheduleAddressRf = (unsigned short)65535;
    m_MacFhUnicastSlotNumberRf = (unsigned short)0;
    m_MacFhUnicastOffsetRf = (unsigned char)0;
    m_MacMinGuardTimeRf = (unsigned char)2;
    m_MacMaxBcastResyncWaitUnitRf = (unsigned char)5;
}

unsigned char CGXDLMSG3PlcHybridRfMacSetup::GetMacMaxBeRf()
{
    return m_MacMaxBeRf;
}

void CGXDLMSG3PlcHybridRfMacSetup::SetMacMaxBeRf(unsigned char value)
{
    m_MacMaxBeRf = value;
}

unsigned char CGXDLMSG3PlcHybridRfMacSetup::GetMacMaxCsmaBackoffsRf()
{
    return m_MacMaxCsmaBackoffsRf;
}

void CGXDLMSG3PlcHybridRfMacSetup::SetMacMaxCsmaBackoffsRf(unsigned char value)
{
    m_MacMaxCsmaBackoffsRf = value;
}

unsigned char CGXDLMSG3PlcHybridRfMacSetup::GetMacMaxFrameRetriesRf()
{
    return m_MacMaxFrameRetriesRf;
}

void CGXDLMSG3PlcHybridRfMacSetup::SetMacMaxFrameRetriesRf(unsigned char value)
{
    m_MacMaxFrameRetriesRf = value;
}

unsigned char CGXDLMSG3PlcHybridRfMacSetup::GetMacMinBeRf()
{
    return m_MacMinBeRf;
}

void CGXDLMSG3PlcHybridRfMacSetup::SetMacMinBeRf(unsigned char value)
{
    m_MacMinBeRf = value;
}

uint32_t CGXDLMSG3PlcHybridRfMacSetup::GetMacFrameCounterRf()
{
    return m_MacFrameCounterRf;
}

void CGXDLMSG3PlcHybridRfMacSetup::SetMacFrameCounterRf(uint32_t value)
{
    m_MacFrameCounterRf = value;
}

CGXDLMSVariant& CGXDLMSG3PlcHybridRfMacSetup::GetMacDuplicateDetectionTtlRf()
{
    return m_MacDuplicateDetectionTtlRf;
}

int CGXDLMSG3PlcHybridRfMacSetup::SetMacDuplicateDetectionTtlRf(const CGXDLMSVariant& value)
{
    m_MacDuplicateDetectionTtlRf = value;
    return 0;
}

std::vector<CGXDLMSVariant>& CGXDLMSG3PlcHybridRfMacSetup::GetMacPosTableRf()
{
    return m_MacPosTableRf;
}

int CGXDLMSG3PlcHybridRfMacSetup::SetMacPosTableRf(const std::vector<CGXDLMSVariant>& value)
{
    CGXDLMSVariant records;
    records.vt = DLMS_DATA_TYPE_ARRAY;
    records.Arr = value;
    return CGXDLMSCosemCodec::NormalizeArray(records,
        m_Version == 0 ? "0207120000110011001100110011001100" : "020c1200001100110011001100110011001200001100110011001100", m_MacPosTableRf);
}

unsigned char CGXDLMSG3PlcHybridRfMacSetup::GetMacOperatingModeRf()
{
    return m_MacOperatingModeRf;
}

void CGXDLMSG3PlcHybridRfMacSetup::SetMacOperatingModeRf(unsigned char value)
{
    m_MacOperatingModeRf = value;
}

unsigned short CGXDLMSG3PlcHybridRfMacSetup::GetMacChannelNumberRf()
{
    return m_MacChannelNumberRf;
}

void CGXDLMSG3PlcHybridRfMacSetup::SetMacChannelNumberRf(unsigned short value)
{
    m_MacChannelNumberRf = value;
}

unsigned char CGXDLMSG3PlcHybridRfMacSetup::GetMacDutyCycleUsageRf()
{
    return m_MacDutyCycleUsageRf;
}

void CGXDLMSG3PlcHybridRfMacSetup::SetMacDutyCycleUsageRf(unsigned char value)
{
    m_MacDutyCycleUsageRf = value;
}

unsigned short CGXDLMSG3PlcHybridRfMacSetup::GetMacDutyCyclePeriodRf()
{
    return m_MacDutyCyclePeriodRf;
}

void CGXDLMSG3PlcHybridRfMacSetup::SetMacDutyCyclePeriodRf(unsigned short value)
{
    m_MacDutyCyclePeriodRf = value;
}

unsigned short CGXDLMSG3PlcHybridRfMacSetup::GetMacDutyCycleLimitRf()
{
    return m_MacDutyCycleLimitRf;
}

void CGXDLMSG3PlcHybridRfMacSetup::SetMacDutyCycleLimitRf(unsigned short value)
{
    m_MacDutyCycleLimitRf = value;
}

unsigned char CGXDLMSG3PlcHybridRfMacSetup::GetMacDutyCycleThresholdRf()
{
    return m_MacDutyCycleThresholdRf;
}

void CGXDLMSG3PlcHybridRfMacSetup::SetMacDutyCycleThresholdRf(unsigned char value)
{
    m_MacDutyCycleThresholdRf = value;
}

bool CGXDLMSG3PlcHybridRfMacSetup::GetMacDisablePhyRf()
{
    return m_MacDisablePhyRf;
}

void CGXDLMSG3PlcHybridRfMacSetup::SetMacDisablePhyRf(bool value)
{
    m_MacDisablePhyRf = value;
}

unsigned char CGXDLMSG3PlcHybridRfMacSetup::GetMacFrequencyBandRf()
{
    return m_MacFrequencyBandRf;
}

void CGXDLMSG3PlcHybridRfMacSetup::SetMacFrequencyBandRf(unsigned char value)
{
    m_MacFrequencyBandRf = value;
}

unsigned char CGXDLMSG3PlcHybridRfMacSetup::GetMacTransmitAttenRf()
{
    return m_MacTransmitAttenRf;
}

void CGXDLMSG3PlcHybridRfMacSetup::SetMacTransmitAttenRf(unsigned char value)
{
    m_MacTransmitAttenRf = value;
}

unsigned char CGXDLMSG3PlcHybridRfMacSetup::GetMacAdaptivePowerStepRf()
{
    return m_MacAdaptivePowerStepRf;
}

void CGXDLMSG3PlcHybridRfMacSetup::SetMacAdaptivePowerStepRf(unsigned char value)
{
    m_MacAdaptivePowerStepRf = value;
}

unsigned char CGXDLMSG3PlcHybridRfMacSetup::GetMacAdaptivePowerHighBoundRf()
{
    return m_MacAdaptivePowerHighBoundRf;
}

void CGXDLMSG3PlcHybridRfMacSetup::SetMacAdaptivePowerHighBoundRf(unsigned char value)
{
    m_MacAdaptivePowerHighBoundRf = value;
}

unsigned char CGXDLMSG3PlcHybridRfMacSetup::GetMacAdaptivePowerLowBoundRf()
{
    return m_MacAdaptivePowerLowBoundRf;
}

void CGXDLMSG3PlcHybridRfMacSetup::SetMacAdaptivePowerLowBoundRf(unsigned char value)
{
    m_MacAdaptivePowerLowBoundRf = value;
}

unsigned short CGXDLMSG3PlcHybridRfMacSetup::GetMacPosRecentEntriesRf()
{
    return m_MacPosRecentEntriesRf;
}

void CGXDLMSG3PlcHybridRfMacSetup::SetMacPosRecentEntriesRf(unsigned short value)
{
    m_MacPosRecentEntriesRf = value;
}

bool CGXDLMSG3PlcHybridRfMacSetup::GetMacHoppingEnabledRf()
{
    return m_MacHoppingEnabledRf;
}

void CGXDLMSG3PlcHybridRfMacSetup::SetMacHoppingEnabledRf(bool value)
{
    m_MacHoppingEnabledRf = value;
}

unsigned short CGXDLMSG3PlcHybridRfMacSetup::GetMacBroadcastIntervalDurationRf()
{
    return m_MacBroadcastIntervalDurationRf;
}

void CGXDLMSG3PlcHybridRfMacSetup::SetMacBroadcastIntervalDurationRf(unsigned short value)
{
    m_MacBroadcastIntervalDurationRf = value;
}

unsigned char CGXDLMSG3PlcHybridRfMacSetup::GetMacBroadcastSlotDurationRf()
{
    return m_MacBroadcastSlotDurationRf;
}

void CGXDLMSG3PlcHybridRfMacSetup::SetMacBroadcastSlotDurationRf(unsigned char value)
{
    m_MacBroadcastSlotDurationRf = value;
}

unsigned char CGXDLMSG3PlcHybridRfMacSetup::GetMacUnicastSlotDurationRf()
{
    return m_MacUnicastSlotDurationRf;
}

void CGXDLMSG3PlcHybridRfMacSetup::SetMacUnicastSlotDurationRf(unsigned char value)
{
    m_MacUnicastSlotDurationRf = value;
}

std::string& CGXDLMSG3PlcHybridRfMacSetup::GetMacExtendedBitmapRf()
{
    return m_MacExtendedBitmapRf;
}

int CGXDLMSG3PlcHybridRfMacSetup::SetMacExtendedBitmapRf(const std::string& value)
{
    m_MacExtendedBitmapRf = value;
    return 0;
}

unsigned short CGXDLMSG3PlcHybridRfMacSetup::GetMacBeaconRandomizationWindowLengthRf()
{
    return m_MacBeaconRandomizationWindowLengthRf;
}

void CGXDLMSG3PlcHybridRfMacSetup::SetMacBeaconRandomizationWindowLengthRf(unsigned short value)
{
    m_MacBeaconRandomizationWindowLengthRf = value;
}

unsigned char CGXDLMSG3PlcHybridRfMacSetup::GetMacAdditionalChannelScanTimeRf()
{
    return m_MacAdditionalChannelScanTimeRf;
}

void CGXDLMSG3PlcHybridRfMacSetup::SetMacAdditionalChannelScanTimeRf(unsigned char value)
{
    m_MacAdditionalChannelScanTimeRf = value;
}

unsigned char CGXDLMSG3PlcHybridRfMacSetup::GetMacMaxCcaAttemptsRetriesRf()
{
    return m_MacMaxCcaAttemptsRetriesRf;
}

void CGXDLMSG3PlcHybridRfMacSetup::SetMacMaxCcaAttemptsRetriesRf(unsigned char value)
{
    m_MacMaxCcaAttemptsRetriesRf = value;
}

unsigned short CGXDLMSG3PlcHybridRfMacSetup::GetMacMinInterTxIntervalRf()
{
    return m_MacMinInterTxIntervalRf;
}

void CGXDLMSG3PlcHybridRfMacSetup::SetMacMinInterTxIntervalRf(unsigned short value)
{
    m_MacMinInterTxIntervalRf = value;
}

unsigned short CGXDLMSG3PlcHybridRfMacSetup::GetMacInitialRetryTimeRf()
{
    return m_MacInitialRetryTimeRf;
}

void CGXDLMSG3PlcHybridRfMacSetup::SetMacInitialRetryTimeRf(unsigned short value)
{
    m_MacInitialRetryTimeRf = value;
}

unsigned short CGXDLMSG3PlcHybridRfMacSetup::GetMacMaximumRetryTimeRf()
{
    return m_MacMaximumRetryTimeRf;
}

void CGXDLMSG3PlcHybridRfMacSetup::SetMacMaximumRetryTimeRf(unsigned short value)
{
    m_MacMaximumRetryTimeRf = value;
}

unsigned char CGXDLMSG3PlcHybridRfMacSetup::GetMacMaxClockDriftRf()
{
    return m_MacMaxClockDriftRf;
}

void CGXDLMSG3PlcHybridRfMacSetup::SetMacMaxClockDriftRf(unsigned char value)
{
    m_MacMaxClockDriftRf = value;
}

unsigned short CGXDLMSG3PlcHybridRfMacSetup::GetMacFhUnicastScheduleAddressRf()
{
    return m_MacFhUnicastScheduleAddressRf;
}

void CGXDLMSG3PlcHybridRfMacSetup::SetMacFhUnicastScheduleAddressRf(unsigned short value)
{
    m_MacFhUnicastScheduleAddressRf = value;
}

unsigned short CGXDLMSG3PlcHybridRfMacSetup::GetMacFhUnicastSlotNumberRf()
{
    return m_MacFhUnicastSlotNumberRf;
}

void CGXDLMSG3PlcHybridRfMacSetup::SetMacFhUnicastSlotNumberRf(unsigned short value)
{
    m_MacFhUnicastSlotNumberRf = value;
}

unsigned char CGXDLMSG3PlcHybridRfMacSetup::GetMacFhUnicastOffsetRf()
{
    return m_MacFhUnicastOffsetRf;
}

void CGXDLMSG3PlcHybridRfMacSetup::SetMacFhUnicastOffsetRf(unsigned char value)
{
    m_MacFhUnicastOffsetRf = value;
}

unsigned char CGXDLMSG3PlcHybridRfMacSetup::GetMacMinGuardTimeRf()
{
    return m_MacMinGuardTimeRf;
}

void CGXDLMSG3PlcHybridRfMacSetup::SetMacMinGuardTimeRf(unsigned char value)
{
    m_MacMinGuardTimeRf = value;
}

unsigned char CGXDLMSG3PlcHybridRfMacSetup::GetMacMaxBcastResyncWaitUnitRf()
{
    return m_MacMaxBcastResyncWaitUnitRf;
}

void CGXDLMSG3PlcHybridRfMacSetup::SetMacMaxBcastResyncWaitUnitRf(unsigned char value)
{
    m_MacMaxBcastResyncWaitUnitRf = value;
}

int CGXDLMSG3PlcHybridRfMacSetup::GetPosTableEntry(CGXDLMSClient* client, unsigned short shortAddress, std::vector<CGXByteBuffer>& reply)
{
    CGXDLMSVariant argument0(shortAddress);
    CGXDLMSVariant parameters(argument0);
    return CGXDLMSCosemCodec::MethodRequest(client, this, 1, parameters, reply);
}

int CGXDLMSG3PlcHybridRfMacSetup::GetAttributeCount()
{
    switch (m_Version)
    {
    case 0:
    {
        return 15;
    }
    case 1:
    default:
    {
        return 38;
    }
    }
}

int CGXDLMSG3PlcHybridRfMacSetup::GetMethodCount()
{
    return 1;
}

int CGXDLMSG3PlcHybridRfMacSetup::GetDataType(int index, DLMS_DATA_TYPE& type)
{
    if (index == 7 && m_Version == 0)
    {
        type = DLMS_DATA_TYPE_BIT_STRING;
        return 0;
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
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 6:
        type = DLMS_DATA_TYPE_UINT32;
        return 0;
    case 7:
        type = m_MacDuplicateDetectionTtlRf.vt;
        return 0;
    case 8:
        type = DLMS_DATA_TYPE_ARRAY;
        return 0;
    case 9:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 10:
        type = DLMS_DATA_TYPE_UINT16;
        return 0;
    case 11:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 12:
        type = DLMS_DATA_TYPE_UINT16;
        return 0;
    case 13:
        type = DLMS_DATA_TYPE_UINT16;
        return 0;
    case 14:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 15:
        type = DLMS_DATA_TYPE_BOOLEAN;
        return 0;
    case 16:
        type = DLMS_DATA_TYPE_ENUM;
        return 0;
    case 17:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 18:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 19:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 20:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 21:
        type = DLMS_DATA_TYPE_UINT16;
        return 0;
    case 22:
        type = DLMS_DATA_TYPE_BOOLEAN;
        return 0;
    case 23:
        type = DLMS_DATA_TYPE_UINT16;
        return 0;
    case 24:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 25:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 26:
        type = DLMS_DATA_TYPE_BIT_STRING;
        return 0;
    case 27:
        type = DLMS_DATA_TYPE_UINT16;
        return 0;
    case 28:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 29:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 30:
        type = DLMS_DATA_TYPE_UINT16;
        return 0;
    case 31:
        type = DLMS_DATA_TYPE_UINT16;
        return 0;
    case 32:
        type = DLMS_DATA_TYPE_UINT16;
        return 0;
    case 33:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 34:
        type = DLMS_DATA_TYPE_UINT16;
        return 0;
    case 35:
        type = DLMS_DATA_TYPE_UINT16;
        return 0;
    case 36:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 37:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 38:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    }
    return DLMS_ERROR_CODE_INVALID_PARAMETER;
}

void CGXDLMSG3PlcHybridRfMacSetup::GetAttributeIndexToRead(bool all, std::vector<int>& attributes)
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

int CGXDLMSG3PlcHybridRfMacSetup::GetValue(CGXDLMSSettings& settings, CGXDLMSValueEventArg& e)
{
    if (e.GetIndex() == 7 && m_Version == 0)
    {
        unsigned char ttl = (unsigned char)m_MacDuplicateDetectionTtlRf.ToInteger();
        CGXDLMSVariant bits;
        bits.vt = DLMS_DATA_TYPE_BIT_STRING;
        for (int bit = 0; bit != 8; ++bit)
        {
            bits.strVal += (ttl & (1u << bit)) != 0 ? '1' : '0';
        }
        return CGXDLMSCosemCodec::ReturnValue(settings, e, DLMS_DATA_TYPE_BIT_STRING, bits);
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
        value = m_MacMaxBeRf;
        break;
    case 3:
        value = m_MacMaxCsmaBackoffsRf;
        break;
    case 4:
        value = m_MacMaxFrameRetriesRf;
        break;
    case 5:
        value = m_MacMinBeRf;
        break;
    case 6:
        value = m_MacFrameCounterRf;
        break;
    case 7:
        value = m_MacDuplicateDetectionTtlRf;
        break;
    case 8:
        value.vt = DLMS_DATA_TYPE_ARRAY;
        value.Arr = m_MacPosTableRf;
        // Project stored records to the selected interface-class version.
        for (unsigned int index = 0; index != value.Arr.size(); ++index)
        {
            CGXDLMSVariant& row = value.Arr[index];
            if (row.vt == DLMS_DATA_TYPE_STRUCTURE && row.Arr.size() == 12 && m_Version == 0)
            {
                row.Arr.resize(7);
            }
            else if (row.vt == DLMS_DATA_TYPE_STRUCTURE && row.Arr.size() == 7 && m_Version != 0)
            {
                row.Arr.push_back(CGXDLMSVariant((unsigned short)0));
                row.Arr.push_back(CGXDLMSVariant((unsigned char)0));
                row.Arr.push_back(CGXDLMSVariant((unsigned char)0));
                row.Arr.push_back(CGXDLMSVariant((unsigned char)0));
                row.Arr.push_back(CGXDLMSVariant((unsigned char)0));
            }
        }
        ret = CGXDLMSCosemCodec::NormalizeArray(value,
            m_Version == 0 ? "0207120000110011001100110011001100" : "020c1200001100110011001100110011001200001100110011001100", value.Arr);
        break;
    case 9:
        value = m_MacOperatingModeRf;
        break;
    case 10:
        value = m_MacChannelNumberRf;
        break;
    case 11:
        value = m_MacDutyCycleUsageRf;
        break;
    case 12:
        value = m_MacDutyCyclePeriodRf;
        break;
    case 13:
        value = m_MacDutyCycleLimitRf;
        break;
    case 14:
        value = m_MacDutyCycleThresholdRf;
        break;
    case 15:
        value = m_MacDisablePhyRf;
        break;
    case 16:
        value = (unsigned char)m_MacFrequencyBandRf;
        value.vt = DLMS_DATA_TYPE_ENUM;
        break;
    case 17:
        value = m_MacTransmitAttenRf;
        break;
    case 18:
        value = m_MacAdaptivePowerStepRf;
        break;
    case 19:
        value = m_MacAdaptivePowerHighBoundRf;
        break;
    case 20:
        value = m_MacAdaptivePowerLowBoundRf;
        break;
    case 21:
        value = m_MacPosRecentEntriesRf;
        break;
    case 22:
        value = m_MacHoppingEnabledRf;
        break;
    case 23:
        value = m_MacBroadcastIntervalDurationRf;
        break;
    case 24:
        value = m_MacBroadcastSlotDurationRf;
        break;
    case 25:
        value = m_MacUnicastSlotDurationRf;
        break;
    case 26:
        value = m_MacExtendedBitmapRf;
        value.vt = DLMS_DATA_TYPE_BIT_STRING;
        break;
    case 27:
        value = m_MacBeaconRandomizationWindowLengthRf;
        break;
    case 28:
        value = m_MacAdditionalChannelScanTimeRf;
        break;
    case 29:
        value = m_MacMaxCcaAttemptsRetriesRf;
        break;
    case 30:
        value = m_MacMinInterTxIntervalRf;
        break;
    case 31:
        value = m_MacInitialRetryTimeRf;
        break;
    case 32:
        value = m_MacMaximumRetryTimeRf;
        break;
    case 33:
        value = m_MacMaxClockDriftRf;
        break;
    case 34:
        value = m_MacFhUnicastScheduleAddressRf;
        break;
    case 35:
        value = m_MacFhUnicastSlotNumberRf;
        break;
    case 36:
        value = m_MacFhUnicastOffsetRf;
        break;
    case 37:
        value = m_MacMinGuardTimeRf;
        break;
    case 38:
        value = m_MacMaxBcastResyncWaitUnitRf;
        break;
    }
    if (ret != 0)
    {
        return ret;
    }
    return CGXDLMSCosemCodec::ReturnValue(settings, e, type, value);
}

int CGXDLMSG3PlcHybridRfMacSetup::SetValue(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
{
    if (e.GetIndex() == 7 && m_Version == 0)
    {
        if (e.GetValue().vt != DLMS_DATA_TYPE_BIT_STRING || e.GetValue().strVal.size() != 8)
        {
            return DLMS_ERROR_CODE_UNMATCH_TYPE;
        }
        unsigned char ttl = 0;
        for (int bit = 0; bit != 8; ++bit)
        {
            if (e.GetValue().strVal[bit] == '1')
            {
                ttl |= (unsigned char)(1u << bit);
            }
            else if (e.GetValue().strVal[bit] != '0')
            {
                return DLMS_ERROR_CODE_UNMATCH_TYPE;
            }
        }
        m_MacDuplicateDetectionTtlRf = ttl;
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
        m_MacMaxBeRf = (unsigned char)value.bVal;
        break;
    case 3:
        m_MacMaxCsmaBackoffsRf = (unsigned char)value.bVal;
        break;
    case 4:
        m_MacMaxFrameRetriesRf = (unsigned char)value.bVal;
        break;
    case 5:
        m_MacMinBeRf = (unsigned char)value.bVal;
        break;
    case 6:
        m_MacFrameCounterRf = (uint32_t)value.ulVal;
        break;
    case 7:
        m_MacDuplicateDetectionTtlRf = value;
        break;
    case 8:
        return SetMacPosTableRf(value.Arr);
    case 9:
        m_MacOperatingModeRf = (unsigned char)value.bVal;
        break;
    case 10:
        m_MacChannelNumberRf = (unsigned short)value.uiVal;
        break;
    case 11:
        m_MacDutyCycleUsageRf = (unsigned char)value.bVal;
        break;
    case 12:
        m_MacDutyCyclePeriodRf = (unsigned short)value.uiVal;
        break;
    case 13:
        m_MacDutyCycleLimitRf = (unsigned short)value.uiVal;
        break;
    case 14:
        m_MacDutyCycleThresholdRf = (unsigned char)value.bVal;
        break;
    case 15:
        m_MacDisablePhyRf = (bool)value.boolVal;
        break;
    case 16:
        m_MacFrequencyBandRf = (unsigned char)value.bVal;
        break;
    case 17:
        m_MacTransmitAttenRf = (unsigned char)value.bVal;
        break;
    case 18:
        m_MacAdaptivePowerStepRf = (unsigned char)value.bVal;
        break;
    case 19:
        m_MacAdaptivePowerHighBoundRf = (unsigned char)value.bVal;
        break;
    case 20:
        m_MacAdaptivePowerLowBoundRf = (unsigned char)value.bVal;
        break;
    case 21:
        m_MacPosRecentEntriesRf = (unsigned short)value.uiVal;
        break;
    case 22:
        m_MacHoppingEnabledRf = (bool)value.boolVal;
        break;
    case 23:
        m_MacBroadcastIntervalDurationRf = (unsigned short)value.uiVal;
        break;
    case 24:
        m_MacBroadcastSlotDurationRf = (unsigned char)value.bVal;
        break;
    case 25:
        m_MacUnicastSlotDurationRf = (unsigned char)value.bVal;
        break;
    case 26:
        m_MacExtendedBitmapRf = value.strVal;
        break;
    case 27:
        m_MacBeaconRandomizationWindowLengthRf = (unsigned short)value.uiVal;
        break;
    case 28:
        m_MacAdditionalChannelScanTimeRf = (unsigned char)value.bVal;
        break;
    case 29:
        m_MacMaxCcaAttemptsRetriesRf = (unsigned char)value.bVal;
        break;
    case 30:
        m_MacMinInterTxIntervalRf = (unsigned short)value.uiVal;
        break;
    case 31:
        m_MacInitialRetryTimeRf = (unsigned short)value.uiVal;
        break;
    case 32:
        m_MacMaximumRetryTimeRf = (unsigned short)value.uiVal;
        break;
    case 33:
        m_MacMaxClockDriftRf = (unsigned char)value.bVal;
        break;
    case 34:
        m_MacFhUnicastScheduleAddressRf = (unsigned short)value.uiVal;
        break;
    case 35:
        m_MacFhUnicastSlotNumberRf = (unsigned short)value.uiVal;
        break;
    case 36:
        m_MacFhUnicastOffsetRf = (unsigned char)value.bVal;
        break;
    case 37:
        m_MacMinGuardTimeRf = (unsigned char)value.bVal;
        break;
    case 38:
        m_MacMaxBcastResyncWaitUnitRf = (unsigned char)value.bVal;
        break;
    }
    return 0;
}

void CGXDLMSG3PlcHybridRfMacSetup::GetValues(std::vector<std::string>& values)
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

int CGXDLMSG3PlcHybridRfMacSetup::Invoke(CGXDLMSSettings& settings, CGXDLMSValueEventArg& e)
{
    if (e.GetIndex() < 1 || e.GetIndex() > GetMethodCount())
    {
        e.SetError(DLMS_ERROR_CODE_READ_WRITE_DENIED);
        return 0;
    }
    CGXDLMSVariant address;
    if (CGXDLMSCosemCodec::Normalize(e.GetParameters(), DLMS_DATA_TYPE_UINT16, address) != 0)
    {
        e.SetError(DLMS_ERROR_CODE_UNMATCH_TYPE);
        return 0;
    }
    CGXDLMSVariant snapshot;
    int ret = CGXDLMSCosemCodec::ReadAttribute(settings, this, 8, snapshot);
    if (ret != 0)
    {
        e.SetError((DLMS_ERROR_CODE)ret);
        return 0;
    }
    std::vector<CGXDLMSVariant>& table = snapshot.Arr;
    CGXDLMSVariant result;
    result.vt = DLMS_DATA_TYPE_ARRAY;
    for (std::vector<CGXDLMSVariant>::iterator it = table.begin(); it != table.end(); ++it)
    {
        if (it->vt != DLMS_DATA_TYPE_STRUCTURE || it->Arr.empty())
        {
            e.SetError(DLMS_ERROR_CODE_UNMATCH_TYPE);
            return 0;
        }
        if (it->Arr[0].ToInteger() == address.uiVal)
        {
            result.Arr.push_back(*it);
        }
    }
    return CGXDLMSCosemCodec::ReturnValue(settings, e, DLMS_DATA_TYPE_ARRAY, result);
}

#endif //DLMS_IGNORE_G3_PLC_HYBRID_RF_MAC_SETUP
