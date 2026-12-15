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

#ifndef GXDLMSG3PLCHYBRIDRFMACSETUP_H
#define GXDLMSG3PLCHYBRIDRFMACSETUP_H

#include "GXIgnore.h"
#include "GXDLMSObject.h"
#include "GXDLMSCosemEnums.h"

class CGXDLMSClient;

#ifndef DLMS_IGNORE_G3_PLC_HYBRID_RF_MAC_SETUP

/**
 * @brief COSEM interface class 161: G3PlcHybridRfMacSetup.
 * @note Composite attributes retain their decoded COSEM array/structure types.
 *       Instances own their values; callers synchronize concurrent access.
 */
class CGXDLMSG3PlcHybridRfMacSetup : public CGXDLMSObject
{
    void Initialize();
    /** COSEM UINT8 value for MacMaxBeRf. */
    unsigned char m_MacMaxBeRf;
    /** COSEM UINT8 value for MacMaxCsmaBackoffsRf. */
    unsigned char m_MacMaxCsmaBackoffsRf;
    /** COSEM UINT8 value for MacMaxFrameRetriesRf. */
    unsigned char m_MacMaxFrameRetriesRf;
    /** COSEM UINT8 value for MacMinBeRf. */
    unsigned char m_MacMinBeRf;
    /** COSEM UINT32 value for MacFrameCounterRf. */
    uint32_t m_MacFrameCounterRf;
    /** COSEM UINT8 value for MacDuplicateDetectionTtlRf. */
    CGXDLMSVariant m_MacDuplicateDetectionTtlRf;
    /** COSEM ARRAY value for MacPosTableRf. */
    std::vector<CGXDLMSVariant> m_MacPosTableRf;
    /** COSEM UINT8 value for MacOperatingModeRf. */
    unsigned char m_MacOperatingModeRf;
    /** COSEM UINT16 value for MacChannelNumberRf. */
    unsigned short m_MacChannelNumberRf;
    /** COSEM UINT8 value for MacDutyCycleUsageRf. */
    unsigned char m_MacDutyCycleUsageRf;
    /** COSEM UINT16 value for MacDutyCyclePeriodRf. */
    unsigned short m_MacDutyCyclePeriodRf;
    /** COSEM UINT16 value for MacDutyCycleLimitRf. */
    unsigned short m_MacDutyCycleLimitRf;
    /** COSEM UINT8 value for MacDutyCycleThresholdRf. */
    unsigned char m_MacDutyCycleThresholdRf;
    /** COSEM BOOLEAN value for MacDisablePhyRf. */
    bool m_MacDisablePhyRf;
    /** COSEM ENUM value for MacFrequencyBandRf. */
    unsigned char m_MacFrequencyBandRf;
    /** COSEM UINT8 value for MacTransmitAttenRf. */
    unsigned char m_MacTransmitAttenRf;
    /** COSEM UINT8 value for MacAdaptivePowerStepRf. */
    unsigned char m_MacAdaptivePowerStepRf;
    /** COSEM UINT8 value for MacAdaptivePowerHighBoundRf. */
    unsigned char m_MacAdaptivePowerHighBoundRf;
    /** COSEM UINT8 value for MacAdaptivePowerLowBoundRf. */
    unsigned char m_MacAdaptivePowerLowBoundRf;
    /** COSEM UINT16 value for MacPosRecentEntriesRf. */
    unsigned short m_MacPosRecentEntriesRf;
    /** COSEM BOOLEAN value for MacHoppingEnabledRf. */
    bool m_MacHoppingEnabledRf;
    /** COSEM UINT16 value for MacBroadcastIntervalDurationRf. */
    unsigned short m_MacBroadcastIntervalDurationRf;
    /** COSEM UINT8 value for MacBroadcastSlotDurationRf. */
    unsigned char m_MacBroadcastSlotDurationRf;
    /** COSEM UINT8 value for MacUnicastSlotDurationRf. */
    unsigned char m_MacUnicastSlotDurationRf;
    /** COSEM BIT_STRING value for MacExtendedBitmapRf. */
    std::string m_MacExtendedBitmapRf;
    /** COSEM UINT16 value for MacBeaconRandomizationWindowLengthRf. */
    unsigned short m_MacBeaconRandomizationWindowLengthRf;
    /** COSEM UINT8 value for MacAdditionalChannelScanTimeRf. */
    unsigned char m_MacAdditionalChannelScanTimeRf;
    /** COSEM UINT8 value for MacMaxCcaAttemptsRetriesRf. */
    unsigned char m_MacMaxCcaAttemptsRetriesRf;
    /** COSEM UINT16 value for MacMinInterTxIntervalRf. */
    unsigned short m_MacMinInterTxIntervalRf;
    /** COSEM UINT16 value for MacInitialRetryTimeRf. */
    unsigned short m_MacInitialRetryTimeRf;
    /** COSEM UINT16 value for MacMaximumRetryTimeRf. */
    unsigned short m_MacMaximumRetryTimeRf;
    /** COSEM UINT8 value for MacMaxClockDriftRf. */
    unsigned char m_MacMaxClockDriftRf;
    /** COSEM UINT16 value for MacFhUnicastScheduleAddressRf. */
    unsigned short m_MacFhUnicastScheduleAddressRf;
    /** COSEM UINT16 value for MacFhUnicastSlotNumberRf. */
    unsigned short m_MacFhUnicastSlotNumberRf;
    /** COSEM UINT8 value for MacFhUnicastOffsetRf. */
    unsigned char m_MacFhUnicastOffsetRf;
    /** COSEM UINT8 value for MacMinGuardTimeRf. */
    unsigned char m_MacMinGuardTimeRf;
    /** COSEM UINT8 value for MacMaxBcastResyncWaitUnitRf. */
    unsigned char m_MacMaxBcastResyncWaitUnitRf;

public:
    /** @brief Initializes the standard logical-name instance. */
    CGXDLMSG3PlcHybridRfMacSetup();
    /** @brief Initializes a logical-name instance. @param ln Six-component OBIS name. */
    CGXDLMSG3PlcHybridRfMacSetup(std::string ln);
    /** @brief Initializes an instance. @param ln OBIS name. @param sn Short-name base address. */
    CGXDLMSG3PlcHybridRfMacSetup(std::string ln, unsigned short sn);

    /** @brief Returns MacMaxBeRf (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetMacMaxBeRf();
    /** @brief Updates MacMaxBeRf.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMacMaxBeRf(unsigned char value);

    /** @brief Returns MacMaxCsmaBackoffsRf (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetMacMaxCsmaBackoffsRf();
    /** @brief Updates MacMaxCsmaBackoffsRf.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMacMaxCsmaBackoffsRf(unsigned char value);

    /** @brief Returns MacMaxFrameRetriesRf (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetMacMaxFrameRetriesRf();
    /** @brief Updates MacMaxFrameRetriesRf.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMacMaxFrameRetriesRf(unsigned char value);

    /** @brief Returns MacMinBeRf (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetMacMinBeRf();
    /** @brief Updates MacMinBeRf.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMacMinBeRf(unsigned char value);

    /** @brief Returns MacFrameCounterRf (COSEM UINT32).
     * @return Current protocol value. */
    uint32_t GetMacFrameCounterRf();
    /** @brief Updates MacFrameCounterRf.
     * @param value UINT32 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMacFrameCounterRf(uint32_t value);

    /** @brief Returns MacDuplicateDetectionTtlRf (COSEM UINT8).
     * @return Object-owned value; the reference expires with this instance. */
    CGXDLMSVariant& GetMacDuplicateDetectionTtlRf();
    /** @brief Updates MacDuplicateDetectionTtlRf.
     * @param value UINT8 protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetMacDuplicateDetectionTtlRf(const CGXDLMSVariant& value);

    /** @brief Returns MacPosTableRf (COSEM ARRAY).
     * @return Object-owned value; the reference expires with this instance. */
    std::vector<CGXDLMSVariant>& GetMacPosTableRf();
    /** @brief Updates MacPosTableRf.
     * @param value ARRAY protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetMacPosTableRf(const std::vector<CGXDLMSVariant>& value);

    /** @brief Returns MacOperatingModeRf (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetMacOperatingModeRf();
    /** @brief Updates MacOperatingModeRf.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMacOperatingModeRf(unsigned char value);

    /** @brief Returns MacChannelNumberRf (COSEM UINT16).
     * @return Current protocol value. */
    unsigned short GetMacChannelNumberRf();
    /** @brief Updates MacChannelNumberRf.
     * @param value UINT16 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMacChannelNumberRf(unsigned short value);

    /** @brief Returns MacDutyCycleUsageRf (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetMacDutyCycleUsageRf();
    /** @brief Updates MacDutyCycleUsageRf.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMacDutyCycleUsageRf(unsigned char value);

    /** @brief Returns MacDutyCyclePeriodRf (COSEM UINT16).
     * @return Current protocol value. */
    unsigned short GetMacDutyCyclePeriodRf();
    /** @brief Updates MacDutyCyclePeriodRf.
     * @param value UINT16 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMacDutyCyclePeriodRf(unsigned short value);

    /** @brief Returns MacDutyCycleLimitRf (COSEM UINT16).
     * @return Current protocol value. */
    unsigned short GetMacDutyCycleLimitRf();
    /** @brief Updates MacDutyCycleLimitRf.
     * @param value UINT16 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMacDutyCycleLimitRf(unsigned short value);

    /** @brief Returns MacDutyCycleThresholdRf (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetMacDutyCycleThresholdRf();
    /** @brief Updates MacDutyCycleThresholdRf.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMacDutyCycleThresholdRf(unsigned char value);

    /** @brief Returns MacDisablePhyRf (COSEM BOOLEAN).
     * @return Current protocol value. */
    bool GetMacDisablePhyRf();
    /** @brief Updates MacDisablePhyRf.
     * @param value BOOLEAN protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMacDisablePhyRf(bool value);

    /** @brief Returns MacFrequencyBandRf (COSEM ENUM).
     * @return Current protocol value. */
    unsigned char GetMacFrequencyBandRf();
    /** @brief Updates MacFrequencyBandRf.
     * @param value ENUM protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMacFrequencyBandRf(unsigned char value);

    /** @brief Returns MacTransmitAttenRf (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetMacTransmitAttenRf();
    /** @brief Updates MacTransmitAttenRf.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMacTransmitAttenRf(unsigned char value);

    /** @brief Returns MacAdaptivePowerStepRf (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetMacAdaptivePowerStepRf();
    /** @brief Updates MacAdaptivePowerStepRf.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMacAdaptivePowerStepRf(unsigned char value);

    /** @brief Returns MacAdaptivePowerHighBoundRf (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetMacAdaptivePowerHighBoundRf();
    /** @brief Updates MacAdaptivePowerHighBoundRf.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMacAdaptivePowerHighBoundRf(unsigned char value);

    /** @brief Returns MacAdaptivePowerLowBoundRf (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetMacAdaptivePowerLowBoundRf();
    /** @brief Updates MacAdaptivePowerLowBoundRf.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMacAdaptivePowerLowBoundRf(unsigned char value);

    /** @brief Returns MacPosRecentEntriesRf (COSEM UINT16).
     * @return Current protocol value. */
    unsigned short GetMacPosRecentEntriesRf();
    /** @brief Updates MacPosRecentEntriesRf.
     * @param value UINT16 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMacPosRecentEntriesRf(unsigned short value);

    /** @brief Returns MacHoppingEnabledRf (COSEM BOOLEAN).
     * @return Current protocol value. */
    bool GetMacHoppingEnabledRf();
    /** @brief Updates MacHoppingEnabledRf.
     * @param value BOOLEAN protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMacHoppingEnabledRf(bool value);

    /** @brief Returns MacBroadcastIntervalDurationRf (COSEM UINT16).
     * @return Current protocol value. */
    unsigned short GetMacBroadcastIntervalDurationRf();
    /** @brief Updates MacBroadcastIntervalDurationRf.
     * @param value UINT16 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMacBroadcastIntervalDurationRf(unsigned short value);

    /** @brief Returns MacBroadcastSlotDurationRf (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetMacBroadcastSlotDurationRf();
    /** @brief Updates MacBroadcastSlotDurationRf.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMacBroadcastSlotDurationRf(unsigned char value);

    /** @brief Returns MacUnicastSlotDurationRf (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetMacUnicastSlotDurationRf();
    /** @brief Updates MacUnicastSlotDurationRf.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMacUnicastSlotDurationRf(unsigned char value);

    /** @brief Returns MacExtendedBitmapRf (COSEM BIT_STRING).
     * @return Object-owned value; the reference expires with this instance. */
    std::string& GetMacExtendedBitmapRf();
    /** @brief Updates MacExtendedBitmapRf.
     * @param value BIT_STRING protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetMacExtendedBitmapRf(const std::string& value);

    /** @brief Returns MacBeaconRandomizationWindowLengthRf (COSEM UINT16).
     * @return Current protocol value. */
    unsigned short GetMacBeaconRandomizationWindowLengthRf();
    /** @brief Updates MacBeaconRandomizationWindowLengthRf.
     * @param value UINT16 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMacBeaconRandomizationWindowLengthRf(unsigned short value);

    /** @brief Returns MacAdditionalChannelScanTimeRf (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetMacAdditionalChannelScanTimeRf();
    /** @brief Updates MacAdditionalChannelScanTimeRf.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMacAdditionalChannelScanTimeRf(unsigned char value);

    /** @brief Returns MacMaxCcaAttemptsRetriesRf (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetMacMaxCcaAttemptsRetriesRf();
    /** @brief Updates MacMaxCcaAttemptsRetriesRf.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMacMaxCcaAttemptsRetriesRf(unsigned char value);

    /** @brief Returns MacMinInterTxIntervalRf (COSEM UINT16).
     * @return Current protocol value. */
    unsigned short GetMacMinInterTxIntervalRf();
    /** @brief Updates MacMinInterTxIntervalRf.
     * @param value UINT16 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMacMinInterTxIntervalRf(unsigned short value);

    /** @brief Returns MacInitialRetryTimeRf (COSEM UINT16).
     * @return Current protocol value. */
    unsigned short GetMacInitialRetryTimeRf();
    /** @brief Updates MacInitialRetryTimeRf.
     * @param value UINT16 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMacInitialRetryTimeRf(unsigned short value);

    /** @brief Returns MacMaximumRetryTimeRf (COSEM UINT16).
     * @return Current protocol value. */
    unsigned short GetMacMaximumRetryTimeRf();
    /** @brief Updates MacMaximumRetryTimeRf.
     * @param value UINT16 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMacMaximumRetryTimeRf(unsigned short value);

    /** @brief Returns MacMaxClockDriftRf (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetMacMaxClockDriftRf();
    /** @brief Updates MacMaxClockDriftRf.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMacMaxClockDriftRf(unsigned char value);

    /** @brief Returns MacFhUnicastScheduleAddressRf (COSEM UINT16).
     * @return Current protocol value. */
    unsigned short GetMacFhUnicastScheduleAddressRf();
    /** @brief Updates MacFhUnicastScheduleAddressRf.
     * @param value UINT16 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMacFhUnicastScheduleAddressRf(unsigned short value);

    /** @brief Returns MacFhUnicastSlotNumberRf (COSEM UINT16).
     * @return Current protocol value. */
    unsigned short GetMacFhUnicastSlotNumberRf();
    /** @brief Updates MacFhUnicastSlotNumberRf.
     * @param value UINT16 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMacFhUnicastSlotNumberRf(unsigned short value);

    /** @brief Returns MacFhUnicastOffsetRf (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetMacFhUnicastOffsetRf();
    /** @brief Updates MacFhUnicastOffsetRf.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMacFhUnicastOffsetRf(unsigned char value);

    /** @brief Returns MacMinGuardTimeRf (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetMacMinGuardTimeRf();
    /** @brief Updates MacMinGuardTimeRf.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMacMinGuardTimeRf(unsigned char value);

    /** @brief Returns MacMaxBcastResyncWaitUnitRf (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetMacMaxBcastResyncWaitUnitRf();
    /** @brief Updates MacMaxBcastResyncWaitUnitRf.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMacMaxBcastResyncWaitUnitRf(unsigned char value);

    /** @brief Encodes COSEM action 1: GetPosTableEntry; performs no I/O.
     * @param client Client used to frame the request; must not be NULL.
     * @param shortAddress Protocol argument (ushort).
     * @param reply Receives the request frames that the application sends.
     * @return Zero on success, or a DLMS validation/encoding error. */
    int GetPosTableEntry(CGXDLMSClient* client, unsigned short shortAddress, std::vector<CGXByteBuffer>& reply);

    /** @brief Number of attributes in the selected version. */
    int GetAttributeCount();
    /** @brief Number of methods in the selected version. */
    int GetMethodCount();
    /** @brief Replaces values with the attribute values in protocol order. */
    void GetValues(std::vector<std::string>& values);
    /** @brief Appends all attributes, or only readable attributes when all is false. */
    void GetAttributeIndexToRead(bool all, std::vector<int>& attributes);
    /** @brief Returns the wire type; rejects unsupported attribute indices. */
    int GetDataType(int index, DLMS_DATA_TYPE& type);
    /** @brief Reads an attribute; composite values are returned as encoded A-XDR. */
    int GetValue(CGXDLMSSettings& settings, CGXDLMSValueEventArg& e);
    /** @brief Updates a decoded attribute after checking its protocol type. */
    int SetValue(CGXDLMSSettings& settings, CGXDLMSValueEventArg& e);
    /** @brief Executes a supported COSEM action; reports access errors in e. */
    int Invoke(CGXDLMSSettings& settings, CGXDLMSValueEventArg& e);
};

#endif //DLMS_IGNORE_G3_PLC_HYBRID_RF_MAC_SETUP
#endif //GXDLMSG3PLCHYBRIDRFMACSETUP_H
