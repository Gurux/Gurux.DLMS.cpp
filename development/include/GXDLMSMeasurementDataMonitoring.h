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

#ifndef GXDLMSMEASUREMENTDATAMONITORING_H
#define GXDLMSMEASUREMENTDATAMONITORING_H

#include "GXIgnore.h"
#include "GXDLMSObject.h"
#include "GXDLMSCosemEnums.h"

class CGXDLMSClient;

#ifndef DLMS_IGNORE_MEASUREMENT_DATA_MONITORING

class CGXDLMSMeasurementTriggerSource
{
    unsigned char m_Origin;
    unsigned short m_Cause;

public:
    CGXDLMSMeasurementTriggerSource();

    unsigned char GetOrigin() const;
    void SetOrigin(unsigned char value);

    unsigned short GetCause() const;
    void SetCause(unsigned short value);
};

/**
 * @brief COSEM interface class 66: MeasurementDataMonitoring.
 * @note Instances own their values. Callers synchronize concurrent access.
 */
class CGXDLMSMeasurementDataMonitoring : public CGXDLMSObject
{
    static int Assign(CGXDLMSMeasurementTriggerSource& data, const CGXDLMSVariant& value);

    void Initialize();
    /** COSEM dynamic value for WaveformData. */
    CGXDLMSVariant m_WaveformData;
    /** Numeric element type retained for an empty compact array. */
    DLMS_DATA_TYPE m_WaveformDataType;
    /** COSEM UINT64 value for TriggerTime. */
    uint64_t m_TriggerTime;
    /** COSEM STRUCTURE value for TriggerSource. */
    CGXDLMSMeasurementTriggerSource m_TriggerSource;
    /** COSEM ENUM value for Status. */
    unsigned char m_Status;
    /** COSEM UINT32 value for SamplingRate. */
    uint32_t m_SamplingRate;
    /** COSEM UINT32 value for NumberOfSamplesBeforeTrigger. */
    uint32_t m_NumberOfSamplesBeforeTrigger;
    /** COSEM UINT32 value for NumberOfSamplesAfterTrigger. */
    uint32_t m_NumberOfSamplesAfterTrigger;
    signed char m_Scaler;
    unsigned char m_Unit;

protected:
    /** @brief Resets an attached sampler. The default has no sampler. */
    virtual bool ResetCapture();
    /** @brief Starts attached acquisition. The default has no sampler. */
    virtual bool TriggerCapture();

public:
    /** @brief Returns the compact-array sample type. */
    DLMS_DATA_TYPE GetWaveformDataType();
    /** @brief Selects a numeric compact-array sample type.
     * @param value Numeric A-XDR type used for each waveform sample.
     * @return Zero on success, or INVALID_PARAMETER for a nonnumeric type. */
    int SetWaveformDataType(DLMS_DATA_TYPE value);
    /** @brief Initializes the standard logical-name instance. */
    CGXDLMSMeasurementDataMonitoring();
    /** @brief Initializes a logical-name instance. @param ln Six-component OBIS name. */
    CGXDLMSMeasurementDataMonitoring(std::string ln);
    /** @brief Initializes an instance. @param ln OBIS name. @param sn Short-name base address. */
    CGXDLMSMeasurementDataMonitoring(std::string ln, unsigned short sn);

    /** @brief Returns WaveformData (COSEM dynamic).
     * @return Object-owned value; the reference expires with this instance. */
    CGXDLMSVariant& GetWaveformData();
    /** @brief Updates WaveformData.
     * @param value Dynamically typed protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetWaveformData(const CGXDLMSVariant& value);

    /** @brief Returns TriggerTime (COSEM UINT64).
     * @return Current protocol value. */
    uint64_t GetTriggerTime();
    /** @brief Updates TriggerTime.
     * @param value UINT64 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetTriggerTime(uint64_t value);

    /** @brief Returns TriggerSource (COSEM STRUCTURE).
     * @return Object-owned value; the reference expires with this instance. */
    CGXDLMSMeasurementTriggerSource& GetTriggerSource();
    /** @brief Updates TriggerSource.
     * @param value STRUCTURE protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetTriggerSource(const CGXDLMSVariant& value);
    /** Copy the typed TriggerSource without constructing a protocol value. */
    int SetTriggerSource(const CGXDLMSMeasurementTriggerSource& value);

    /** @brief Returns Status (COSEM ENUM).
     * @return Current protocol value. */
    unsigned char GetStatus();
    /** @brief Updates Status.
     * @param value ENUM protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetStatus(unsigned char value);

    /** @brief Returns SamplingRate (COSEM UINT32).
     * @return Current protocol value. */
    uint32_t GetSamplingRate();
    /** @brief Updates SamplingRate.
     * @param value UINT32 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetSamplingRate(uint32_t value);

    /** @brief Returns NumberOfSamplesBeforeTrigger (COSEM UINT32).
     * @return Current protocol value. */
    uint32_t GetNumberOfSamplesBeforeTrigger();
    /** @brief Updates NumberOfSamplesBeforeTrigger.
     * @param value UINT32 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetNumberOfSamplesBeforeTrigger(uint32_t value);

    /** @brief Returns NumberOfSamplesAfterTrigger (COSEM UINT32).
     * @return Current protocol value. */
    uint32_t GetNumberOfSamplesAfterTrigger();
    /** @brief Updates NumberOfSamplesAfterTrigger.
     * @param value UINT32 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetNumberOfSamplesAfterTrigger(uint32_t value);

    /** Scaling factor expressed as 10 raised to the COSEM exponent. */
    double GetScaler();
    void SetScaler(double value);
    int GetUnit();
    void SetUnit(unsigned char value);

    /** @brief Updates ScalerUnit.
     * @param value STRUCTURE protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetScalerUnit(const CGXDLMSVariant& value);

    /** @brief Encodes COSEM action 1: Reset; performs no I/O.
     * @param client Client used to frame the request; must not be NULL.

     * @param reply Receives the request frames that the application sends.
     * @return Zero on success, or a DLMS validation/encoding error. */
    int Reset(CGXDLMSClient* client, std::vector<CGXByteBuffer>& reply);

    /** @brief Encodes COSEM action 2: Trigger; performs no I/O.
     * @param client Client used to frame the request; must not be NULL.

     * @param reply Receives the request frames that the application sends.
     * @return Zero on success, or a DLMS validation/encoding error. */
    int Trigger(CGXDLMSClient* client, std::vector<CGXByteBuffer>& reply);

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

#endif //DLMS_IGNORE_MEASUREMENT_DATA_MONITORING
#endif //GXDLMSMEASUREMENTDATAMONITORING_H
