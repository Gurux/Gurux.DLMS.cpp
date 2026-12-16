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

#ifndef GXDLMSSENSORMANAGER_H
#define GXDLMSSENSORMANAGER_H

#include "GXIgnore.h"
#include "GXDLMSObject.h"
#include "GXDLMSMonitoredValue.h"
#include "GXDLMSCosemEnums.h"

class CGXDLMSClient;

#ifndef DLMS_IGNORE_SENSOR_MANAGER

/**
 * @brief COSEM interface class 67: SensorManager.
 * @note Instances own their values. Callers synchronize concurrent access.
 */
class CGXDLMSSensorManager : public CGXDLMSObject
{
    void Initialize();
    /** Application-configured reset value; NONE means an unspecified value. */
    CGXDLMSVariant m_DefaultRawValue;
    /** COSEM OCTET_STRING value for SerialNumber. */
    CGXByteBuffer m_SerialNumber;
    /** COSEM OCTET_STRING value for MetrologicalIdentification. */
    CGXByteBuffer m_MetrologicalIdentification;
    /** COSEM ENUM value for OutputType. */
    DLMS_SENSOR_OUTPUT_TYPE m_OutputType;
    /** COSEM OCTET_STRING value for AdjustmentMethod. */
    CGXByteBuffer m_AdjustmentMethod;
    /** COSEM ENUM value for SealingMethod. */
    DLMS_SENSOR_SEALING_METHOD m_SealingMethod;
    /** COSEM NONE value for RawValue. */
    CGXDLMSVariant m_RawValue;
    signed char m_Scaler;
    unsigned char m_Unit;
    /** COSEM NONE value for Status. */
    CGXDLMSVariant m_Status;
    /** COSEM DATETIME value for CaptureTime. */
    CGXDateTime m_CaptureTime;
    /** COSEM ARRAY value for RawValueThresholds. */
    std::vector<CGXDLMSVariant> m_RawValueThresholds;
    /** COSEM ARRAY value for RawValueActions. */
    std::vector<CGXDLMSVariant> m_RawValueActions;
    /** COSEM STRUCTURE value for ProcessedValue. */
    CGXDLMSMonitoredValue m_ProcessedValue;
    /** COSEM ARRAY value for ProcessedValueThresholds. */
    std::vector<CGXDLMSVariant> m_ProcessedValueThresholds;
    /** COSEM ARRAY value for ProcessedValueActions. */
    std::vector<CGXDLMSVariant> m_ProcessedValueActions;

public:
    /** @brief Returns the raw value restored by reset. */
    CGXDLMSVariant& GetDefaultRawValue();
    /** @brief Configures the reset value. @param value Decoded sensor value. */
    void SetDefaultRawValue(const CGXDLMSVariant& value);
    /** @brief Initializes the standard logical-name instance. */
    CGXDLMSSensorManager();
    /** @brief Initializes a logical-name instance. @param ln Six-component OBIS name. */
    CGXDLMSSensorManager(std::string ln);
    /** @brief Initializes an instance. @param ln OBIS name. @param sn Short-name base address. */
    CGXDLMSSensorManager(std::string ln, unsigned short sn);

    /** @brief Returns SerialNumber (COSEM OCTET_STRING).
     * @return Object-owned value; the reference expires with this instance. */
    CGXByteBuffer& GetSerialNumber();
    /** @brief Updates SerialNumber.
     * @param value OCTET_STRING protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetSerialNumber(const CGXByteBuffer& value);

    /** @brief Returns MetrologicalIdentification (COSEM OCTET_STRING).
     * @return Object-owned value; the reference expires with this instance. */
    CGXByteBuffer& GetMetrologicalIdentification();
    /** @brief Updates MetrologicalIdentification.
     * @param value OCTET_STRING protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetMetrologicalIdentification(const CGXByteBuffer& value);

    /** @brief Returns OutputType (COSEM ENUM).
     * @return Current protocol value. */
    DLMS_SENSOR_OUTPUT_TYPE GetOutputType();
    /** @brief Updates OutputType.
     * @param value ENUM protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetOutputType(DLMS_SENSOR_OUTPUT_TYPE value);

    /** @brief Returns AdjustmentMethod (COSEM OCTET_STRING).
     * @return Object-owned value; the reference expires with this instance. */
    CGXByteBuffer& GetAdjustmentMethod();
    /** @brief Updates AdjustmentMethod.
     * @param value OCTET_STRING protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetAdjustmentMethod(const CGXByteBuffer& value);

    /** @brief Returns SealingMethod (COSEM ENUM).
     * @return Current protocol value. */
    DLMS_SENSOR_SEALING_METHOD GetSealingMethod();
    /** @brief Updates SealingMethod.
     * @param value ENUM protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetSealingMethod(DLMS_SENSOR_SEALING_METHOD value);

    /** @brief Returns RawValue (COSEM NONE).
     * @return Object-owned value; the reference expires with this instance. */
    CGXDLMSVariant& GetRawValue();
    /** @brief Updates RawValue.
     * @param value NONE protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetRawValue(const CGXDLMSVariant& value);

    /** Scaling factor expressed as 10 raised to the COSEM exponent. */
    double GetScaler();
    void SetScaler(double value);
    int GetUnit();
    void SetUnit(unsigned char value);

    /** @brief Updates ScalerUnit.
     * @param value STRUCTURE protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetScalerUnit(const CGXDLMSVariant& value);

    /** @brief Returns Status (COSEM NONE).
     * @return Object-owned value; the reference expires with this instance. */
    CGXDLMSVariant& GetStatus();
    /** @brief Updates Status.
     * @param value NONE protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetStatus(const CGXDLMSVariant& value);

    /** @brief Returns CaptureTime (COSEM DATETIME).
     * @return Object-owned value; the reference expires with this instance. */
    CGXDateTime& GetCaptureTime();
    /** @brief Updates CaptureTime.
     * @param value DATETIME protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetCaptureTime(const CGXDLMSVariant& value);
    /** Copy the typed CaptureTime without constructing a protocol value. */
    int SetCaptureTime(const CGXDateTime& value);

    /** @brief Returns RawValueThresholds (COSEM ARRAY).
     * @return Object-owned value; the reference expires with this instance. */
    std::vector<CGXDLMSVariant>& GetRawValueThresholds();
    /** @brief Updates RawValueThresholds.
     * @param value ARRAY protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetRawValueThresholds(const std::vector<CGXDLMSVariant>& value);

    /** @brief Returns RawValueActions (COSEM ARRAY).
     * @return Object-owned value; the reference expires with this instance. */
    std::vector<CGXDLMSVariant>& GetRawValueActions();
    /** @brief Updates RawValueActions.
     * @param value ARRAY protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetRawValueActions(const std::vector<CGXDLMSVariant>& value);

    /** @brief Returns ProcessedValue (COSEM STRUCTURE).
     * @return Object-owned value; the reference expires with this instance. */
    CGXDLMSMonitoredValue& GetProcessedValue();
    /** @brief Updates ProcessedValue.
     * @param value STRUCTURE protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetProcessedValue(const CGXDLMSVariant& value);
    /** Copy the typed ProcessedValue without constructing a protocol value. */
    int SetProcessedValue(const CGXDLMSMonitoredValue& value);

    /** @brief Returns ProcessedValueThresholds (COSEM ARRAY).
     * @return Object-owned value; the reference expires with this instance. */
    std::vector<CGXDLMSVariant>& GetProcessedValueThresholds();
    /** @brief Updates ProcessedValueThresholds.
     * @param value ARRAY protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetProcessedValueThresholds(const std::vector<CGXDLMSVariant>& value);

    /** @brief Returns ProcessedValueActions (COSEM ARRAY).
     * @return Object-owned value; the reference expires with this instance. */
    std::vector<CGXDLMSVariant>& GetProcessedValueActions();
    /** @brief Updates ProcessedValueActions.
     * @param value ARRAY protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetProcessedValueActions(const std::vector<CGXDLMSVariant>& value);

    /** @brief Encodes COSEM action 1: Reset; performs no I/O.
     * @param client Client used to frame the request; must not be NULL.

     * @param reply Receives the request frames that the application sends.
     * @return Zero on success, or a DLMS validation/encoding error. */
    int Reset(CGXDLMSClient* client, std::vector<CGXByteBuffer>& reply);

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

#endif //DLMS_IGNORE_SENSOR_MANAGER
#endif //GXDLMSSENSORMANAGER_H
