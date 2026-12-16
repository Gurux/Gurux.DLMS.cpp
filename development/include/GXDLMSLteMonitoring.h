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

#ifndef GXDLMSLTEMONITORING_H
#define GXDLMSLTEMONITORING_H

#include "GXIgnore.h"
#include "GXDLMSObject.h"
#include "GXDLMSCosemEnums.h"

#ifndef DLMS_IGNORE_LTE_MONITORING

class CGXLteNetworkParameters
{
    unsigned short m_T3402;
    unsigned short m_T3412;
    unsigned int m_T3412ext2;
    unsigned short m_T3324;
    unsigned int m_TeDRX;
    unsigned short m_TPTW;
    signed char m_QRxlevMin;
    signed char m_QRxlevMinCE;
    signed char m_QRxLevMinCE1;

public:
    CGXLteNetworkParameters();

    unsigned short GetT3402() const;
    void SetT3402(unsigned short value);

    unsigned short GetT3412() const;
    void SetT3412(unsigned short value);

    unsigned int GetT3412ext2() const;
    void SetT3412ext2(unsigned int value);

    unsigned short GetT3324() const;
    void SetT3324(unsigned short value);

    unsigned int GetTeDRX() const;
    void SetTeDRX(unsigned int value);

    unsigned short GetTPTW() const;
    void SetTPTW(unsigned short value);

    signed char GetQRxlevMin() const;
    void SetQRxlevMin(signed char value);

    signed char GetQRxlevMinCE() const;
    void SetQRxlevMinCE(signed char value);

    signed char GetQRxLevMinCE1() const;
    void SetQRxLevMinCE1(signed char value);
};

class CGXLteQualityOfService
{
    signed char m_SignalQuality;
    signed char m_SignalLevel;
    signed char m_SignalToNoiseRatio;
    unsigned char m_CoverageEnhancement;

public:
    CGXLteQualityOfService();

    signed char GetSignalQuality() const;
    void SetSignalQuality(signed char value);

    signed char GetSignalLevel() const;
    void SetSignalLevel(signed char value);

    signed char GetSignalToNoiseRatio() const;
    void SetSignalToNoiseRatio(signed char value);

    unsigned char GetCoverageEnhancement() const;
    void SetCoverageEnhancement(unsigned char value);
};

/**
 * @brief COSEM interface class 151: LteMonitoring.
 * @note Instances own their values. Callers synchronize concurrent access.
 */
class CGXDLMSLteMonitoring : public CGXDLMSObject
{
    static int Assign(CGXLteNetworkParameters& data, const CGXDLMSVariant& value);
    static int Assign(CGXLteQualityOfService& data, const CGXDLMSVariant& value);

    void Initialize();
    /** COSEM STRUCTURE value for NetworkParameters. */
    CGXLteNetworkParameters m_NetworkParameters;
    /** COSEM STRUCTURE value for QualityOfService. */
    CGXLteQualityOfService m_QualityOfService;

public:
    /** @brief Initializes the standard logical-name instance. */
    CGXDLMSLteMonitoring();
    /** @brief Initializes a logical-name instance. @param ln Six-component OBIS name. */
    CGXDLMSLteMonitoring(std::string ln);
    /** @brief Initializes an instance. @param ln OBIS name. @param sn Short-name base address. */
    CGXDLMSLteMonitoring(std::string ln, unsigned short sn);

    /** @brief Returns NetworkParameters (COSEM STRUCTURE).
     * @return Object-owned value; the reference expires with this instance. */
    CGXLteNetworkParameters& GetNetworkParameters();
    /** @brief Updates NetworkParameters.
     * @param value STRUCTURE protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetNetworkParameters(const CGXDLMSVariant& value);
    /** Copy the typed NetworkParameters without constructing a protocol value. */
    int SetNetworkParameters(const CGXLteNetworkParameters& value);

    /** @brief Returns QualityOfService (COSEM STRUCTURE).
     * @return Object-owned value; the reference expires with this instance. */
    CGXLteQualityOfService& GetQualityOfService();
    /** @brief Updates QualityOfService.
     * @param value STRUCTURE protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetQualityOfService(const CGXDLMSVariant& value);
    /** Copy the typed QualityOfService without constructing a protocol value. */
    int SetQualityOfService(const CGXLteQualityOfService& value);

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

#endif //DLMS_IGNORE_LTE_MONITORING
#endif //GXDLMSLTEMONITORING_H
