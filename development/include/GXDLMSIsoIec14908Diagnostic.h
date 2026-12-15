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

#ifndef GXDLMSISOIEC14908DIAGNOSTIC_H
#define GXDLMSISOIEC14908DIAGNOSTIC_H

#include "GXIgnore.h"
#include "GXDLMSObject.h"
#include "GXDLMSCosemEnums.h"

class CGXDLMSClient;

#ifndef DLMS_IGNORE_ISO_IEC_14908_DIAGNOSTIC

/**
 * @brief COSEM interface class 133: IsoIec14908Diagnostic.
 * @note Composite attributes retain their decoded COSEM array/structure types.
 *       Instances own their values; callers synchronize concurrent access.
 */
class CGXDLMSIsoIec14908Diagnostic : public CGXDLMSObject
{
    void Initialize();
    /** Configured reset values in counter-attribute order. */
    std::vector<uint32_t> m_ResetDefaults;
    /** COSEM ENUM value for PlcSignalQualityStatus. */
    DLMS_ISO_IEC_14908_SIGNAL_QUALITY m_PlcSignalQualityStatus;
    /** COSEM ENUM value for ComModuleState. */
    DLMS_ISO_IEC_14908_MODULE_STATE m_ComModuleState;
    /** COSEM UINT8 value for ReceivedMessageStatus. */
    unsigned char m_ReceivedMessageStatus;
    /** COSEM UINT16 value for NoReceiveBuffer. */
    unsigned short m_NoReceiveBuffer;
    /** COSEM UINT16 value for TransmitNoData. */
    unsigned short m_TransmitNoData;
    /** COSEM UINT16 value for BacklogOverflows. */
    unsigned short m_BacklogOverflows;
    /** COSEM UINT16 value for LateAck. */
    unsigned short m_LateAck;
    /** COSEM UINT16 value for FrequencyInvalid. */
    unsigned short m_FrequencyInvalid;

public:
    /** @brief Returns application-configured reset defaults. */
    std::vector<uint32_t>& GetResetDefaults();
    /** @brief Initializes the standard logical-name instance. */
    CGXDLMSIsoIec14908Diagnostic();
    /** @brief Initializes a logical-name instance. @param ln Six-component OBIS name. */
    CGXDLMSIsoIec14908Diagnostic(std::string ln);
    /** @brief Initializes an instance. @param ln OBIS name. @param sn Short-name base address. */
    CGXDLMSIsoIec14908Diagnostic(std::string ln, unsigned short sn);

    /** @brief Returns PlcSignalQualityStatus (COSEM ENUM).
     * @return Current protocol value. */
    DLMS_ISO_IEC_14908_SIGNAL_QUALITY GetPlcSignalQualityStatus();
    /** @brief Updates PlcSignalQualityStatus.
     * @param value ENUM protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetPlcSignalQualityStatus(DLMS_ISO_IEC_14908_SIGNAL_QUALITY value);

    /** @brief Returns ComModuleState (COSEM ENUM).
     * @return Current protocol value. */
    DLMS_ISO_IEC_14908_MODULE_STATE GetComModuleState();
    /** @brief Updates ComModuleState.
     * @param value ENUM protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetComModuleState(DLMS_ISO_IEC_14908_MODULE_STATE value);

    /** @brief Returns ReceivedMessageStatus (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetReceivedMessageStatus();
    /** @brief Updates ReceivedMessageStatus.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetReceivedMessageStatus(unsigned char value);

    /** @brief Returns NoReceiveBuffer (COSEM UINT16).
     * @return Current protocol value. */
    unsigned short GetNoReceiveBuffer();
    /** @brief Updates NoReceiveBuffer.
     * @param value UINT16 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetNoReceiveBuffer(unsigned short value);

    /** @brief Returns TransmitNoData (COSEM UINT16).
     * @return Current protocol value. */
    unsigned short GetTransmitNoData();
    /** @brief Updates TransmitNoData.
     * @param value UINT16 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetTransmitNoData(unsigned short value);

    /** @brief Returns BacklogOverflows (COSEM UINT16).
     * @return Current protocol value. */
    unsigned short GetBacklogOverflows();
    /** @brief Updates BacklogOverflows.
     * @param value UINT16 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetBacklogOverflows(unsigned short value);

    /** @brief Returns LateAck (COSEM UINT16).
     * @return Current protocol value. */
    unsigned short GetLateAck();
    /** @brief Updates LateAck.
     * @param value UINT16 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetLateAck(unsigned short value);

    /** @brief Returns FrequencyInvalid (COSEM UINT16).
     * @return Current protocol value. */
    unsigned short GetFrequencyInvalid();
    /** @brief Updates FrequencyInvalid.
     * @param value UINT16 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetFrequencyInvalid(unsigned short value);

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

#endif //DLMS_IGNORE_ISO_IEC_14908_DIAGNOSTIC
#endif //GXDLMSISOIEC14908DIAGNOSTIC_H
