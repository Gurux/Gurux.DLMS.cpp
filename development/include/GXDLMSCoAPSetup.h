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

#ifndef GXDLMSCOAPSETUP_H
#define GXDLMSCOAPSETUP_H

#include "GXIgnore.h"
#include "GXDLMSObject.h"
#include "GXDLMSCosemEnums.h"

#ifndef DLMS_IGNORE_COAP_SETUP

/**
 * @brief COSEM interface class 152: CoAPSetup.
 * @note Composite attributes retain their decoded COSEM array/structure types.
 *       Instances own their values; callers synchronize concurrent access.
 */
class CGXDLMSCoAPSetup : public CGXDLMSObject
{
    void Initialize();
    /** COSEM OCTET_STRING value for UdpReference. */
    std::string m_UdpReference;
    /** COSEM UINT16 value for AckTimeout. */
    unsigned short m_AckTimeout;
    /** COSEM UINT16 value for AckRandomFactor. */
    unsigned short m_AckRandomFactor;
    /** COSEM UINT16 value for MaxRetransmit. */
    unsigned short m_MaxRetransmit;
    /** COSEM UINT16 value for NStart. */
    unsigned short m_NStart;
    /** COSEM UINT16 value for DelayAckTimeout. */
    unsigned short m_DelayAckTimeout;
    /** COSEM UINT16 value for ExponentialBackOff. */
    unsigned short m_ExponentialBackOff;
    /** COSEM UINT16 value for ProbingRate. */
    unsigned short m_ProbingRate;
    /** COSEM OCTET_STRING value for CoAPUriPath. */
    std::string m_CoAPUriPath;
    /** COSEM ENUM value for TransportMode. */
    DLMS_TRANSPORT_MODE m_TransportMode;
    /** COSEM NONE value for WrapperVersion. */
    CGXDLMSVariant m_WrapperVersion;
    /** COSEM UINT8 value for TokenLength. */
    unsigned char m_TokenLength;

public:
    /** @brief Initializes the standard logical-name instance. */
    CGXDLMSCoAPSetup();
    /** @brief Initializes a logical-name instance. @param ln Six-component OBIS name. */
    CGXDLMSCoAPSetup(std::string ln);
    /** @brief Initializes an instance. @param ln OBIS name. @param sn Short-name base address. */
    CGXDLMSCoAPSetup(std::string ln, unsigned short sn);

    /** @brief Returns UdpReference (COSEM OCTET_STRING).
     * @return Object-owned value; the reference expires with this instance. */
    std::string& GetUdpReference();
    /** @brief Updates UdpReference.
     * @param value OCTET_STRING protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetUdpReference(const std::string& value);

    /** @brief Returns AckTimeout (COSEM UINT16).
     * @return Current protocol value. */
    unsigned short GetAckTimeout();
    /** @brief Updates AckTimeout.
     * @param value UINT16 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetAckTimeout(unsigned short value);

    /** @brief Returns AckRandomFactor (COSEM UINT16).
     * @return Current protocol value. */
    unsigned short GetAckRandomFactor();
    /** @brief Updates AckRandomFactor.
     * @param value UINT16 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetAckRandomFactor(unsigned short value);

    /** @brief Returns MaxRetransmit (COSEM UINT16).
     * @return Current protocol value. */
    unsigned short GetMaxRetransmit();
    /** @brief Updates MaxRetransmit.
     * @param value UINT16 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMaxRetransmit(unsigned short value);

    /** @brief Returns NStart (COSEM UINT16).
     * @return Current protocol value. */
    unsigned short GetNStart();
    /** @brief Updates NStart.
     * @param value UINT16 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetNStart(unsigned short value);

    /** @brief Returns DelayAckTimeout (COSEM UINT16).
     * @return Current protocol value. */
    unsigned short GetDelayAckTimeout();
    /** @brief Updates DelayAckTimeout.
     * @param value UINT16 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetDelayAckTimeout(unsigned short value);

    /** @brief Returns ExponentialBackOff (COSEM UINT16).
     * @return Current protocol value. */
    unsigned short GetExponentialBackOff();
    /** @brief Updates ExponentialBackOff.
     * @param value UINT16 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetExponentialBackOff(unsigned short value);

    /** @brief Returns ProbingRate (COSEM UINT16).
     * @return Current protocol value. */
    unsigned short GetProbingRate();
    /** @brief Updates ProbingRate.
     * @param value UINT16 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetProbingRate(unsigned short value);

    /** @brief Returns CoAPUriPath (COSEM OCTET_STRING).
     * @return Object-owned value; the reference expires with this instance. */
    std::string& GetCoAPUriPath();
    /** @brief Updates CoAPUriPath.
     * @param value OCTET_STRING protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetCoAPUriPath(const std::string& value);

    /** @brief Returns TransportMode (COSEM ENUM).
     * @return Current protocol value. */
    DLMS_TRANSPORT_MODE GetTransportMode();
    /** @brief Updates TransportMode.
     * @param value ENUM protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetTransportMode(DLMS_TRANSPORT_MODE value);

    /** @brief Returns WrapperVersion (COSEM NONE).
     * @return Object-owned value; the reference expires with this instance. */
    CGXDLMSVariant& GetWrapperVersion();
    /** @brief Updates WrapperVersion.
     * @param value NONE protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetWrapperVersion(const CGXDLMSVariant& value);

    /** @brief Returns TokenLength (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetTokenLength();
    /** @brief Updates TokenLength.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetTokenLength(unsigned char value);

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

#endif //DLMS_IGNORE_COAP_SETUP
#endif //GXDLMSCOAPSETUP_H
