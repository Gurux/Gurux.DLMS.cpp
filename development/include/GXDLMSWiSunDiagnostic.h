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

#ifndef GXDLMSWISUNDIAGNOSTIC_H
#define GXDLMSWISUNDIAGNOSTIC_H

#include "GXIgnore.h"
#include "GXDLMSObject.h"
#include "GXDLMSCosemEnums.h"

class CGXDLMSClient;

#ifndef DLMS_IGNORE_WI_SUN_DIAGNOSTIC

/**
 * @brief COSEM interface class 96: WiSunDiagnostic.
 * @note Composite attributes retain their decoded COSEM array/structure types.
 *       Instances own their values; callers synchronize concurrent access.
 */
class CGXDLMSWiSunDiagnostic : public CGXDLMSObject
{
    void Initialize();
    /** COSEM OCTET_STRING value for SystemDescription. */
    CGXByteBuffer m_SystemDescription;
    /** COSEM INT8 value for InterfaceNumber. */
    signed char m_InterfaceNumber;
    /** COSEM ARRAY value for InterfaceTable. */
    std::vector<CGXDLMSVariant> m_InterfaceTable;
    /** COSEM ARRAY value for NeighbourTableInformation. */
    std::vector<CGXDLMSVariant> m_NeighbourTableInformation;
    /** COSEM ARRAY value for TransmissionInformation. */
    std::vector<CGXDLMSVariant> m_TransmissionInformation;

public:
    /** @brief Initializes the standard logical-name instance. */
    CGXDLMSWiSunDiagnostic();
    /** @brief Initializes a logical-name instance. @param ln Six-component OBIS name. */
    CGXDLMSWiSunDiagnostic(std::string ln);
    /** @brief Initializes an instance. @param ln OBIS name. @param sn Short-name base address. */
    CGXDLMSWiSunDiagnostic(std::string ln, unsigned short sn);

    /** @brief Returns SystemDescription (COSEM OCTET_STRING).
     * @return Object-owned value; the reference expires with this instance. */
    CGXByteBuffer& GetSystemDescription();
    /** @brief Updates SystemDescription.
     * @param value OCTET_STRING protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetSystemDescription(const CGXByteBuffer& value);

    /** @brief Returns InterfaceNumber (COSEM INT8).
     * @return Current protocol value. */
    signed char GetInterfaceNumber();
    /** @brief Updates InterfaceNumber.
     * @param value INT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetInterfaceNumber(signed char value);

    /** @brief Returns InterfaceTable (COSEM ARRAY).
     * @return Object-owned value; the reference expires with this instance. */
    std::vector<CGXDLMSVariant>& GetInterfaceTable();
    /** @brief Updates InterfaceTable.
     * @param value ARRAY protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetInterfaceTable(const std::vector<CGXDLMSVariant>& value);

    /** @brief Returns NeighbourTableInformation (COSEM ARRAY).
     * @return Object-owned value; the reference expires with this instance. */
    std::vector<CGXDLMSVariant>& GetNeighbourTableInformation();
    /** @brief Updates NeighbourTableInformation.
     * @param value ARRAY protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetNeighbourTableInformation(const std::vector<CGXDLMSVariant>& value);

    /** @brief Returns TransmissionInformation (COSEM ARRAY).
     * @return Object-owned value; the reference expires with this instance. */
    std::vector<CGXDLMSVariant>& GetTransmissionInformation();
    /** @brief Updates TransmissionInformation.
     * @param value ARRAY protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetTransmissionInformation(const std::vector<CGXDLMSVariant>& value);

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

#endif //DLMS_IGNORE_WI_SUN_DIAGNOSTIC
#endif //GXDLMSWISUNDIAGNOSTIC_H
