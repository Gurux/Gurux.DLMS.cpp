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

#ifndef GXDLMSATTESTATION_H
#define GXDLMSATTESTATION_H

#include "GXIgnore.h"
#include "GXDLMSObject.h"
#include "GXDLMSCosemEnums.h"

class CGXDLMSClient;

#ifndef DLMS_IGNORE_ATTESTATION

/**
 * @brief COSEM interface class 170: Attestation.
 * @note Composite attributes retain their decoded COSEM array/structure types.
 *       Instances own their values; callers synchronize concurrent access.
 */
class CGXDLMSAttestation : public CGXDLMSObject
{
    void Initialize();
    /** COSEM OCTET_STRING value for AttestationToken. */
    CGXByteBuffer m_AttestationToken;
    /** COSEM ARRAY value for Certificates. */
    std::vector<CGXDLMSVariant> m_Certificates;
    /** COSEM OCTET_STRING value for QualificationDeclaration. */
    CGXByteBuffer m_QualificationDeclaration;

public:
    /** @brief Initializes the standard logical-name instance. */
    CGXDLMSAttestation();
    /** @brief Initializes a logical-name instance. @param ln Six-component OBIS name. */
    CGXDLMSAttestation(std::string ln);
    /** @brief Initializes an instance. @param ln OBIS name. @param sn Short-name base address. */
    CGXDLMSAttestation(std::string ln, unsigned short sn);

    /** @brief Returns AttestationToken (COSEM OCTET_STRING).
     * @return Object-owned value; the reference expires with this instance. */
    CGXByteBuffer& GetAttestationToken();
    /** @brief Updates AttestationToken.
     * @param value OCTET_STRING protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetAttestationToken(const CGXByteBuffer& value);

    /** @brief Returns Certificates (COSEM ARRAY).
     * @return Object-owned value; the reference expires with this instance. */
    std::vector<CGXDLMSVariant>& GetCertificates();
    /** @brief Updates Certificates.
     * @param value ARRAY protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetCertificates(const std::vector<CGXDLMSVariant>& value);

    /** @brief Returns QualificationDeclaration (COSEM OCTET_STRING).
     * @return Object-owned value; the reference expires with this instance. */
    CGXByteBuffer& GetQualificationDeclaration();
    /** @brief Updates QualificationDeclaration.
     * @param value OCTET_STRING protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetQualificationDeclaration(const CGXByteBuffer& value);

    /** @brief Encodes COSEM action 1: GenerateAttestationToken; performs no I/O.
     * @param client Client used to frame the request; must not be NULL.
     * @param data Protocol argument (byte[]).
     * @param reply Receives the request frames that the application sends.
     * @return Zero on success, or a DLMS validation/encoding error. */
    int GenerateAttestationToken(CGXDLMSClient* client, CGXByteBuffer& data, std::vector<CGXByteBuffer>& reply);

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

#endif //DLMS_IGNORE_ATTESTATION
#endif //GXDLMSATTESTATION_H
