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

#ifndef GXDLMSISOIEC14908IDENTIFICATION_H
#define GXDLMSISOIEC14908IDENTIFICATION_H

#include "GXIgnore.h"
#include "GXDLMSObject.h"
#include "GXDLMSCosemEnums.h"

#ifndef DLMS_IGNORE_ISO_IEC_14908_IDENTIFICATION

/**
 * @brief COSEM interface class 130: IsoIec14908Identification.
 * @note Composite attributes retain their decoded COSEM array/structure types.
 *       Instances own their values; callers synchronize concurrent access.
 */
class CGXDLMSIsoIec14908Identification : public CGXDLMSObject
{
    void Initialize();
    /** COSEM UINT8 value for NodeId. */
    unsigned char m_NodeId;
    /** COSEM UINT8 value for SubnetId. */
    unsigned char m_SubnetId;
    /** COSEM OCTET_STRING value for DomainId. */
    CGXByteBuffer m_DomainId;
    /** COSEM OCTET_STRING value for ProgramId. */
    CGXByteBuffer m_ProgramId;
    /** COSEM OCTET_STRING value for UniqueNodeId. */
    CGXByteBuffer m_UniqueNodeId;

public:
    /** @brief Initializes the standard logical-name instance. */
    CGXDLMSIsoIec14908Identification();
    /** @brief Initializes a logical-name instance. @param ln Six-component OBIS name. */
    CGXDLMSIsoIec14908Identification(std::string ln);
    /** @brief Initializes an instance. @param ln OBIS name. @param sn Short-name base address. */
    CGXDLMSIsoIec14908Identification(std::string ln, unsigned short sn);

    /** @brief Returns NodeId (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetNodeId();
    /** @brief Updates NodeId.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetNodeId(unsigned char value);

    /** @brief Returns SubnetId (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetSubnetId();
    /** @brief Updates SubnetId.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetSubnetId(unsigned char value);

    /** @brief Returns DomainId (COSEM OCTET_STRING).
     * @return Object-owned value; the reference expires with this instance. */
    CGXByteBuffer& GetDomainId();
    /** @brief Updates DomainId.
     * @param value OCTET_STRING protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetDomainId(const CGXByteBuffer& value);

    /** @brief Returns ProgramId (COSEM OCTET_STRING).
     * @return Object-owned value; the reference expires with this instance. */
    CGXByteBuffer& GetProgramId();
    /** @brief Updates ProgramId.
     * @param value OCTET_STRING protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetProgramId(const CGXByteBuffer& value);

    /** @brief Returns UniqueNodeId (COSEM OCTET_STRING).
     * @return Object-owned value; the reference expires with this instance. */
    CGXByteBuffer& GetUniqueNodeId();
    /** @brief Updates UniqueNodeId.
     * @param value OCTET_STRING protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetUniqueNodeId(const CGXByteBuffer& value);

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

#endif //DLMS_IGNORE_ISO_IEC_14908_IDENTIFICATION
#endif //GXDLMSISOIEC14908IDENTIFICATION_H
