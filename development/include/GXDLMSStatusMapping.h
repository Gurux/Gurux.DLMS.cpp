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

#ifndef GXDLMSSTATUSMAPPING_H
#define GXDLMSSTATUSMAPPING_H

#include "GXIgnore.h"
#include "GXDLMSObject.h"
#include "GXDLMSCosemEnums.h"

#ifndef DLMS_IGNORE_STATUS_MAPPING

class CGXMappingTable
{
    unsigned char m_ReferenceTableId;
    CGXDLMSVariant m_ReferenceTableMapping;

public:
    CGXMappingTable();

    unsigned char GetReferenceTableId() const;
    void SetReferenceTableId(unsigned char value);

    const CGXDLMSVariant& GetReferenceTableMapping() const;
    void SetReferenceTableMapping(const CGXDLMSVariant& value);
};

/**
 * @brief COSEM interface class 63: StatusMapping.
 * @note Instances own their values. Callers synchronize concurrent access.
 */
class CGXDLMSStatusMapping : public CGXDLMSObject
{
    static int Assign(CGXMappingTable& data, const CGXDLMSVariant& value);

    void Initialize();
    /** COSEM NONE value for StatusWord. */
    CGXDLMSVariant m_StatusWord;
    /** COSEM STRUCTURE value for MappingTable. */
    CGXMappingTable m_MappingTable;

public:
    /** @brief Initializes the standard logical-name instance. */
    CGXDLMSStatusMapping();
    /** @brief Initializes a logical-name instance. @param ln Six-component OBIS name. */
    CGXDLMSStatusMapping(std::string ln);
    /** @brief Initializes an instance. @param ln OBIS name. @param sn Short-name base address. */
    CGXDLMSStatusMapping(std::string ln, unsigned short sn);

    /** @brief Returns StatusWord (COSEM NONE).
     * @return Object-owned value; the reference expires with this instance. */
    CGXDLMSVariant& GetStatusWord();
    /** @brief Updates StatusWord.
     * @param value NONE protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetStatusWord(const CGXDLMSVariant& value);

    /** @brief Returns MappingTable (COSEM STRUCTURE).
     * @return Object-owned value; the reference expires with this instance. */
    CGXMappingTable& GetMappingTable();
    /** @brief Updates MappingTable.
     * @param value STRUCTURE protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetMappingTable(const CGXDLMSVariant& value);
    /** Copy the typed MappingTable without constructing a protocol value. */
    int SetMappingTable(const CGXMappingTable& value);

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

#endif //DLMS_IGNORE_STATUS_MAPPING
#endif //GXDLMSSTATUSMAPPING_H
