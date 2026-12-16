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

#ifndef GXDLMSREGISTERTABLE_H
#define GXDLMSREGISTERTABLE_H

#include "GXIgnore.h"
#include "GXDLMSObject.h"
#include "GXDLMSCosemEnums.h"

class CGXDLMSClient;

#ifndef DLMS_IGNORE_REGISTER_TABLE

/** Source register template. The E group is replaced for each table column. */
class CGXDLMSRegisterTableDefinition
{
    DLMS_OBJECT_TYPE m_ObjectType;
    std::string m_LogicalName;
    std::vector<unsigned char> m_GroupEValues;
    signed char m_AttributeIndex;

public:
    CGXDLMSRegisterTableDefinition();

    DLMS_OBJECT_TYPE GetObjectType() const;
    void SetObjectType(DLMS_OBJECT_TYPE value);

    const std::string& GetLogicalName() const;
    std::string& GetLogicalName();
    void SetLogicalName(const std::string& value);

    const std::vector<unsigned char>& GetGroupEValues() const;
    std::vector<unsigned char>& GetGroupEValues();
    void SetGroupEValues(const std::vector<unsigned char>& value);

    signed char GetAttributeIndex() const;
    void SetAttributeIndex(signed char value);
};

/**
 * @brief COSEM interface class 61: RegisterTable.
 * @note Instances own their values. Callers synchronize concurrent access.
 */
class CGXDLMSRegisterTable : public CGXDLMSObject
{
    void Initialize();
    /** COSEM ARRAY value for TableCellValues. */
    std::vector<CGXDLMSVariant> m_TableCellValues;
    /** COSEM STRUCTURE value for TableCellDefinition. */
    CGXDLMSRegisterTableDefinition m_TableCellDefinition;
    signed char m_Scaler;
    unsigned char m_Unit;

protected:
    /** @brief Reads one captured cell; hosts can override this to add read callbacks.
     * @param settings Session containing the source objects.
     * @param target Source object, owned by the session/application.
     * @param index One-based source attribute.
     * @param value Receives the typed snapshot.
     * @return Zero on success, or a DLMS access/decoding error. */
    virtual int ReadCell(CGXDLMSSettings& settings, CGXDLMSObject* target, int index, CGXDLMSVariant& value);

public:
    /** @brief Clears captured cell values without changing the table definition. */
    void Reset();
    /** @brief Atomically captures all configured cells from the session objects.
     * @param settings Session containing the source objects.
     * @return Zero on success, or a DLMS source/read error. */
    int Capture(CGXDLMSSettings& settings);
    /** @brief Initializes the standard logical-name instance. */
    CGXDLMSRegisterTable();
    /** @brief Initializes a logical-name instance. @param ln Six-component OBIS name. */
    CGXDLMSRegisterTable(std::string ln);
    /** @brief Initializes an instance. @param ln OBIS name. @param sn Short-name base address. */
    CGXDLMSRegisterTable(std::string ln, unsigned short sn);

    /** @brief Returns TableCellValues (COSEM ARRAY).
     * @return Object-owned value; the reference expires with this instance. */
    std::vector<CGXDLMSVariant>& GetTableCellValues();
    /** @brief Updates TableCellValues.
     * @param value ARRAY protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetTableCellValues(const std::vector<CGXDLMSVariant>& value);

    /** @brief Returns TableCellDefinition (COSEM STRUCTURE).
     * @return Object-owned value; the reference expires with this instance. */
    CGXDLMSRegisterTableDefinition& GetTableCellDefinition();
    /** @brief Updates TableCellDefinition.
     * @param value STRUCTURE protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetTableCellDefinition(const CGXDLMSVariant& value);
    /** Copy the typed TableCellDefinition without constructing a protocol value. */
    int SetTableCellDefinition(const CGXDLMSRegisterTableDefinition& value);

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

    /** @brief Encodes COSEM action 2: Capture; performs no I/O.
     * @param client Client used to frame the request; must not be NULL.

     * @param reply Receives the request frames that the application sends.
     * @return Zero on success, or a DLMS validation/encoding error. */
    int Capture(CGXDLMSClient* client, std::vector<CGXByteBuffer>& reply);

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

#endif //DLMS_IGNORE_REGISTER_TABLE
#endif //GXDLMSREGISTERTABLE_H
