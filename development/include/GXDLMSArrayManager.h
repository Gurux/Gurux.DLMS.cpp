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

#ifndef GXDLMSARRAYMANAGER_H
#define GXDLMSARRAYMANAGER_H

#include "GXIgnore.h"
#include "GXDLMSObject.h"
#include "GXDLMSCosemEnums.h"

class CGXDLMSClient;

#ifndef DLMS_IGNORE_ARRAY_MANAGER

/**
 * @brief COSEM interface class 123: ArrayManager.
 * @note Composite attributes retain their decoded COSEM array/structure types.
 *       Instances own their values; callers synchronize concurrent access.
 */
class CGXDLMSArrayManager : public CGXDLMSObject
{
    void Initialize();
    /** COSEM ARRAY value for Elements. */
    std::vector<CGXDLMSVariant> m_Elements;

public:
    /** @brief Initializes the standard logical-name instance. */
    CGXDLMSArrayManager();
    /** @brief Initializes a logical-name instance. @param ln Six-component OBIS name. */
    CGXDLMSArrayManager(std::string ln);
    /** @brief Initializes an instance. @param ln OBIS name. @param sn Short-name base address. */
    CGXDLMSArrayManager(std::string ln, unsigned short sn);

    /** @brief Returns Elements (COSEM ARRAY).
     * @return Object-owned value; the reference expires with this instance. */
    std::vector<CGXDLMSVariant>& GetElements();
    /** @brief Updates Elements.
     * @param value ARRAY protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetElements(const std::vector<CGXDLMSVariant>& value);

    /** @brief Encodes COSEM action 1: NumberOfEntries; performs no I/O.
     * @param client Client used to frame the request; must not be NULL.
     * @param id Protocol argument (byte).
     * @param reply Receives the request frames that the application sends.
     * @return Zero on success, or a DLMS validation/encoding error. */
    int NumberOfEntries(CGXDLMSClient* client, unsigned char id, std::vector<CGXByteBuffer>& reply);

    /** @brief Encodes COSEM action 2: RetrieveEntries; performs no I/O.
     * @param client Client used to frame the request; must not be NULL.
     * @param id Protocol argument (byte).
     * @param from Protocol argument (UInt16).
     * @param to Protocol argument (UInt16).
     * @param reply Receives the request frames that the application sends.
     * @return Zero on success, or a DLMS validation/encoding error. */
    int RetrieveEntries(CGXDLMSClient* client, unsigned char id, unsigned short from, unsigned short to, std::vector<CGXByteBuffer>& reply);

    /** @brief Encodes COSEM action 3: InsertEntry; performs no I/O.
     * @param client Client used to frame the request; must not be NULL.
     * @param id Protocol argument (byte).
     * @param index Protocol argument (UInt16).
     * @param entry Decoded COSEM method value.
     * @param reply Receives the request frames that the application sends.
     * @return Zero on success, or a DLMS validation/encoding error. */
    int InsertEntry(CGXDLMSClient* client, unsigned char id, unsigned short index, CGXDLMSVariant& entry, std::vector<CGXByteBuffer>& reply);

    /** @brief Encodes COSEM action 4: UpdateEntry; performs no I/O.
     * @param client Client used to frame the request; must not be NULL.
     * @param id Protocol argument (byte).
     * @param index Protocol argument (UInt16).
     * @param entry Decoded COSEM method value.
     * @param reply Receives the request frames that the application sends.
     * @return Zero on success, or a DLMS validation/encoding error. */
    int UpdateEntry(CGXDLMSClient* client, unsigned char id, unsigned short index, CGXDLMSVariant& entry, std::vector<CGXByteBuffer>& reply);

    /** @brief Encodes COSEM action 5: RemoveEntries; performs no I/O.
     * @param client Client used to frame the request; must not be NULL.
     * @param id Protocol argument (byte).
     * @param from Protocol argument (UInt16).
     * @param to Protocol argument (UInt16).
     * @param reply Receives the request frames that the application sends.
     * @return Zero on success, or a DLMS validation/encoding error. */
    int RemoveEntries(CGXDLMSClient* client, unsigned char id, unsigned short from, unsigned short to, std::vector<CGXByteBuffer>& reply);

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

#endif //DLMS_IGNORE_ARRAY_MANAGER
#endif //GXDLMSARRAYMANAGER_H
