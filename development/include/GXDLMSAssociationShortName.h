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

#ifndef GXDLMSASSOCIATIONSHORTNAME_H
#define GXDLMSASSOCIATIONSHORTNAME_H

#include "GXIgnore.h"
#ifndef DLMS_IGNORE_ASSOCIATION_SHORT_NAME
#include "GXDLMSObject.h"
#include "GXDLMSObjectCollection.h"

/**
Online help:
http://www.gurux.fi/Gurux.DLMS.Objects.GXDLMSAssociationShortName
*/
class CGXDLMSAssociationShortName : public CGXDLMSObject
{
    CGXDLMSObjectCollection m_ObjectList;
    std::string m_SecuritySetupReference;
    CGXByteBuffer m_Secret;

    int GetAccessRights(CGXDLMSObject* pObj, CGXDLMSServer* server, CGXByteBuffer& data);
    void UpdateAccessRights(CGXDLMSVariant& buff);

public:
    /** @brief Creates the default association at short address 0xFA00. */
    CGXDLMSAssociationShortName();

    /**
     * @brief Creates an association with a short address of zero.
     * @param ln Six-part OBIS logical name of the association.
     */
    explicit CGXDLMSAssociationShortName(std::string ln);

    CGXDLMSObjectCollection& GetObjectList();

    CGXByteBuffer& GetSecret();

    void SetSecret(CGXByteBuffer& value);

    std::string& GetSecuritySetupReference();

    void SetSecuritySetupReference(std::string& value);

    //Get attribute values of object.
    void GetValues(
        std::vector<std::string>& values);

    /////////////////////////////////////////////////////////////////////////
    // Returns collection of attributes to read.
    //
    // If attribute is static and already read or device is returned
    // HW error it is not returned.
    //
    // all: All items are returned even if they are read already.
    // attributes: Collection of attributes to read.
    void GetAttributeIndexToRead(bool all, std::vector<int>& attributes);

    // Returns amount of attributes.
    int GetAttributeCount();

    // Returns amount of methods.
    int GetMethodCount();

    int GetDataType(
        int index,
        DLMS_DATA_TYPE& type);

    // Returns SN Association View.
    int GetObjects(
        CGXDLMSSettings& settings,
        CGXDLMSValueEventArg& e,
        CGXByteBuffer& data);

    int Invoke(
        CGXDLMSSettings& settings,
        CGXDLMSValueEventArg& e);

    int GetValue(
        CGXDLMSSettings& settings,
        CGXDLMSValueEventArg& e);

    int SetValue(
        CGXDLMSSettings& settings,
        CGXDLMSValueEventArg& e);
};
#endif //DLMS_IGNORE_ASSOCIATION_SHORT_NAME
#endif //GXDLMSASSOCIATIONSHORTNAME_H