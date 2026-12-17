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

#ifndef GXDLMSOBJECT_H
#define GXDLMSOBJECT_H

#include <string.h>
#include <vector>
#include <map>
#include <assert.h>
#include "GXAttributeCollection.h"
#include "GXDLMSVariant.h"
#include "IGXDLMSBase.h"
#include "GXHelpers.h"
#include "GXDateTime.h"

class CGXDLMSCaptureTime;
class CGXDLMSClient;
class CGXDLMSObjectCollection;

class CGXDLMSObject : public IGXDLMSBase
{
    friend class CGXDLMSServer;
    friend class CGXDLMSClient;
    friend class CGXDLMSObjectCollection;
    friend class CGXDLMSObjectFactory;
    friend class CGXDLMSAssociationLogicalName;
    friend class CGXDLMSAssociationShortName;
    friend class CGXDLMSProfileGeneric;

    CGXAttributeCollection m_Attributes;
    CGXAttributeCollection m_MethodAttributes;
    void Initialize(short sn, unsigned short class_id, unsigned char version, CGXByteBuffer* pLogicalName);
    std::string m_Description;
    DLMS_OBJECT_TYPE m_ObjectType;
protected:
    unsigned short m_Version;
    std::map<int, time_t> m_ReadTimes;
    unsigned short m_SN;
    unsigned char m_LN[6];

    /*
     * Is attribute read. This can be used with static attributes to make
     * meter reading faster.
     */
    bool IsRead(int index);
    bool CanRead(int index);
    static int GetLogicalName(CGXDLMSObject * target, CGXDLMSVariant& value);
    static int SetLogicalName(CGXDLMSObject * target, CGXDLMSVariant& value);
    static int SetLogicalName(CGXDLMSObject* target, std::string& value);

    /** Convert a scalar after checking its range, or verify a container type. */
    static int Normalize(const CGXDLMSVariant& input, DLMS_DATA_TYPE type, CGXDLMSVariant& value);

    /** Validate all fields before replacing the output. NONE accepts any type. */
    static int GetFields(const CGXDLMSVariant& input, const DLMS_DATA_TYPE* types,
        size_t count, std::vector<CGXDLMSVariant>& fields);

    /** Check every row against the same field types, leaving output intact on error. */
    static int GetRows(const CGXDLMSVariant& input, const DLMS_DATA_TYPE* types,
        size_t count, std::vector<CGXDLMSVariant>& rows);

    static int AssignCaptureTime(CGXDLMSCaptureTime& target, const CGXDLMSVariant& value);

    /** Return true for a zero integer accepted by a reset method. */
    static bool IsResetParameter(const CGXDLMSVariant& value);

    /** Build the frames for a method of this object without sending them. */
    int MethodRequest(CGXDLMSClient* client, int index, CGXDLMSVariant& parameters,
        std::vector<CGXByteBuffer>& reply);
public:
    /** Read a decoded snapshot, including attributes returned as A-XDR bytes. */
    static int ReadAttribute(CGXDLMSSettings& settings, CGXDLMSObject* target,
        int index, CGXDLMSVariant& value);

    static bool IsLogicalNameEmpty(unsigned char* pLN)
    {
        const unsigned char EmptyLN[] = { 0, 0, 0, 0, 0, 0 };
        return memcmp(pLN, EmptyLN, 6) == 0;
    }

    CGXDLMSObject(void);
    CGXDLMSObject(DLMS_OBJECT_TYPE type);

    //SN Constructor.
    CGXDLMSObject(DLMS_OBJECT_TYPE type, std::string& ln, unsigned short sn);
    CGXDLMSObject(DLMS_OBJECT_TYPE type, const char* ln, unsigned short sn);

    //LN Constructor.
    CGXDLMSObject(DLMS_OBJECT_TYPE type, std::string& ln);
    CGXDLMSObject(short sn, unsigned short class_id, unsigned char version, CGXByteBuffer& ln);

    virtual ~CGXDLMSObject(void);

    //Get Object's Logical or Short Name as a std::string.
    CGXDLMSVariant GetName();

    int SetName(CGXDLMSVariant& value);

    //Get Object's Interface class type.
    DLMS_OBJECT_TYPE GetObjectType();

    //Get Object's Short Name.
    unsigned short GetShortName();

    //Set Object's Short Name.
    void SetShortName(unsigned short value);

    //Get Object's Logical Name.
    void GetLogicalName(std::string& ln);

    void SetVersion(unsigned short value);
    unsigned short GetVersion();

    CGXAttributeCollection& GetAttributes();
    CGXAttributeCollection& GetMethodAttributes();
    virtual int SetDataType(int index, DLMS_DATA_TYPE type);
    virtual int GetDataType(int index, DLMS_DATA_TYPE& type);

    virtual int GetUIDataType(int index, DLMS_DATA_TYPE& type);
    void SetUIDataType(int index, DLMS_DATA_TYPE type);

    DLMS_ACCESS_MODE GetAccess(int index);
    void SetAccess(int index, DLMS_ACCESS_MODE access);
    DLMS_METHOD_ACCESS_MODE GetMethodAccess(int index);
    void SetMethodAccess(int index, DLMS_METHOD_ACCESS_MODE access);


    //Get description of the object.
    std::string& GetDescription();

    //Set description of the object.
    void SetDescription(std::string& value);

    //Get values as std::string.
    virtual void GetValues(std::vector<std::string>& /*values*/)
    {
        assert(0);
    }

    /////////////////////////////////////////////////////////////////////////
    // Returns collection of attributes to read.
    //
    // If attribute is static and already read or device is returned
    // HW error it is not returned.
    //
    // all: All items are returned even if they are read already.
    // attributes: Collection of attributes to read.
    virtual void GetAttributeIndexToRead(bool /*all*/, std::vector<int>& /*attributes*/)
    {
        assert(0);
    }

    /////////////////////////////////////////////////////////////////////////
    // Returns collection of attributes to read.
    //
    // If attribute is static and already read or device is returned
    // HW error it is not returned.
    //
    // all: All items are returned even if they are read already.
    // attributes: Collection of attributes to read.
    virtual void GetAttributeIndexToRead(std::vector<int>& attributes)
    {
        GetAttributeIndexToRead(false, attributes);
    }

    // Returns amount of attributes.
    virtual int GetAttributeCount()
    {
        assert(0);
        return 1;
    }

    // Returns amount of methods.
    virtual int GetMethodCount()
    {
        assert(0);
        return 0;
    }

    // Returns value of given attribute.
    virtual int GetValue(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
    {
        e.SetError(DLMS_ERROR_CODE_READ_WRITE_DENIED);
        return DLMS_ERROR_CODE_OK;
    }

    // Set value of given attribute.
    virtual int SetValue(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
    {
        e.SetError(DLMS_ERROR_CODE_READ_WRITE_DENIED);
        return DLMS_ERROR_CODE_OK;
    }

    // Set value of given attribute.
    virtual int Invoke(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
    {
        e.SetError(DLMS_ERROR_CODE_READ_WRITE_DENIED);
        return DLMS_ERROR_CODE_OK;
    }
};

class CGXDLMSCustomObject : public CGXDLMSObject
{
public:
    CGXDLMSCustomObject(DLMS_OBJECT_TYPE type) : CGXDLMSObject(type)
    {
    }
};

#endif //GXDLMSOBJECT_H
