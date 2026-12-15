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

#ifndef GXASN1INTEGER_H
#define GXASN1INTEGER_H

#include <sstream>
#include <stdlib.h>
#include "GXBytebuffer.h"
#include "GXBigInteger.h"
#include "GXHelpers.h"
#include "GXAsn1Base.h"

/**
 ASN1 bit string.
*/
class CGXAsn1Integer : public CGXAsn1Base
{
private:
    CGXByteBuffer m_Value;
public:
    /**
     Value.
    */
    CGXByteBuffer& GetValue()
    {
        return m_Value;
    }
    /**
     Value.
    */
    void SetValue(CGXByteBuffer& value)
    {
        m_Value = value;
    }

    /////////////////////////////////////////////////////////////////////////////
    // Constructor.
    /////////////////////////////////////////////////////////////////////////////
    CGXAsn1Integer()
    {

    }

    /**
     Constructor
     @param data Integer.
    */
    CGXAsn1Integer(CGXByteBuffer& value)
    {
        m_Value = value;
    }

    /**
     Constructor
      data: Data.
      index: Index.
      count: Count.
    */
    CGXAsn1Integer(CGXByteBuffer& data, int index, int count)
    {
        data.SubArray(index, count, m_Value);
    }

    /*
     Constructor
     data: Integer.
    */
    CGXAsn1Integer(std::string& data)
    {
        m_Value.SetUInt64(atoll(data.c_str()));
    }

    /**
     Constructor
     data: Integer.
    */
    CGXAsn1Integer(uint64_t data)
    {
        m_Value.SetUInt64(data);
    }

    /** @return Get integer value as int.
    */
    CGXBigInteger ToBigInteger()
    {
        return CGXBigInteger(m_Value);
    }

    /*Get integer value as byte.*/
    unsigned char ToByte()
    {
        unsigned char value;
        m_Value.GetUInt8(&value);
        return value;
    }

    /*Get integer value as short.*/
    short ToShort()
    {
        short value;
        m_Value.GetInt16(&value);
        return value;
    }

    /*Get integer value as int.*/
    long ToInt()
    {
        long value;
        m_Value.GetInt32(&value);
        return value;
    }

    /** Returns: Integer value as long.
    */
    GXInt64 ToLong()
    {
        GXInt64 value;
        m_Value.GetInt64(&value);
        return value;
    }

    /** @brief Format the ASN.1 value using C++98 stream conversion. */
    std::string ToString()
    {
        std::string str;
        switch (m_Value.GetSize())
        {
        case 1:
            str = GXHelpers::IntToString(ToByte());
            break;
        case 2:
            str = GXHelpers::IntToString(ToShort());
            break;
        case 4:
            str = GXHelpers::IntToString(ToInt());
            break;
        case 8:
            {
                std::ostringstream number;
                number << ToLong();
                str = number.str();
            }
            break;
        default:
            str = "Invalid value.";
            break;
        }
        return str;
    }
};

#endif //GXASN1INTEGER_H
