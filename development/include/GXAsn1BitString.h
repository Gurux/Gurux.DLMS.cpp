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

#ifndef GXASN1BITSTRING_H
#define GXASN1BITSTRING_H

#include <sstream>
#include "GXHelpers.h"
#include "GXBytebuffer.h"
#include "GXByteArray.h"
#include "GXAsn1Base.h"

class CGXAsn1BitString : public CGXAsn1Base
{
private:
    /**
    * Number of extra bits at the end of the string.
    */
    unsigned char m_PadBits;

    /**
     * Bit string.
     */
    CGXByteBuffer m_Value;

    /**
     * Append zeroes to the buffer.
     *
     * count: Amount of zero.
     */
    static void AppendZeros(std::string& sb, int count)
    {
        for (int pos = 0; pos != count; ++pos)
        {
            sb += '0';
        }
    }

public:

    /**
     * Constructor.
     */
    CGXAsn1BitString()
    {
        m_PadBits = 0;
    }

    /**
     * Constructor
     *
     * bitString
     *            Bit string.
     */
    CGXAsn1BitString(std::string& bitString)
    {
        m_PadBits = 8 - (bitString.length() % 8);
        if (m_PadBits == 8)
        {
            m_PadBits = 0;
        }
        std::string sb = bitString;
        AppendZeros(sb, m_PadBits);
        CGXDLMSVariant value = sb;
        m_Value.Capacity((unsigned long)(sb.length() / 8));
        GXHelpers::SetBitString(m_Value, value, false);
    }

    /**
     * Constructor
     *
     * str
     *            Bit string.
     * padCount
     *            Number of extra bits at the end of the string.
     */
    CGXAsn1BitString(CGXByteBuffer& str, int padCount)
    {
        m_Value = str;
        m_PadBits = padCount;
    }

    /**
     * Constructor
     *
     * str
     *            Bit string.
     * padCount
     *            Number of extra bits at the end of the string.
     */
    CGXAsn1BitString(CGXByteArray& str, int padCount)
    {
        str.ToByteBuffer(m_Value);
        m_PadBits = padCount;
    }
    
    /**
     * Constructor
     *
     * str
     *            Bit string.
     */
    CGXAsn1BitString(CGXByteBuffer& str) 
    {
        str.GetUInt8(&m_PadBits);
        str.SubArray(1, str.Available(), m_Value);
    }

    /**
     * Returns Bit string.
     */
    CGXByteBuffer& GetValue()
    {
        return m_Value;
    }

    /**
     * Returns Number of extra bits at the end of the string.
     */
    int GetPadBits()
    {
        return m_PadBits;
    }

    /**
     * Returns Number of extra bits at the end of the string.
     */
    int Length()
    {
        return (8 * m_Value.GetSize()) - m_PadBits;
    }

    /** @brief Format the ASN.1 value using C++98 stream conversion. */
    std::string ToString()
    {
        if (m_Value.GetSize() == 0)
        {
            return "";
        }
        std::string str;
        std::ostringstream length;
        length << (8 * m_Value.GetSize()) - m_PadBits;
        str += length.str();
        str += " bit ";
        str += AsString();
        return str;
    }

    std::string AsString()
    {
        if (m_Value.GetSize() == 0)
        {
            return "";
        }
        CGXByteBuffer bb;
        for (unsigned long pos = 0; pos != m_Value.GetSize(); ++pos)
        {
            GXHelpers::ToBitString(bb, m_Value.GetData()[pos], 8);
        }
        bb.SetSize(bb.GetSize() - m_PadBits);
        return bb.ToString();
    }

    /**
     * Returns bit-string value as a integer.
     **/
    int ToInteger()
    {
        int ret = 0;
        int bytePos = 0;
        for (unsigned long pos = 0; pos != m_Value.GetSize(); ++pos)
        {
            ret |= (int)(GXHelpers::SwapBits(m_Value.GetData()[pos]) << bytePos);
            bytePos += 8;
        }
        return ret;
    }
};

#endif //GXASN1BITSTRING_H
