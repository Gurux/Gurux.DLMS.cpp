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

#ifndef GXCOMPRESSION_H
#define GXCOMPRESSION_H

#include "GXIgnore.h"
#ifdef USE_COMPRESSION
#include "GXBytebuffer.h"

enum DLMS_COMPRESSION
{
    DLMS_COMPRESSION_NONE = 0,
    DLMS_COMPRESSION_V44 = 1
};

class CGXV44CompressionOptions
{
    unsigned char m_DefaultCodewordSize;
    unsigned char m_DefaultOrdinalSize;
    unsigned short m_MaxCodewords;
    unsigned char m_MaximumStringLength;
    unsigned long m_HistoryLimit;
public:
    CGXV44CompressionOptions() :
        m_DefaultCodewordSize(6),
        m_DefaultOrdinalSize(7),
        m_MaxCodewords(1024),
        m_MaximumStringLength(255),
        m_HistoryLimit(3072) {}

    unsigned char GetDefaultCodewordSize() const { return m_DefaultCodewordSize; }
    int SetDefaultCodewordSize(int value)
    {
        if (value < 6 || value > 120)
        {
            return DLMS_ERROR_CODE_INVALID_PARAMETER;
        }
        m_DefaultCodewordSize = (unsigned char)value;
        return 0;
    }

    unsigned char GetDefaultOrdinalSize() const { return m_DefaultOrdinalSize; }
    int SetDefaultOrdinalSize(int value)
    {
        if (value != 7 && value != 8)
        {
            return DLMS_ERROR_CODE_INVALID_PARAMETER;
        }
        m_DefaultOrdinalSize = (unsigned char)value;
        return 0;
    }

    unsigned short GetMaxCodewords() const { return m_MaxCodewords; }
    void SetMaxCodewords(unsigned short value) { m_MaxCodewords = value; }

    unsigned char GetMaximumStringLength() const { return m_MaximumStringLength; }
    int SetMaximumStringLength(int value)
    {
        if (value != 46 && value != 78 && value != 142 && value != 255)
        {
            return DLMS_ERROR_CODE_INVALID_PARAMETER;
        }
        m_MaximumStringLength = (unsigned char)value;
        return 0;
    }

    unsigned long GetHistoryLimit() const { return m_HistoryLimit; }
    void SetHistoryLimit(unsigned long value) { m_HistoryLimit = value; }
};

class CGXCompressionOptions
{
    DLMS_COMPRESSION m_Algorithm;
    CGXV44CompressionOptions m_V44;
public:
    CGXCompressionOptions() : m_Algorithm(DLMS_COMPRESSION_NONE) {}
    DLMS_COMPRESSION GetAlgorithm() const { return m_Algorithm; }
    void SetAlgorithm(DLMS_COMPRESSION value) { m_Algorithm = value; }
    CGXV44CompressionOptions& GetV44() { return m_V44; }
};

// Synchronous application-owned codec. Do not retain data or reenter the session.
// Return zero on success or a DLMS error. Leave the buffer at position zero.
class IGXCompression
{
public:
    virtual ~IGXCompression() {}

    // Leave data unchanged to skip. Set compressed only for a smaller PDU.
    virtual int Compress(CGXCompressionOptions& options, CGXByteBuffer& data,
        bool& compressed) = 0;

    // Enforce maxSize before allocating or writing expanded data.
    virtual int Decompress(CGXCompressionOptions& options, CGXByteBuffer& data,
        unsigned long maxSize) = 0;
};
#endif // USE_COMPRESSION
#endif // GXCOMPRESSION_H
